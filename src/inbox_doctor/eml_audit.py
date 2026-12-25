"""Email `.eml` auditor & non-destructive auto-fixer (RFC 8058, 102 KB Gmail clip, alignment, tab estimator)."""

from __future__ import annotations

import email
import email.policy
import html as html_lib
import re
import uuid
from email.message import EmailMessage
from email.utils import format_datetime, parseaddr
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlparse

from .domain_audit import Finding, _score_to_grade

GMAIL_CLIP_BYTES = 102 * 1024  # 104,448 bytes (conservative check at 102400 below)
GMAIL_CLIP_LIMIT = 102_400
GMAIL_CLIP_WARN = 90_000

URL_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "rb.gy",
        "is.gd",
        "buff.ly",
        "cutt.ly",
    }
)

SPAM_TRIGGER_WORDS: tuple[str, ...] = (
    "act now",
    "buy now",
    "click here",
    "limited time",
    "free money",
    "guaranteed",
    "risk-free",
    "urgent action",
    "winner",
    "100% free",
    "no obligation",
    "order now",
)

PROMO_WORDS: tuple[str, ...] = (
    "unsubscribe",
    "view in browser",
    "sale",
    "% off",
    "discount",
    "promo code",
    "coupon",
    "limited offer",
    "shop now",
    "special offer",
    "newsletter",
    "webinar",
)

_SEVERITY_PENALTY: dict[str, int] = {
    "critical": 25,
    "warning": 10,
    "info": 0,
    "pass": 0,
}

_TWO_PART_TLDS: frozenset[str] = frozenset(
    {"co.uk", "org.uk", "gov.uk", "com.tr", "org.tr", "net.tr", "com.au", "co.jp", "co.in", "com.br"}
)


def _extract_domain(addr_or_header: str) -> str:
    _, email_addr = parseaddr(addr_or_header or "")
    candidate = email_addr if "@" in email_addr else (addr_or_header or "")
    if "@" in candidate:
        candidate = candidate.rsplit("@", 1)[1]
    return candidate.strip().strip("<>()").rstrip(".").lower()


def _org_domain(domain: str) -> str:
    d = domain.strip().rstrip(".").lower()
    if not d:
        return ""
    parts = d.split(".")
    if len(parts) <= 2:
        return d
    last_two = ".".join(parts[-2:])
    if last_two in _TWO_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


class _HTMLInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[dict[str, str]] = []
        self.images: list[dict[str, str]] = []
        self._in_anchor = False
        self._anchor_href = ""
        self._anchor_text: list[str] = []
        self._ignore_depth = 0
        self.visible_chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t in ("script", "style", "head"):
            self._ignore_depth += 1
        elif t == "a":
            self._in_anchor = True
            self._anchor_href = attr_map.get("href", "").strip()
            self._anchor_text = []
        elif t == "img":
            self.images.append({"src": attr_map.get("src", ""), "alt": attr_map.get("alt", "")})
        elif t in ("br", "p", "div", "li", "tr", "h1", "h2", "h3", "h4"):
            if self._ignore_depth == 0:
                self.visible_chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in ("script", "style", "head") and self._ignore_depth > 0:
            self._ignore_depth -= 1
        elif t == "a" and self._in_anchor:
            self.links.append({"href": self._anchor_href, "text": "".join(self._anchor_text).strip()})
            self._in_anchor = False
            self._anchor_href = ""
            self._anchor_text = []

    def handle_data(self, data: str) -> None:
        if self._ignore_depth > 0:
            return
        if data:
            self.visible_chunks.append(data)
            if self._in_anchor:
                self._anchor_text.append(data)

    def plain_text(self) -> str:
        raw = "".join(self.visible_chunks)
        lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in raw.splitlines()]
        compact: list[str] = []
        prev_blank = False
        for ln in lines:
            if not ln:
                if not prev_blank and compact:
                    compact.append("")
                prev_blank = True
            else:
                compact.append(ln)
                prev_blank = False
        return "\n".join(compact).strip()


def _html_to_text(html_body: str) -> str:
    insp = _HTMLInspector()
    insp.feed(html_body)
    insp.close()
    text = insp.plain_text()
    if text:
        return text
    stripped = re.sub(r"<[^>]+>", " ", html_body)
    return re.sub(r"\s+", " ", html_lib.unescape(stripped)).strip()


def _get_parts(msg: email.message.Message) -> tuple[str, str]:
    plain_parts: list[str] = []
    html_parts: list[str] = []
    if msg.is_multipart():
        for part in msg.walk():
            disp = str(part.get_content_disposition() or "").lower()
            if disp == "attachment":
                continue
            ctype = part.get_content_type().lower()
            if ctype not in ("text/plain", "text/html"):
                continue
            payload = part.get_payload(decode=True)
            if payload is None:
                continue
            charset = part.get_content_charset() or "utf-8"
            decoded = payload.decode(charset, errors="replace")
            if ctype == "text/plain":
                plain_parts.append(decoded)
            else:
                html_parts.append(decoded)
    else:
        ctype = msg.get_content_type().lower()
        payload = msg.get_payload(decode=True)
        decoded = (
            payload.decode(msg.get_content_charset() or "utf-8", errors="replace")
            if isinstance(payload, (bytes, bytearray))
            else str(msg.get_payload() or "")
        )
        if ctype == "text/html":
            html_parts.append(decoded)
        else:
            plain_parts.append(decoded)
    return "\n".join(plain_parts), "\n".join(html_parts)


def audit_eml(raw: bytes | str, mode: str = "marketing") -> dict[str, Any]:
    """Audit an RFC 822 / `.eml` message for Gmail & corporate deliverability issues."""
    raw_bytes = raw.encode("utf-8", errors="replace") if isinstance(raw, str) else bytes(raw)
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    mode_norm = mode.strip().lower()
    if mode_norm not in ("marketing", "transactional"):
        raise ValueError(f"Unsupported mode: {mode!r} (expected 'marketing' or 'transactional')")

    findings: list[Finding] = []
    promotions_signals: list[str] = []

    subject = str(msg.get("Subject") or "")
    from_hdr = str(msg.get("From") or "")
    reply_to = str(msg.get("Reply-To") or "")
    return_path = str(msg.get("Return-Path") or "")
    message_id = str(msg.get("Message-ID") or "")
    date_hdr = str(msg.get("Date") or "")
    list_unsub = str(msg.get("List-Unsubscribe") or "")
    list_unsub_post = str(msg.get("List-Unsubscribe-Post") or "")
    dkim_sig = str(msg.get("DKIM-Signature") or "")
    auth_results = str(msg.get("Authentication-Results") or "")

    plain_body, html_body = _get_parts(msg)
    html_bytes = len(html_body.encode("utf-8"))
    total_bytes = len(raw_bytes)

    # 1. RFC 8058 One-Click Unsubscribe
    has_https_unsub = bool(re.search(r"https://[^\s>,]+", list_unsub, re.IGNORECASE))
    has_one_click_post = "list-unsubscribe=one-click" in list_unsub_post.lower().replace(" ", "")
    combined_body_lower = (plain_body + "\n" + html_body).lower()
    has_visible_unsub = any(k in combined_body_lower for k in ("unsubscribe", "opt out", "abonelikten çık"))

    if mode_norm == "marketing":
        if has_https_unsub and has_one_click_post:
            findings.append(
                Finding(
                    code="RFC8058_OK",
                    severity="pass",
                    category="RFC 8058",
                    message="Valid RFC 8058 one-click unsubscribe headers present.",
                )
            )
        else:
            missing_bits = []
            if not has_https_unsub:
                missing_bits.append("List-Unsubscribe with https:// URL")
            if not has_one_click_post:
                missing_bits.append("List-Unsubscribe-Post: List-Unsubscribe=One-Click")
            findings.append(
                Finding(
                    code="RFC8058_MISSING",
                    severity="critical",
                    category="RFC 8058",
                    message=f"Missing mandatory RFC 8058 header(s): {', '.join(missing_bits)}.",
                    recommendation="Run `inbox-doctor fix-eml --unsubscribe-url https://...` or add both headers in your ESP.",
                )
            )
        if not has_visible_unsub:
            findings.append(
                Finding(
                    code="UNSUB_BODY_MISSING",
                    severity="warning",
                    category="Compliance",
                    message="No visible unsubscribe link/text detected in the message body.",
                    recommendation="Include a clear one-click unsubscribe link in the email footer.",
                )
            )
        promotions_signals.append("marketing_mode")
        if list_unsub:
            promotions_signals.append("list_unsubscribe_header")
    else:
        findings.append(
            Finding(
                code="RFC8058_NOT_REQUIRED_TX",
                severity="info",
                category="RFC 8058",
                message="Transactional mode: RFC 8058 one-click unsubscribe is not required.",
            )
        )

    # 2. Gmail 102 KB clipping
    if html_bytes >= GMAIL_CLIP_LIMIT:
        findings.append(
            Finding(
                code="GMAIL_CLIP_CRITICAL",
                severity="critical",
                category="Gmail Clip",
                message=f"HTML body is {html_bytes:,} bytes (>= {GMAIL_CLIP_LIMIT:,} bytes) — Gmail WILL clip this message.",
                recommendation="Minify HTML, remove inline CSS bloat/comments, and move large sections to a web link.",
            )
        )
    elif html_bytes >= GMAIL_CLIP_WARN:
        findings.append(
            Finding(
                code="GMAIL_CLIP_WARNING",
                severity="warning",
                category="Gmail Clip",
                message=f"HTML body is {html_bytes:,} bytes (approaching Gmail's 102 KB clipping limit).",
                recommendation="Trim HTML below 85 KB for headroom across forwarded replies.",
            )
        )
    else:
        findings.append(
            Finding(
                code="GMAIL_SIZE_OK",
                severity="pass",
                category="Gmail Clip",
                message=f"HTML size is {html_bytes:,} bytes (safely under Gmail's 102 KB clipping limit).",
            )
        )

    # 3. Multipart & HTML hygiene
    inspector = _HTMLInspector()
    if html_body:
        inspector.feed(html_body)
        inspector.close()
        if not plain_body.strip():
            findings.append(
                Finding(
                    code="MULTIPART_MISSING_TEXT",
                    severity="warning",
                    category="Multipart",
                    message="HTML-only message without a `text/plain` alternative part.",
                    recommendation="Always send `multipart/alternative` with a clean `text/plain` fallback.",
                )
            )
        else:
            findings.append(
                Finding(
                    code="MULTIPART_OK",
                    severity="pass",
                    category="Multipart",
                    message="Message includes both `text/html` and `text/plain` parts.",
                )
            )
    elif not plain_body.strip():
        findings.append(
            Finding(
                code="BODY_EMPTY",
                severity="warning",
                category="Content",
                message="Message body appears empty.",
            )
        )

    visible_text = inspector.plain_text() if html_body else plain_body
    text_ratio = round(len(visible_text) / max(1, len(html_body)), 3) if html_body else 1.0
    images_total = len(inspector.images)
    images_missing_alt = sum(1 for img in inspector.images if not img.get("alt", "").strip())
    if images_missing_alt > 0:
        findings.append(
            Finding(
                code="IMG_MISSING_ALT",
                severity="warning",
                category="HTML",
                message=f"{images_missing_alt}/{images_total} image(s) are missing `alt` attributes.",
                recommendation="Add descriptive `alt` text to improve accessibility and image-blocked rendering.",
            )
        )
    if images_total >= 4:
        promotions_signals.append(f"heavy_images({images_total})")
    if len(inspector.links) >= 5:
        promotions_signals.append(f"many_links({len(inspector.links)})")
    if html_body and text_ratio < 0.05 and len(html_body) > 2000:
        findings.append(
            Finding(
                code="LOW_TEXT_HTML_RATIO",
                severity="warning",
                category="HTML",
                message=f"Low text-to-HTML ratio ({text_ratio:.3f}).",
                recommendation="Reduce wrapper markup and keep meaningful plain text visible.",
            )
        )

    # 4. Link hygiene (shorteners, bare IP, anchor host mismatch)
    shorteners_found: set[str] = set()
    bare_ip_urls: list[str] = []
    mismatched_links: list[str] = []
    for lnk in inspector.links:
        href = lnk.get("href", "")
        text = lnk.get("text", "")
        if not href.lower().startswith(("http://", "https://")):
            continue
        parsed = urlparse(href)
        href_host = (parsed.hostname or "").lower()
        if href_host in URL_SHORTENERS:
            shorteners_found.add(href_host)
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", href_host):
            bare_ip_urls.append(href)
        # Check if visible anchor text looks like a different domain URL
        text_host_match = re.match(
            r"^(?:https?://)?([a-z0-9][a-z0-9.-]*\.[a-z]{2,})(?:/.*)?$",
            text.strip().lower(),
        )
        if text_host_match:
            shown_host = text_host_match.group(1)
            if _org_domain(shown_host) and _org_domain(href_host) and _org_domain(shown_host) != _org_domain(href_host):
                mismatched_links.append(f"{shown_host} -> {href_host}")

    if shorteners_found:
        findings.append(
            Finding(
                code="URL_SHORTENER_USED",
                severity="warning",
                category="Links",
                message=f"URL shortener detected: {', '.join(sorted(shorteners_found))}.",
                recommendation="Use direct HTTPS links on your own brand domain instead of public shorteners.",
            )
        )
    if bare_ip_urls:
        findings.append(
            Finding(
                code="BARE_IP_URL",
                severity="critical",
                category="Links",
                message=f"Bare IP address URL detected ({bare_ip_urls[0]}) — strong phishing signal.",
                recommendation="Replace raw IP links with an HTTPS domain you control.",
            )
        )
    if mismatched_links:
        findings.append(
            Finding(
                code="ANCHOR_HOST_MISMATCH",
                severity="critical",
                category="Phishing",
                message=f"Anchor text domain does not match href destination: {', '.join(mismatched_links[:3])}.",
                recommendation="Make visible URL text match the actual destination domain.",
            )
        )

    # 5. Subject & spam trigger heuristics
    if not subject.strip():
        findings.append(
            Finding(
                code="SUBJECT_MISSING",
                severity="warning",
                category="Subject",
                message="Email has no Subject line.",
            )
        )
    else:
        letters = [c for c in subject if c.isalpha()]
        if len(letters) >= 8 and sum(1 for c in letters if c.isupper()) / len(letters) >= 0.7:
            findings.append(
                Finding(
                    code="SUBJECT_ALL_CAPS",
                    severity="warning",
                    category="Subject",
                    message="Subject line is mostly ALL-CAPS.",
                    recommendation="Switch to normal sentence case to avoid spam/promo heuristics.",
                )
            )
        if subject.count("!") >= 2:
            findings.append(
                Finding(
                    code="SUBJECT_EXCESS_BANG",
                    severity="warning",
                    category="Subject",
                    message="Subject contains excessive exclamation marks.",
                    recommendation="Limit punctuation to at most one exclamation mark (or zero).",
                )
            )

    subject_and_text_lower = (subject + "\n" + visible_text).lower()
    spam_hits = [w for w in SPAM_TRIGGER_WORDS if w in subject_and_text_lower]
    if spam_hits:
        findings.append(
            Finding(
                code="SPAM_TRIGGER_PHRASES",
                severity="warning",
                category="Content",
                message=f"Spam-sensitive phrases found: {', '.join(spam_hits[:5])}.",
                recommendation="Rewrite urgent/promotional boilerplate in plain conversational wording.",
            )
        )

    promo_hits = [w for w in PROMO_WORDS if w in subject_and_text_lower]
    if len(promo_hits) >= 2:
        promotions_signals.append(f"promo_keywords({','.join(promo_hits[:4])})")

    # 6. Header presence & alignment
    from_dom = _extract_domain(from_hdr)
    from_org = _org_domain(from_dom)
    alignment: dict[str, Any] = {"from_domain": from_dom, "from_org": from_org}

    if not from_dom:
        findings.append(
            Finding(
                code="FROM_MISSING",
                severity="critical",
                category="Headers",
                message="Missing or invalid `From:` header domain.",
            )
        )
    if not date_hdr:
        findings.append(
            Finding(
                code="DATE_MISSING",
                severity="warning",
                category="Headers",
                message="Missing `Date:` header.",
                recommendation="Add a valid RFC 5322 Date header.",
            )
        )
    if not message_id:
        findings.append(
            Finding(
                code="MESSAGE_ID_MISSING",
                severity="warning",
                category="Headers",
                message="Missing `Message-ID:` header.",
                recommendation="Generate a unique Message-ID using your `From:` domain.",
            )
        )
    elif from_org:
        mid_org = _org_domain(_extract_domain(message_id))
        alignment["message_id_aligned"] = mid_org == from_org
        if mid_org and mid_org != from_org:
            findings.append(
                Finding(
                    code="MESSAGE_ID_UNALIGNED",
                    severity="warning",
                    category="Alignment",
                    message=f"Message-ID domain (`{mid_org}`) does not align with From (`{from_org}`).",
                    recommendation="Set Message-ID host to match your sending From domain.",
                )
            )

    if return_path and from_org:
        rp_org = _org_domain(_extract_domain(return_path))
        alignment["return_path_aligned"] = rp_org == from_org
        if rp_org and rp_org != from_org:
            findings.append(
                Finding(
                    code="RETURN_PATH_UNALIGNED",
                    severity="warning",
                    category="Alignment",
                    message=f"Return-Path domain (`{rp_org}`) does not align with From (`{from_org}`).",
                    recommendation="Configure a custom bounce/envelope domain aligned with your From domain.",
                )
            )

    if reply_to and from_org:
        rt_org = _org_domain(_extract_domain(reply_to))
        alignment["reply_to_aligned"] = rt_org == from_org
        if rt_org and rt_org != from_org:
            findings.append(
                Finding(
                    code="REPLY_TO_UNALIGNED",
                    severity="info",
                    category="Alignment",
                    message=f"Reply-To domain (`{rt_org}`) differs from From (`{from_org}`).",
                )
            )

    if dkim_sig and from_org:
        m_d = re.search(r"\bd\s*=\s*([a-z0-9.-]+)", dkim_sig, re.IGNORECASE)
        if m_d:
            dkim_dom = m_d.group(1).strip().rstrip(".").lower()
            dkim_org = _org_domain(dkim_dom)
            alignment["dkim_domain"] = dkim_dom
            alignment["dkim_aligned"] = dkim_org == from_org
            if dkim_org != from_org:
                findings.append(
                    Finding(
                        code="DKIM_UNALIGNED",
                        severity="critical",
                        category="Alignment",
                        message=f"DKIM `d={dkim_dom}` does not align with From (`{from_org}`) — fails DMARC alignment!",
                        recommendation="Enable custom-domain DKIM signing in your ESP so `d=` matches your From domain.",
                    )
                )
            else:
                findings.append(
                    Finding(
                        code="DKIM_ALIGNED_OK",
                        severity="pass",
                        category="Alignment",
                        message=f"DKIM `d={dkim_dom}` aligns with From (`{from_org}`).",
                    )
                )

    auth_summary: dict[str, str] = {}
    if auth_results:
        for proto in ("spf", "dkim", "dmarc"):
            m_p = re.search(rf"\b{proto}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)", auth_results, re.IGNORECASE)
            if m_p:
                val = m_p.group(1).lower()
                auth_summary[proto] = val
                if val in ("fail", "permerror"):
                    findings.append(
                        Finding(
                            code=f"AUTH_{proto.upper()}_FAIL",
                            severity="critical",
                            category="Authentication",
                            message=f"Authentication-Results reported `{proto}={val}`.",
                        )
                    )

    penalty = sum(_SEVERITY_PENALTY.get(f.severity, 0) for f in findings)
    score = max(0, min(100, 100 - penalty))
    critical_count = sum(1 for f in findings if f.severity == "critical")
    warning_count = sum(1 for f in findings if f.severity == "warning")

    if critical_count > 0 or len(spam_hits) >= 3:
        estimated_tab = "Spam Risk"
    elif len(promotions_signals) >= 2:
        estimated_tab = "Promotions"
    else:
        estimated_tab = "Primary"

    return {
        "mode": mode_norm,
        "subject": subject,
        "score": score,
        "grade": _score_to_grade(score),
        "critical_count": critical_count,
        "warning_count": warning_count,
        "estimated_tab": estimated_tab,
        "promotions_signals": promotions_signals,
        "alignment": alignment,
        "auth_results": auth_summary,
        "metrics": {
            "total_bytes": total_bytes,
            "html_bytes": html_bytes,
            "plain_bytes": len(plain_body.encode("utf-8")),
            "links_count": len(inspector.links),
            "images_count": images_total,
            "images_missing_alt": images_missing_alt,
            "text_html_ratio": text_ratio,
        },
        "findings": [f.to_dict() for f in findings],
    }


def fix_eml(
    raw: bytes | str,
    unsubscribe_url: str = "",
    mode: str = "marketing",
) -> tuple[bytes, list[str]]:
    """Non-destructively repair common Gmail deliverability issues in an `.eml` message."""
    raw_bytes = raw.encode("utf-8", errors="replace") if isinstance(raw, str) else bytes(raw)
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    mode_norm = mode.strip().lower()
    fixes: list[str] = []

    from_hdr = str(msg.get("From") or "")
    from_dom = _extract_domain(from_hdr) or "example.com"

    # 1. Missing Date
    if not msg.get("Date"):
        msg["Date"] = format_datetime(datetime.now(timezone.utc))
        fixes.append("Added missing RFC 5322 `Date` header.")

    # 2. Missing Message-ID
    if not msg.get("Message-ID"):
        msg["Message-ID"] = f"<{uuid.uuid4().hex}@{from_dom}>"
        fixes.append(f"Added aligned `Message-ID` header using @{from_dom}.")

    # 3. RFC 8058 One-Click Unsubscribe headers
    unsub = unsubscribe_url.strip()
    if mode_norm == "marketing" or unsub:
        existing_lu = str(msg.get("List-Unsubscribe") or "")
        if "https://" not in existing_lu.lower():
            target_url = unsub or f"https://{from_dom}/unsubscribe"
            if msg.get("List-Unsubscribe"):
                del msg["List-Unsubscribe"]
            msg["List-Unsubscribe"] = f"<{target_url}>"
            fixes.append(f"Added `List-Unsubscribe: <{target_url}>`.")
        existing_lup = str(msg.get("List-Unsubscribe-Post") or "")
        if "list-unsubscribe=one-click" not in existing_lup.lower().replace(" ", ""):
            if msg.get("List-Unsubscribe-Post"):
                del msg["List-Unsubscribe-Post"]
            msg["List-Unsubscribe-Post"] = "List-Unsubscribe=One-Click"
            fixes.append("Added `List-Unsubscribe-Post: List-Unsubscribe=One-Click`.")

    # 4. Ensure multipart/alternative with text/plain if HTML-only
    plain_body, html_body = _get_parts(msg)
    if html_body and not plain_body.strip():
        generated_text = _html_to_text(html_body)
        if not generated_text:
            generated_text = "Please view this message in an HTML-capable email client."
        rebuilt = EmailMessage()
        for key, val in msg.items():
            if key.lower() in ("content-type", "content-transfer-encoding", "mime-version"):
                continue
            rebuilt[key] = val
        rebuilt.set_content(generated_text, subtype="plain", charset="utf-8")
        rebuilt.add_alternative(html_body, subtype="html", charset="utf-8")
        msg = rebuilt
        fixes.append("Converted HTML-only message to `multipart/alternative` with generated `text/plain` part.")

    return msg.as_bytes(), fixes
