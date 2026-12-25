"""Domain-level email deliverability auditor (MX, SPF, DKIM, DMARC, BIMI, MTA-STS, TLS-RPT)."""

from __future__ import annotations

import base64
import re
from dataclasses import asdict, dataclass
from typing import Any

from .dns_client import DNSClient, DoHDNSClient

DEFAULT_DKIM_SELECTORS: tuple[str, ...] = (
    "google",
    "default",
    "selector1",
    "selector2",
    "s1",
    "s2",
    "k1",
    "dkim",
    "mail",
    "smtp",
    "resend",
    "postmark",
    "zoho",
    "brevo",
    "mandrill",
)

_MX_PROVIDERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Google Workspace", ("google.com", "googlemail.com", "aspmx.l.google.com")),
    ("Microsoft 365", ("outlook.com", "protection.outlook.com")),
    ("Amazon SES", ("amazonses.com", "aws")),
    ("Mailgun", ("mailgun.org",)),
    ("Postmark", ("postmarkapp.com", "mtasv.net")),
    ("Fastmail", ("messagingengine.com", "fastmail.com")),
    ("Zoho", ("zoho.com", "zoho.eu")),
    ("Proton Mail", ("protonmail.ch", "proton.me")),
)

_SEVERITY_PENALTY: dict[str, int] = {
    "critical": 25,
    "warning": 10,
    "info": 0,
    "pass": 0,
}

_SPF_MAX_LOOKUPS = 10
_SPF_MAX_DEPTH = 15


@dataclass
class Finding:
    code: str
    severity: str  # "pass" | "info" | "warning" | "critical"
    category: str
    message: str
    recommendation: str = ""

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def _score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 55:
        return "D"
    return "F"


def _clean_domain(domain: str) -> str:
    d = domain.strip().lower()
    if "://" in d:
        d = d.split("://", 1)[1]
    d = d.split("/", 1)[0].split("?", 1)[0].rstrip(".")
    if "@" in d:
        d = d.rsplit("@", 1)[1]
    return d


def _parse_tag_value(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        tags[k.strip().lower()] = v.strip()
    return tags


def _read_asn1_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """Read a single ASN.1 DER TLV element."""
    if offset >= len(data):
        raise ValueError("Truncated ASN.1 tag")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("Truncated ASN.1 length")
    first_len = data[offset]
    offset += 1
    if first_len < 0x80:
        length = first_len
    else:
        num_bytes = first_len & 0x7F
        if num_bytes == 0 or offset + num_bytes > len(data):
            raise ValueError("Invalid ASN.1 length")
        length = int.from_bytes(data[offset : offset + num_bytes], "big")
        offset += num_bytes
    end = offset + length
    if end > len(data):
        raise ValueError("Truncated ASN.1 value")
    return tag, data[offset:end], end


def extract_rsa_key_bits(pubkey_b64: str) -> int | None:
    """Compute exact RSA modulus bit length from a Base64-encoded DKIM `p=` key.

    Supports both SubjectPublicKeyInfo (RFC 5280) and raw RSAPublicKey (PKCS#1).
    """
    cleaned = re.sub(r"\s+", "", pubkey_b64)
    if not cleaned:
        return None
    pad = (-len(cleaned)) % 4
    try:
        der = base64.b64decode(cleaned + ("=" * pad), validate=False)
    except Exception:
        return None
    try:
        tag, outer_val, _ = _read_asn1_tlv(der, 0)
        if tag != 0x30:  # SEQUENCE
            return None
        first_tag, first_val, next_off = _read_asn1_tlv(outer_val, 0)
        if first_tag == 0x02:
            # Direct RSAPublicKey SEQUENCE { modulus INTEGER, publicExponent INTEGER }
            modulus = int.from_bytes(first_val.lstrip(b"\x00"), "big")
            return modulus.bit_length() or None
        if first_tag == 0x30:
            # SubjectPublicKeyInfo SEQUENCE { algorithm SEQUENCE, subjectPublicKey BIT STRING }
            bit_tag, bit_val, _ = _read_asn1_tlv(outer_val, next_off)
            if bit_tag != 0x03 or not bit_val:
                return None
            # First byte of BIT STRING is count of unused bits (0x00)
            inner_der = bit_val[1:]
            rsa_tag, rsa_val, _ = _read_asn1_tlv(inner_der, 0)
            if rsa_tag != 0x30:
                return None
            mod_tag, mod_val, _ = _read_asn1_tlv(rsa_val, 0)
            if mod_tag != 0x02:
                return None
            modulus = int.from_bytes(mod_val.lstrip(b"\x00"), "big")
            return modulus.bit_length() or None
    except ValueError:
        return None
    return None


def _detect_mx_provider(mx_records: list[str]) -> str:
    joined = " ".join(mx_records).lower()
    for provider, hints in _MX_PROVIDERS:
        if any(h in joined for h in hints):
            return provider
    return "Custom"


def _audit_mx(domain: str, dns: DNSClient, findings: list[Finding]) -> dict[str, Any]:
    raw_mx = dns.query(domain, "MX")
    if not raw_mx:
        findings.append(
            Finding(
                code="MX_MISSING",
                severity="warning",
                category="MX",
                message=f"No MX records found for {domain}.",
                recommendation="Publish MX records if this domain receives replies or bounce reports.",
            )
        )
        return {"records": [], "provider": "None", "null_mx": False}

    null_mx = any(re.match(r"^0\s+\.$", r.strip()) for r in raw_mx)
    if null_mx:
        findings.append(
            Finding(
                code="MX_NULL",
                severity="info",
                category="MX",
                message=f"{domain} advertises a Null MX (RFC 7505) and does not accept inbound mail.",
                recommendation="Use a replyable mailbox on a subdomain if customers reply to emails.",
            )
        )
        return {"records": raw_mx, "provider": "Null MX (RFC 7505)", "null_mx": True}

    provider = _detect_mx_provider(raw_mx)
    findings.append(
        Finding(
            code="MX_OK",
            severity="pass",
            category="MX",
            message=f"Found {len(raw_mx)} MX record(s) (detected provider: {provider}).",
        )
    )
    return {"records": raw_mx, "provider": provider, "null_mx": False}


def _count_spf_lookups(
    domain: str,
    record: str,
    dns: DNSClient,
    visited: set[str],
    depth: int,
    details: dict[str, Any],
) -> int:
    norm = domain.strip().rstrip(".").lower()
    if norm in visited:
        details["cycles"].append(norm)
        return 0
    if depth > _SPF_MAX_DEPTH:
        details["depth_exceeded"] = True
        return 0
    visited.add(norm)

    count = 0
    tokens = record.split()
    for tok in tokens[1:]:
        low = tok.lower()
        stripped = low.lstrip("+-~?")
        if stripped.startswith("include:"):
            target = stripped.split(":", 1)[1].strip()
            count += 1
            details["includes"].append(target)
            if target in visited:
                details["cycles"].append(target)
            elif target:
                sub_txts = [t for t in dns.query(target, "TXT") if t.lower().startswith("v=spf1")]
                if sub_txts:
                    count += _count_spf_lookups(target, sub_txts[0], dns, visited, depth + 1, details)
        elif stripped.startswith("redirect="):
            target = stripped.split("=", 1)[1].strip()
            count += 1
            details["includes"].append(target)
            if target in visited:
                details["cycles"].append(target)
            elif target:
                sub_txts = [t for t in dns.query(target, "TXT") if t.lower().startswith("v=spf1")]
                if sub_txts:
                    count += _count_spf_lookups(target, sub_txts[0], dns, visited, depth + 1, details)
        elif stripped == "a" or stripped.startswith("a:") or stripped.startswith("a/"):
            count += 1
        elif stripped == "mx" or stripped.startswith("mx:") or stripped.startswith("mx/"):
            count += 1
        elif stripped == "ptr" or stripped.startswith("ptr:"):
            count += 1
            details["has_ptr"] = True
        elif stripped.startswith("exists:"):
            count += 1
    return count


def _audit_spf(
    domain: str,
    dns: DNSClient,
    findings: list[Finding],
    dns_fixes: list[dict[str, str]],
) -> dict[str, Any]:
    txts = dns.query(domain, "TXT")
    spf_records = [t for t in txts if re.match(r"^v=spf1(\s|$)", t, re.IGNORECASE)]

    if not spf_records:
        findings.append(
            Finding(
                code="SPF_MISSING",
                severity="critical",
                category="SPF",
                message=f"No SPF record (v=spf1) found for {domain}.",
                recommendation="Publish a single v=spf1 record listing your authorized sending providers and ending with ~all or -all.",
            )
        )
        dns_fixes.append(
            {
                "host": domain,
                "type": "TXT",
                "value": "v=spf1 include:_spf.google.com ~all",
                "note": "Replace _spf.google.com with your actual ESP include(s). Keep total DNS lookups <= 10.",
            }
        )
        return {"records": [], "lookup_count": 0, "all_qualifier": None}

    if len(spf_records) > 1:
        findings.append(
            Finding(
                code="SPF_MULTIPLE",
                severity="critical",
                category="SPF",
                message=f"Found {len(spf_records)} SPF records on {domain} (RFC 7208 PermError!).",
                recommendation="Merge all authorized mechanisms into ONE single v=spf1 TXT record.",
            )
        )
        dns_fixes.append(
            {
                "host": domain,
                "type": "TXT",
                "value": "v=spf1 <merged-includes> ~all",
                "note": "Delete duplicate SPF TXT records and keep exactly one merged record.",
            }
        )

    primary = spf_records[0]
    details: dict[str, Any] = {"includes": [], "cycles": [], "has_ptr": False, "depth_exceeded": False}
    lookup_count = _count_spf_lookups(domain, primary, dns, set(), 0, details)

    if details["cycles"]:
        findings.append(
            Finding(
                code="SPF_CYCLE",
                severity="warning",
                category="SPF",
                message=f"SPF include cycle detected: {', '.join(sorted(set(details['cycles'])))}.",
                recommendation="Remove circular include/redirect references from your SPF records.",
            )
        )

    if lookup_count > _SPF_MAX_LOOKUPS:
        findings.append(
            Finding(
                code="SPF_LOOKUP_OVERFLOW",
                severity="critical",
                category="SPF",
                message=f"SPF uses {lookup_count} DNS lookups (limit is {_SPF_MAX_LOOKUPS} — causes RFC 7208 PermError).",
                recommendation="Flatten static includes, remove unused SaaS senders, or move tools to dedicated subdomains.",
            )
        )
    elif lookup_count >= 8:
        findings.append(
            Finding(
                code="SPF_LOOKUP_NEAR_LIMIT",
                severity="warning",
                category="SPF",
                message=f"SPF uses {lookup_count}/{_SPF_MAX_LOOKUPS} DNS lookups (close to overflow).",
                recommendation="Audit unused ESP includes before adding any new SaaS mail tool.",
            )
        )
    else:
        findings.append(
            Finding(
                code="SPF_LOOKUPS_OK",
                severity="pass",
                category="SPF",
                message=f"SPF DNS lookup count is {lookup_count}/{_SPF_MAX_LOOKUPS}.",
            )
        )

    if details["has_ptr"]:
        findings.append(
            Finding(
                code="SPF_DEPRECATED_PTR",
                severity="warning",
                category="SPF",
                message="SPF contains deprecated `ptr` mechanism (slow and discouraged by RFC 7208).",
                recommendation="Replace `ptr` with explicit `ip4:`/`ip6:` or `include:` mechanisms.",
            )
        )

    all_match = re.search(r"([+\-~?]?)all\b", primary, re.IGNORECASE)
    all_qual = None
    if not all_match:
        findings.append(
            Finding(
                code="SPF_NO_ALL",
                severity="warning",
                category="SPF",
                message="SPF record has no trailing `all` mechanism (defaults to neutral `?all`).",
                recommendation="End the SPF record with `~all` (softfail) or `-all` (hardfail).",
            )
        )
    else:
        qual = all_match.group(1) or "+"
        all_qual = f"{qual}all"
        if qual == "+":
            findings.append(
                Finding(
                    code="SPF_PASS_ALL",
                    severity="critical",
                    category="SPF",
                    message="SPF ends with `+all`, which allows ANY server on the internet to spoof your domain.",
                    recommendation="Change `+all` to `~all` or `-all` immediately.",
                )
            )
        elif qual == "?":
            findings.append(
                Finding(
                    code="SPF_NEUTRAL_ALL",
                    severity="warning",
                    category="SPF",
                    message="SPF ends with `?all` (neutral), offering no protection against spoofing.",
                    recommendation="Upgrade `?all` to `~all` during monitoring, then `-all` once aligned.",
                )
            )
        else:
            findings.append(
                Finding(
                    code="SPF_ALL_OK",
                    severity="pass",
                    category="SPF",
                    message=f"SPF ends with strict qualifier `{all_qual}`.",
                )
            )

    return {
        "records": spf_records,
        "lookup_count": lookup_count,
        "all_qualifier": all_qual,
        "includes": details["includes"],
        "cycles": details["cycles"],
        "has_ptr": details["has_ptr"],
    }


def _audit_dkim(
    domain: str,
    dns: DNSClient,
    selectors: list[str] | None,
    findings: list[Finding],
    dns_fixes: list[dict[str, str]],
) -> dict[str, Any]:
    merged: list[str] = []
    seen: set[str] = set()
    for sel in list(selectors or []) + list(DEFAULT_DKIM_SELECTORS):
        s = sel.strip().lower()
        if s and s not in seen:
            seen.add(s)
            merged.append(s)

    found: list[dict[str, Any]] = []
    for sel in merged:
        host = f"{sel}._domainkey.{domain}"
        txts = dns.query(host, "TXT")
        dkim_recs = [t for t in txts if "p=" in t.lower() or "v=dkim1" in t.lower()]
        if not dkim_recs:
            continue
        raw = dkim_recs[0]
        tags = _parse_tag_value(raw)
        key_type = tags.get("k", "rsa").lower()
        pubkey = tags.get("p", "")

        if not pubkey:
            findings.append(
                Finding(
                    code="DKIM_REVOKED",
                    severity="info",
                    category="DKIM",
                    message=f"DKIM selector `{sel}` exists on {host} but is revoked (empty `p=`).",
                )
            )
            found.append({"selector": sel, "host": host, "key_type": key_type, "bits": 0, "status": "revoked"})
            continue

        if key_type == "ed25519":
            findings.append(
                Finding(
                    code="DKIM_ED25519_OK",
                    severity="pass",
                    category="DKIM",
                    message=f"DKIM selector `{sel}` uses modern Ed25519 (256-bit) key.",
                )
            )
            found.append({"selector": sel, "host": host, "key_type": "ed25519", "bits": 256, "status": "pass"})
            continue

        bits = extract_rsa_key_bits(pubkey)
        if bits is None:
            findings.append(
                Finding(
                    code="DKIM_UNPARSEABLE",
                    severity="warning",
                    category="DKIM",
                    message=f"DKIM selector `{sel}` found on {host}, but RSA public key could not be decoded.",
                    recommendation="Verify the full `p=` Base64 value was pasted without stray spaces or truncation.",
                )
            )
            found.append({"selector": sel, "host": host, "key_type": key_type, "bits": None, "status": "warning"})
        elif bits < 1024:
            findings.append(
                Finding(
                    code="DKIM_WEAK_CRITICAL",
                    severity="critical",
                    category="DKIM",
                    message=f"DKIM selector `{sel}` uses critically weak {bits}-bit RSA key.",
                    recommendation="Rotate immediately to a 2048-bit RSA DKIM key.",
                )
            )
            found.append({"selector": sel, "host": host, "key_type": key_type, "bits": bits, "status": "critical"})
        elif bits < 2048:
            findings.append(
                Finding(
                    code="DKIM_KEY_1024",
                    severity="warning",
                    category="DKIM",
                    message=f"DKIM selector `{sel}` uses a {bits}-bit RSA key (Gmail recommends 2048-bit).",
                    recommendation="Generate and publish a 2048-bit RSA DKIM key in your ESP / Workspace console.",
                )
            )
            found.append({"selector": sel, "host": host, "key_type": key_type, "bits": bits, "status": "warning"})
        else:
            findings.append(
                Finding(
                    code="DKIM_KEY_OK",
                    severity="pass",
                    category="DKIM",
                    message=f"DKIM selector `{sel}` uses a strong {bits}-bit RSA key.",
                )
            )
            found.append({"selector": sel, "host": host, "key_type": key_type, "bits": bits, "status": "pass"})

    if not found:
        findings.append(
            Finding(
                code="DKIM_NOT_FOUND",
                severity="warning",
                category="DKIM",
                message=f"No DKIM record found across {len(merged)} probed selector(s) for {domain}.",
                recommendation="Pass custom selectors via `--selectors s1,s2`, or enable 2048-bit DKIM signing in your ESP.",
            )
        )
        dns_fixes.append(
            {
                "host": f"google._domainkey.{domain}",
                "type": "TXT",
                "value": "v=DKIM1; k=rsa; p=<2048-bit-public-key>",
                "note": "Copy the exact selector and 2048-bit key generated by Google Workspace, M365, or your ESP.",
            }
        )

    return {"probed_selectors": merged, "found": found}


def _audit_dmarc(
    domain: str,
    dns: DNSClient,
    findings: list[Finding],
    dns_fixes: list[dict[str, str]],
) -> dict[str, Any]:
    host = f"_dmarc.{domain}"
    txts = dns.query(host, "TXT")
    dmarc_recs = [t for t in txts if re.match(r"^v=dmarc1(\s|;|$)", t, re.IGNORECASE)]

    if not dmarc_recs:
        findings.append(
            Finding(
                code="DMARC_MISSING",
                severity="critical",
                category="DMARC",
                message=f"No DMARC record found at {host} (mandatory for Gmail bulk senders).",
                recommendation="Start with Stage 1 (`p=none; rua=mailto:dmarc@<domain>`) and roll out to `quarantine`/`reject`.",
            )
        )
        dns_fixes.append(
            {
                "host": host,
                "type": "TXT",
                "value": f"v=DMARC1; p=none; rua=mailto:dmarc@{domain}; fo=1",
                "note": "Stage 1 (Week 1–2): Collect aggregate XML reports and fix Shadow-IT senders before enforcing.",
            }
        )
        return {
            "present": False,
            "record": None,
            "policy": None,
            "pct": None,
            "tags": {},
            "rollout_plan": _dmarc_rollout_plan(domain),
        }

    raw = dmarc_recs[0]
    tags = _parse_tag_value(raw)
    policy = tags.get("p", "").lower()
    pct_raw = tags.get("pct", "100")
    try:
        pct = int(pct_raw)
    except ValueError:
        pct = 100
    rua = tags.get("rua", "")

    if policy not in ("none", "quarantine", "reject"):
        findings.append(
            Finding(
                code="DMARC_INVALID_POLICY",
                severity="critical",
                category="DMARC",
                message=f"DMARC record at {host} has missing or invalid policy `p={policy}`.",
                recommendation="Set `p=none`, `p=quarantine`, or `p=reject`.",
            )
        )
    elif policy == "none":
        if not rua:
            findings.append(
                Finding(
                    code="DMARC_NONE_NO_RUA",
                    severity="warning",
                    category="DMARC",
                    message="DMARC is `p=none` without `rua=` aggregate reporting — you are blind to spoofing and SaaS failures.",
                    recommendation=f"Add `rua=mailto:dmarc@{domain}` to receive daily XML reports.",
                )
            )
            dns_fixes.append(
                {
                    "host": host,
                    "type": "TXT",
                    "value": f"v=DMARC1; p=none; rua=mailto:dmarc@{domain}; fo=1",
                    "note": "Add `rua=` reporting before escalating to `p=quarantine`.",
                }
            )
        else:
            findings.append(
                Finding(
                    code="DMARC_NONE_MONITORING",
                    severity="info",
                    category="DMARC",
                    message=f"DMARC is in monitoring mode (`p=none`) with reporting (`{rua}`).",
                    recommendation="Once DMARC XML reports show >= 98% aligned pass rate, advance to `p=quarantine` then `p=reject`.",
                )
            )
    elif pct < 100:
        findings.append(
            Finding(
                code="DMARC_PARTIAL_PCT",
                severity="info",
                category="DMARC",
                message=f"DMARC policy is `p={policy}` applied to `pct={pct}%` of mail.",
                recommendation="Increase `pct` gradually to `100` once aggregate reports are clean.",
            )
        )
    else:
        findings.append(
            Finding(
                code="DMARC_ENFORCED_OK",
                severity="pass",
                category="DMARC",
                message=f"DMARC is strictly enforced (`p={policy}`, `pct={pct}%`).",
            )
        )

    return {
        "present": True,
        "record": raw,
        "policy": policy,
        "pct": pct,
        "rua": rua,
        "tags": tags,
        "rollout_plan": _dmarc_rollout_plan(domain),
    }


def _dmarc_rollout_plan(domain: str) -> list[dict[str, str]]:
    return [
        {
            "stage": "1. Monitor (Weeks 1–2)",
            "record": f"v=DMARC1; p=none; rua=mailto:dmarc@{domain}; fo=1",
            "goal": "Discover all Shadow-IT SaaS senders and achieve >= 98% aligned pass rate.",
        },
        {
            "stage": "2. Quarantine (Weeks 3–4)",
            "record": f"v=DMARC1; p=quarantine; pct=25; rua=mailto:dmarc@{domain}",
            "goal": "Ramp pct from 25 -> 100 while watching bounce/support reports.",
        },
        {
            "stage": "3. Reject (Week 5+)",
            "record": f"v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@{domain}",
            "goal": "Block spoofing outright and unlock BIMI brand-logo eligibility in Gmail.",
        },
    ]


def _audit_bimi(domain: str, dmarc_info: dict[str, Any], dns: DNSClient, findings: list[Finding]) -> dict[str, Any]:
    host = f"default._bimi.{domain}"
    txts = dns.query(host, "TXT")
    bimi_recs = [t for t in txts if re.match(r"^v=bimi1(\s|;|$)", t, re.IGNORECASE)]
    if not bimi_recs:
        findings.append(
            Finding(
                code="BIMI_NOT_CONFIGURED",
                severity="info",
                category="BIMI",
                message="No BIMI record found (optional — shows verified brand logo in Gmail).",
            )
        )
        return {"present": False, "record": None, "dmarc_eligible": False}

    tags = _parse_tag_value(bimi_recs[0])
    logo = tags.get("l", "")
    dmarc_ok = dmarc_info.get("policy") in ("quarantine", "reject") and (dmarc_info.get("pct") or 0) == 100
    if not dmarc_ok:
        findings.append(
            Finding(
                code="BIMI_DMARC_PREREQ",
                severity="warning",
                category="BIMI",
                message="BIMI record is present, but DMARC is not yet enforced at `p=quarantine`/`p=reject` with `pct=100`.",
                recommendation="Enforce DMARC at 100% so Gmail can honor your BIMI record.",
            )
        )
    elif not logo.lower().startswith("https://"):
        findings.append(
            Finding(
                code="BIMI_LOGO_INVALID",
                severity="warning",
                category="BIMI",
                message="BIMI record is missing a valid HTTPS SVG logo URL (`l=`).",
                recommendation="Set `l=https://yourdomain.com/logo.svg` using SVG Tiny PS format.",
            )
        )
    else:
        findings.append(
            Finding(
                code="BIMI_OK",
                severity="pass",
                category="BIMI",
                message=f"BIMI record is configured and DMARC prerequisite is met (`l={logo}`).",
            )
        )
    return {"present": True, "record": bimi_recs[0], "logo": logo, "dmarc_eligible": dmarc_ok}


def _audit_mta_sts_and_tlsrpt(domain: str, dns: DNSClient, findings: list[Finding]) -> dict[str, Any]:
    sts_txts = dns.query(f"_mta-sts.{domain}", "TXT")
    sts_rec = next((t for t in sts_txts if "v=stsv1" in t.lower()), None)
    if sts_rec:
        findings.append(
            Finding(
                code="MTA_STS_OK",
                severity="pass",
                category="TLS",
                message=f"MTA-STS record found ({sts_rec}).",
            )
        )
    else:
        findings.append(
            Finding(
                code="MTA_STS_MISSING",
                severity="info",
                category="TLS",
                message="No MTA-STS record found (optional — enforces TLS for inbound SMTP).",
            )
        )

    tls_txts = dns.query(f"_smtp._tls.{domain}", "TXT")
    tls_rec = next((t for t in tls_txts if "v=tlsrptv1" in t.lower()), None)
    if tls_rec:
        findings.append(
            Finding(
                code="TLS_RPT_OK",
                severity="pass",
                category="TLS",
                message=f"TLS-RPT record found ({tls_rec}).",
            )
        )
    else:
        findings.append(
            Finding(
                code="TLS_RPT_MISSING",
                severity="info",
                category="TLS",
                message="No TLS-RPT record found (optional — reports SMTP TLS delivery failures).",
            )
        )

    return {"mta_sts": sts_rec, "tls_rpt": tls_rec}


def audit_domain(
    domain: str,
    dns_client: DNSClient | None = None,
    selectors: list[str] | None = None,
    check_optional: bool = True,
) -> dict[str, Any]:
    """Run a comprehensive Gmail & enterprise deliverability audit for `domain`."""
    clean = _clean_domain(domain)
    if not clean or "." not in clean:
        raise ValueError(f"Invalid domain: {domain!r}")

    dns: DNSClient = dns_client or DoHDNSClient()
    findings: list[Finding] = []
    dns_fixes: list[dict[str, str]] = []

    mx_info = _audit_mx(clean, dns, findings)
    spf_info = _audit_spf(clean, dns, findings, dns_fixes)
    dkim_info = _audit_dkim(clean, dns, selectors, findings, dns_fixes)
    dmarc_info = _audit_dmarc(clean, dns, findings, dns_fixes)
    bimi_info: dict[str, Any] = {}
    tls_info: dict[str, Any] = {}

    if check_optional:
        bimi_info = _audit_bimi(clean, dmarc_info, dns, findings)
        tls_info = _audit_mta_sts_and_tlsrpt(clean, dns, findings)

    penalty = sum(_SEVERITY_PENALTY.get(f.severity, 0) for f in findings)
    score = max(0, min(100, 100 - penalty))
    critical_count = sum(1 for f in findings if f.severity == "critical")
    warning_count = sum(1 for f in findings if f.severity == "warning")

    return {
        "domain": clean,
        "score": score,
        "grade": _score_to_grade(score),
        "critical_count": critical_count,
        "warning_count": warning_count,
        "mx": mx_info,
        "spf": spf_info,
        "dkim": dkim_info,
        "dmarc": dmarc_info,
        "bimi": bimi_info,
        "tls": tls_info,
        "findings": [f.to_dict() for f in findings],
        "dns_fixes": dns_fixes,
    }
