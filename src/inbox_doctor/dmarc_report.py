"""DMARC aggregate report analyzer (`.xml`, `.xml.gz`, `.zip`) for Shadow-IT discovery."""

from __future__ import annotations

import gzip
import io
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _child_text(elem: ET.Element | None, name: str, default: str = "") -> str:
    if elem is None:
        return default
    for ch in elem:
        if _strip_ns(ch.tag) == name:
            return (ch.text or "").strip()
    return default


def _child(elem: ET.Element | None, name: str) -> ET.Element | None:
    if elem is None:
        return None
    for ch in elem:
        if _strip_ns(ch.tag) == name:
            return ch
    return None


def _children(elem: ET.Element | None, name: str) -> list[ET.Element]:
    if elem is None:
        return []
    return [ch for ch in elem if _strip_ns(ch.tag) == name]


def _extract_xml_payloads(source: str | Path | bytes, filename: str = "") -> list[tuple[str, bytes]]:
    if isinstance(source, (str, Path)):
        p = Path(source)
        name = filename or p.name
        data = p.read_bytes()
    else:
        name = filename or "report.xml"
        data = bytes(source)

    lower_name = name.lower()
    if lower_name.endswith(".gz") or data[:2] == b"\x1f\x8b":
        return [(name, gzip.decompress(data))]
    if lower_name.endswith(".zip") or data[:4] == b"PK\x03\x04":
        out: list[tuple[str, bytes]] = []
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for member in zf.namelist():
                if member.lower().endswith(".xml"):
                    out.append((member, zf.read(member)))
        if not out:
            raise ValueError(f"No .xml files found inside zip archive: {name}")
        return out
    return [(name, data)]


def _remediation_hint(spf_result: str, dkim_result: str, dkim_domain: str, header_from: str) -> str:
    tips: list[str] = []
    if spf_result != "pass":
        tips.append("SPF failed — add this sender's IP/include to your SPF record or remove unauthorized tool.")
    if dkim_result != "pass":
        if dkim_domain and header_from and dkim_domain.lower() != header_from.lower():
            tips.append(
                f"DKIM signed by `{dkim_domain}` instead of `{header_from}` — enable custom-domain DKIM alignment in this SaaS."
            )
        else:
            tips.append("DKIM failed — enable 2048-bit custom DKIM signing for this sender.")
    if not tips:
        tips.append("Verify From-domain alignment with SPF envelope or DKIM `d=`.")
    return " ".join(tips)


def analyze_dmarc_report(source: str | Path | bytes, filename: str = "") -> dict[str, Any]:
    """Parse one or more DMARC aggregate XML reports and rank Shadow-IT / failing sources."""
    payloads = _extract_xml_payloads(source, filename=filename)

    reports_meta: list[dict[str, str]] = []
    policies: list[dict[str, str]] = []
    total_messages = 0
    dmarc_pass = 0
    spf_pass = 0
    dkim_pass = 0
    dispositions: dict[str, int] = {}
    failing_by_key: dict[tuple[str, str, str, str], dict[str, Any]] = {}

    for entry_name, xml_bytes in payloads:
        root = ET.fromstring(xml_bytes)
        meta_el = _child(root, "report_metadata")
        meta = {
            "source_file": entry_name,
            "org_name": _child_text(meta_el, "org_name"),
            "report_id": _child_text(meta_el, "report_id"),
            "email": _child_text(meta_el, "email"),
        }
        reports_meta.append(meta)

        pol_el = _child(root, "policy_published")
        if pol_el is not None:
            policies.append(
                {
                    "domain": _child_text(pol_el, "domain"),
                    "p": _child_text(pol_el, "p"),
                    "sp": _child_text(pol_el, "sp"),
                    "pct": _child_text(pol_el, "pct"),
                    "adkim": _child_text(pol_el, "adkim"),
                    "aspf": _child_text(pol_el, "aspf"),
                }
            )

        for rec in _children(root, "record"):
            row = _child(rec, "row")
            ident = _child(rec, "identifiers")
            auth = _child(rec, "auth_results")
            pe = _child(row, "policy_evaluated")

            source_ip = _child_text(row, "source_ip", "unknown")
            try:
                count = int(_child_text(row, "count", "0") or 0)
            except ValueError:
                count = 0
            disp = _child_text(pe, "disposition", "none").lower() or "none"
            eval_dkim = _child_text(pe, "dkim", "fail").lower()
            eval_spf = _child_text(pe, "spf", "fail").lower()
            header_from = _child_text(ident, "header_from")

            dkim_auth_el = _child(auth, "dkim")
            dkim_auth_domain = _child_text(dkim_auth_el, "domain")
            spf_auth_el = _child(auth, "spf")
            spf_auth_domain = _child_text(spf_auth_el, "domain")

            total_messages += count
            dispositions[disp] = dispositions.get(disp, 0) + count
            if eval_dkim == "pass":
                dkim_pass += count
            if eval_spf == "pass":
                spf_pass += count
            row_dmarc_pass = (eval_dkim == "pass") or (eval_spf == "pass")
            if row_dmarc_pass:
                dmarc_pass += count
            else:
                key = (source_ip, header_from, eval_spf, eval_dkim)
                if key not in failing_by_key:
                    failing_by_key[key] = {
                        "source_ip": source_ip,
                        "header_from": header_from,
                        "spf": eval_spf,
                        "dkim": eval_dkim,
                        "dkim_domain": dkim_auth_domain,
                        "spf_domain": spf_auth_domain,
                        "disposition": disp,
                        "count": 0,
                        "remediation": _remediation_hint(eval_spf, eval_dkim, dkim_auth_domain, header_from),
                    }
                failing_by_key[key]["count"] += count

    denom = max(1, total_messages)
    failing_sources = sorted(failing_by_key.values(), key=lambda x: x["count"], reverse=True)
    return {
        "reports_parsed": len(payloads),
        "metadata": reports_meta,
        "policies": policies,
        "total_messages": total_messages,
        "dmarc_pass_count": dmarc_pass,
        "dmarc_pass_rate_pct": round((dmarc_pass / denom) * 100, 2) if total_messages else 0.0,
        "spf_pass_rate_pct": round((spf_pass / denom) * 100, 2) if total_messages else 0.0,
        "dkim_pass_rate_pct": round((dkim_pass / denom) * 100, 2) if total_messages else 0.0,
        "dispositions": dispositions,
        "failing_sources": failing_sources,
        "shadow_it_count": len(failing_sources),
    }
