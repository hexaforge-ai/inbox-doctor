"""Command-line interface for inbox-doctor with CI-ready exit codes."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .dmarc_report import analyze_dmarc_report
from .dns_client import DNSClient
from .domain_audit import audit_domain
from .eml_audit import audit_eml, fix_eml
from .planner import build_gmail_plan
from .web_ui import serve

_ICON = {"pass": "[PASS]", "info": "[INFO]", "warning": "[WARN]", "critical": "[CRIT]"}


def _exit_code(result: dict[str, Any], min_score: int) -> int:
    if result.get("critical_count", 0) > 0:
        return 3
    if result.get("warning_count", 0) > 0 or result.get("score", 100) < min_score:
        return 2
    return 0


def _format_audit_text(res: dict[str, Any]) -> str:
    lines: list[str] = []
    title = res.get("domain") or res.get("subject") or "Email"
    lines.append(f"=== inbox-doctor: {title} | Score {res['score']}/100 (Grade {res['grade']}) ===")
    if "estimated_tab" in res:
        m = res.get("metrics", {})
        lines.append(
            f"Mode: {res['mode']} | Estimated Tab: {res['estimated_tab']} | "
            f"HTML: {m.get('html_bytes', 0):,} B | Total: {m.get('total_bytes', 0):,} B"
        )
    if "spf" in res:
        lines.append(
            f"MX: {res['mx']['provider']} | SPF Lookups: {res['spf']['lookup_count']}/10 | "
            f"DMARC: {res['dmarc'].get('policy') or 'MISSING'}"
        )
    lines.append("")
    for f in res.get("findings", []):
        tag = _ICON.get(f["severity"], "[INFO]")
        lines.append(f"{tag} [{f['category']}] {f['message']}")
        if f.get("recommendation"):
            lines.append(f"       Fix: {f['recommendation']}")
    if res.get("dns_fixes"):
        lines.append("\nRecommended DNS records:")
        for fix in res["dns_fixes"]:
            lines.append(f"  {fix['type']} {fix['host']} -> {fix['value']}")
    return "\n".join(lines)


def _format_audit_markdown(res: dict[str, Any]) -> str:
    title = res.get("domain") or res.get("subject") or "Email"
    lines = [
        f"## inbox-doctor: `{title}` — **{res['score']}/100 (Grade {res['grade']})**",
        "",
        "| Status | Category | Finding | Fix |",
        "| --- | --- | --- | --- |",
    ]
    for f in res.get("findings", []):
        rec = (f.get("recommendation") or "-").replace("|", "\\|")
        msg = f["message"].replace("|", "\\|")
        lines.append(f"| `{f['severity'].upper()}` | {f['category']} | {msg} | {rec} |")
    return "\n".join(lines)


def _format_dmarc_text(res: dict[str, Any]) -> str:
    lines = [
        f"=== DMARC Report Summary ({res['reports_parsed']} file(s), {res['total_messages']:,} messages) ===",
        f"DMARC Pass: {res['dmarc_pass_rate_pct']}% | SPF Pass: {res['spf_pass_rate_pct']}% | DKIM Pass: {res['dkim_pass_rate_pct']}%",
        f"Dispositions: {json.dumps(res['dispositions'])}",
    ]
    if res["failing_sources"]:
        lines.append(f"\nShadow-IT / Failing Sources ({res['shadow_it_count']}):")
        for src in res["failing_sources"]:
            lines.append(
                f"  - {src['source_ip']} (from={src['header_from']}, count={src['count']}, "
                f"spf={src['spf']}, dkim={src['dkim']}, disp={src['disposition']})"
            )
            lines.append(f"    Fix: {src['remediation']}")
    else:
        lines.append("\nNo failing / Shadow-IT sources detected.")
    return "\n".join(lines)


def _format_plan_text(res: dict[str, Any]) -> str:
    lines = [
        f"=== Gmail Bulk & Warmup Plan: {res['domain']} ===",
        f"Total Daily Volume: {res['total_daily_volume']:,} ({res['bulk_status']})",
        f"  {res['bulk_message']}",
        f"Postmaster Spam Band: {res['spam_rate_pct']:.2f}% ({res['spam_band']})",
        f"  {res['spam_message']}",
        "\nRecommended Subdomain Isolation:",
    ]
    for iso in res["subdomain_isolation"]:
        lines.append(f"  - {iso['stream']}: {iso['recommended_subdomain']} ({iso['purpose']})")
    lines.append("\nWarmup Schedule (sample):")
    sched = res["warmup_schedule"]
    for item in sched[:7] + (sched[-1:] if len(sched) > 7 else []):
        lines.append(f"  Day {item['day']:>2}: {item['recommended_daily_limit']:,}/day")
    return "\n".join(lines)


def _emit(payload: dict[str, Any], fmt: str, text_fn: Any) -> None:
    if fmt == "json":
        print(json.dumps(payload, indent=2))
    elif fmt == "markdown" and "findings" in payload:
        print(_format_audit_markdown(payload))
    elif fmt == "markdown":
        print("```json\n" + json.dumps(payload, indent=2) + "\n```")
    else:
        print(text_fn(payload))


def _parse_volumes(items: list[str]) -> dict[str, int]:
    vols: dict[str, int] = {}
    for raw in items:
        if ":" not in raw:
            raise ValueError(f"Invalid --volume format {raw!r}; expected name:count")
        name, count_str = raw.split(":", 1)
        vols[name.strip()] = int(count_str.strip())
    return vols


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="inbox-doctor", description="Gmail & Enterprise Email Deliverability Doctor")
    sub = p.add_subparsers(dest="command", required=True)

    pa = sub.add_parser("audit", help="Audit domain MX, SPF, DKIM, DMARC, BIMI, MTA-STS, TLS-RPT")
    pa.add_argument("domain")
    pa.add_argument("--selectors", default="", help="Comma-separated custom DKIM selectors")
    pa.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    pa.add_argument("--min-score", type=int, default=70)

    pe = sub.add_parser("check-eml", help="Audit an .eml message file")
    pe.add_argument("path")
    pe.add_argument("--mode", choices=("marketing", "transactional"), default="marketing")
    pe.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    pe.add_argument("--min-score", type=int, default=70)

    pf = sub.add_parser("fix-eml", help="Non-destructively repair an .eml message file")
    pf.add_argument("path")
    pf.add_argument("--out", required=True)
    pf.add_argument("--unsubscribe-url", default="")
    pf.add_argument("--mode", choices=("marketing", "transactional"), default="marketing")

    pd = sub.add_parser("dmarc-report", help="Analyze a DMARC aggregate report (.xml, .xml.gz, .zip)")
    pd.add_argument("path")
    pd.add_argument("--format", choices=("text", "json", "markdown"), default="text")

    pp = sub.add_parser("plan", help="Aggregate subdomain volume and build Gmail bulk/warmup plan")
    pp.add_argument("--domain", required=True)
    pp.add_argument("--volume", action="append", default=[], help="Stream daily volume as name:count")
    pp.add_argument("--spam-rate", type=float, default=0.0)
    pp.add_argument("--warmup-days", type=int, default=14)
    pp.add_argument("--format", choices=("text", "json", "markdown"), default="text")

    ps = sub.add_parser("serve", help="Launch local Dark Web Studio")
    ps.add_argument("--host", default="127.0.0.1")
    ps.add_argument("--port", type=int, default=8794)

    return p


def main(argv: list[str] | None = None, dns_client: DNSClient | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "audit":
        selectors = [s.strip() for s in args.selectors.split(",") if s.strip()]
        res = audit_domain(args.domain, dns_client=dns_client, selectors=selectors or None)
        _emit(res, args.format, _format_audit_text)
        return _exit_code(res, args.min_score)

    if args.command == "check-eml":
        raw = Path(args.path).read_bytes()
        res = audit_eml(raw, mode=args.mode)
        _emit(res, args.format, _format_audit_text)
        return _exit_code(res, args.min_score)

    if args.command == "fix-eml":
        raw = Path(args.path).read_bytes()
        fixed, fixes = fix_eml(raw, unsubscribe_url=args.unsubscribe_url, mode=args.mode)
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(fixed)
        print(f"Wrote repaired message to {out_path} ({len(fixes)} fix(es) applied):")
        for fx in fixes:
            print(f"  - {fx}")
        return 0

    if args.command == "dmarc-report":
        res = analyze_dmarc_report(args.path)
        _emit(res, args.format, _format_dmarc_text)
        return 0

    if args.command == "plan":
        volumes = _parse_volumes(args.volume)
        res = build_gmail_plan(
            domain=args.domain,
            volumes=volumes,
            spam_rate_pct=args.spam_rate,
            warmup_days=args.warmup_days,
        )
        _emit(res, args.format, _format_plan_text)
        return 0

    if args.command == "serve":
        serve(host=args.host, port=args.port)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
