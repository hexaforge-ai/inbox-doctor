# inbox-doctor

**Zero-dependency Gmail & Enterprise Email Deliverability Doctor — SPF 10-lookup & DKIM key-size auditor, RFC 8058 / 102 KB clip `.eml` optimizer, DMARC XML Shadow-IT analyzer, and CI gate.**

<p align="left">
  <a href="https://github.com/hexaforge-ai/inbox-doctor/actions"><img src="https://img.shields.io/github/actions/workflow/status/hexaforge-ai/inbox-doctor/ci.yml?branch=main&label=CI" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-3776ab.svg" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/dependencies-0-brightgreen.svg" alt="Zero Dependencies">
  <a href="https://buymeacoffee.com/hexaforge"><img src="https://img.shields.io/badge/Buy%20Me%20a%20Coffee-support-FFDD00?logo=buymeacoffee&logoColor=black" alt="Buy Me a Coffee"></a>
</p>

## The Corporate & Gmail Pain Points Solved

Since Google (Gmail), Yahoo, and Microsoft enforced mandatory sender authentication and bulk-sender rules (5,000+ msgs/day across a domain and all its subdomains), teams hit the same silent inbox-killing bugs:

1. **SPF 10-Lookup Overflow (`PermError`)** — adding one more SaaS `include:` silently breaks every outbound email.
2. **Weak or Missing DKIM Keys** — legacy 1024-bit RSA keys instead of Gmail's recommended 2048-bit RSA (or Ed25519).
3. **Missing / Misconfigured DMARC, BIMI, MTA-STS & TLS-RPT** — missing `_dmarc` causes hard rejections; missing `rua=` leaves teams blind to spoofing.
4. **Missing RFC 8058 One-Click Unsubscribe** — marketing mail without `List-Unsubscribe` (`https://`) + `List-Unsubscribe-Post: List-Unsubscribe=One-Click` gets throttled or junked.
5. **Gmail 102 KB HTML Clipping** — heavy HTML templates truncate the footer, unsubscribe link, and open-tracking pixel.
6. **Shadow IT SaaS Sprawl** — CRMs, helpdesks, and billing tools send unaligned email from your domain and fail DMARC silently.
7. **Unmonitored Subdomain Volume & Spam Rate Spikes** — crossing `5,000/day` triggers permanent bulk-sender rules; hitting `0.30%` spam rate in Postmaster Tools blocks delivery.

**`inbox-doctor` diagnoses and auto-fixes all 7 in pure Python 3.10+ stdlib** — zero pip dependencies, zero third-party telemetry, ready for local debugging, CI gates, and a built-in Dark Web Studio.

---

## Features

- **Live DNS Deliverability Auditor (`audit`)**: Pure-stdlib DNS-over-HTTPS (`dns.google` + `cloudflare-dns.com` fallback). Checks MX provider detection, recursive SPF lookup count with cycle protection, exact ASN.1 DER RSA DKIM bit-length extraction, Ed25519 & revoked key detection, DMARC, BIMI prerequisites, MTA-STS, TLS-RPT, and generates ready-to-paste DNS fixes plus a 3-stage DMARC rollout plan.
- **`.eml` Optimizer & Auto-Fixer (`check-eml`, `fix-eml`)**: Checks RFC 8058 headers, Gmail 102 KB HTML clipping, `multipart/alternative` presence, URL shorteners, bare IP links, phishing anchor-host mismatches, `From`/`Return-Path`/`Reply-To`/`Message-ID`/`DKIM-Signature` alignment, `Authentication-Results`, and Gmail Primary vs Promotions tab signals. `fix-eml` repairs missing headers and generates a clean `text/plain` sibling part non-destructively.
- **DMARC Aggregate Report Shadow-IT Analyzer (`dmarc-report`)**: Parses `.xml`, `.xml.gz`, and `.zip` reports, calculates DMARC/SPF/DKIM pass rates, and ranks failing SaaS/IP sources with specific remediation steps.
- **Gmail Bulk-Sender & Warmup Planner (`plan`)**: Aggregates volume across subdomains, evaluates Google Postmaster spam rate bands (`< 0.10%` safe, `0.10%–0.29%` warning, `>= 0.30%` critical), designs subdomain isolation, and outputs a smooth day-by-day warmup ramp.
- **Dark Web Studio (`serve`)**: Local-only control plane at `http://127.0.0.1:8794` with 4 interactive tabs.
- **CI / Pre-Send Exit Codes**: `0` (pass), `2` (warning or score below `--min-score`), `3` (critical Gmail blocker).

---

## 30-Second Quickstart

```bash
git clone https://github.com/hexaforge-ai/inbox-doctor.git
cd inbox-doctor

# 1. Audit a domain via live DNS-over-HTTPS
PYTHONPATH=src python3 -m inbox_doctor audit google.com --selectors 20230601

# 2. Check an intentionally broken marketing email
PYTHONPATH=src python3 -m inbox_doctor check-eml examples/sample_broken_promo.eml

# 3. Auto-fix RFC 8058 headers + add missing text/plain fallback
PYTHONPATH=src python3 -m inbox_doctor fix-eml examples/sample_broken_promo.eml \
  --out /tmp/fixed_promo.eml \
  --unsubscribe-url https://example.com/unsubscribe

# 4. Find Shadow-IT senders inside a DMARC aggregate report
PYTHONPATH=src python3 -m inbox_doctor dmarc-report examples/sample_dmarc_report.xml

# 5. Build a Gmail bulk-sender & warmup plan
PYTHONPATH=src python3 -m inbox_doctor plan --domain acme.com \
  --volume tx:2200 --volume marketing:3400 --spam-rate 0.16

# 6. Launch the Dark Web Studio
PYTHONPATH=src python3 -m inbox_doctor serve --port 8794
```

You can also install it locally as a CLI package:

```bash
pip install -e .
inbox-doctor --help
```

---

## CLI Reference

| Command | Purpose |
| --- | --- |
| `audit <domain> [--selectors s1,s2] [--format text\|json\|markdown] [--min-score 70]` | Audit MX, recursive SPF lookups, DKIM key sizes, DMARC, BIMI, MTA-STS, TLS-RPT |
| `check-eml <path> [--mode marketing\|transactional] [--format text\|json\|markdown] [--min-score 70]` | Check RFC 8058, 102 KB Gmail clip, alignment, phishing links, Primary vs Promotions signals |
| `fix-eml <path> --out <out.eml> [--unsubscribe-url https://...] [--mode marketing\|transactional]` | Non-destructively repair missing headers and add `text/plain` multipart fallback |
| `dmarc-report <path> [--format text\|json\|markdown]` | Parse `.xml`, `.xml.gz`, or `.zip` DMARC reports and rank Shadow-IT failing sources |
| `plan --domain <domain> [--volume name:count ...] [--spam-rate 0.05] [--warmup-days 14] [--format text\|json\|markdown]` | Aggregate subdomain volume, evaluate Postmaster spam bands, and build a warmup ramp |
| `serve [--host 127.0.0.1] [--port 8794]` | Launch the local zero-dependency Dark Web Studio |

---

## GitHub Actions CI Gate Example

```yaml
- name: Verify outbound email templates
  env:
    PYTHONPATH: src
  run: |
    python3 -m inbox_doctor check-eml templates/welcome.eml --mode transactional --min-score 85
    python3 -m inbox_doctor check-eml templates/newsletter.eml --mode marketing --min-score 80
```

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Passed with no critical Gmail blockers and score >= `--min-score` |
| `2` | Warnings present or score fell below `--min-score` |
| `3` | Critical Gmail / RFC deliverability blocker detected |

---

## License

MIT License © 2026 [HexaForge](https://github.com/hexaforge-ai)
