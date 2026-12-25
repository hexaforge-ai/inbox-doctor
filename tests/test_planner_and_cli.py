"""Unit tests for planner, CLI exit codes/formats, and Dark Web Studio HTTP API."""

from __future__ import annotations

import contextlib
import io
import json
import threading
import unittest
import urllib.request
from pathlib import Path

from inbox_doctor.cli import main as cli_main
from inbox_doctor.dns_client import MockDNSClient
from inbox_doctor.planner import build_gmail_plan
from inbox_doctor.web_ui import create_server

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class TestPlannerCliWeb(unittest.TestCase):
    def test_planner_bulk_threshold_and_spam_bands(self) -> None:
        safe = build_gmail_plan("acme.com", {"tx": 1000, "news": 1200}, spam_rate_pct=0.05, warmup_days=10)
        self.assertEqual(safe["bulk_status"], "under_bulk_threshold")
        self.assertEqual(safe["spam_band"], "safe")

        warn = build_gmail_plan("acme.com", {"tx": 2200, "news": 3400}, spam_rate_pct=0.18, warmup_days=14)
        self.assertEqual(warn["total_daily_volume"], 5600)
        self.assertEqual(warn["bulk_status"], "bulk_sender_permanent")
        self.assertEqual(warn["spam_band"], "warning")

        crit = build_gmail_plan("acme.com", {"tx": 4000}, spam_rate_pct=0.35, warmup_days=12)
        self.assertEqual(crit["bulk_status"], "approaching_bulk_threshold")
        self.assertEqual(crit["spam_band"], "critical_penalty")

        # Monotonic warmup schedule ending at target volume
        limits = [d["recommended_daily_limit"] for d in warn["warmup_schedule"]]
        self.assertEqual(len(limits), 14)
        self.assertEqual(limits[-1], 5600)
        self.assertTrue(all(limits[i] <= limits[i + 1] for i in range(len(limits) - 1)))

    def test_cli_exit_codes_and_formats(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc_tx = cli_main(["check-eml", str(EXAMPLES / "sample_clean_tx.eml"), "--mode", "transactional", "--format", "json"])
        self.assertEqual(rc_tx, 0)
        parsed = json.loads(buf.getvalue())
        self.assertGreaterEqual(parsed["score"], 90)

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc_bad = cli_main(["check-eml", str(EXAMPLES / "sample_broken_promo.eml"), "--format", "markdown"])
        self.assertEqual(rc_bad, 3)
        self.assertIn("RFC 8058", buf.getvalue())

        mock_dns = MockDNSClient(
            {
                ("warn.com", "MX"): ["10 mail.warn.com."],
                ("warn.com", "TXT"): ["v=spf1 ~all"],
                ("_dmarc.warn.com", "TXT"): ["v=DMARC1; p=none"],
            }
        )
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc_warn = cli_main(["audit", "warn.com", "--format", "json"], dns_client=mock_dns)
        self.assertEqual(rc_warn, 2)

    def test_web_studio_endpoints(self) -> None:
        mock_dns = MockDNSClient(
            {
                ("studio.com", "MX"): ["1 aspmx.l.google.com."],
                ("studio.com", "TXT"): ["v=spf1 include:_spf.google.com ~all"],
                ("_dmarc.studio.com", "TXT"): ["v=DMARC1; p=reject; pct=100; rua=mailto:d@studio.com"],
            }
        )
        server = create_server(host="127.0.0.1", port=0, dns_client=mock_dns)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        base = f"http://127.0.0.1:{port}"
        try:
            with urllib.request.urlopen(f"{base}/health", timeout=5) as r:
                health = json.loads(r.read().decode())
                self.assertTrue(health["ok"])
            with urllib.request.urlopen(f"{base}/", timeout=5) as r:
                html = r.read().decode()
                self.assertIn("inbox-doctor Studio", html)

            def post_json(path: str, payload: dict) -> dict:
                req = urllib.request.Request(
                    f"{base}{path}",
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return json.loads(resp.read().decode())

            aud = post_json("/api/audit-domain", {"domain": "studio.com"})
            self.assertEqual(aud["domain"], "studio.com")
            self.assertEqual(aud["mx"]["provider"], "Google Workspace")

            chk = post_json("/api/check-eml", {"raw": "From: a@b.com\nSubject: Hi\n\nHello", "mode": "marketing"})
            self.assertIn("score", chk)

            dmarc = post_json("/api/dmarc-report", {"xml": (EXAMPLES / "sample_dmarc_report.xml").read_text(encoding="utf-8")})
            self.assertEqual(dmarc["total_messages"], 1510)

            plan = post_json("/api/plan", {"domain": "studio.com", "volumes": {"tx": 3000, "news": 2500}, "spam_rate_pct": 0.04})
            self.assertEqual(plan["total_daily_volume"], 5500)
        finally:
            server.shutdown()
            server.server_close()
            t.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
