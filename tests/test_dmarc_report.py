"""Unit tests for dmarc_report (.xml, .xml.gz, .zip)."""

from __future__ import annotations

import gzip
import io
import unittest
import zipfile
from pathlib import Path

from inbox_doctor.dmarc_report import analyze_dmarc_report

SAMPLE_XML = Path(__file__).resolve().parents[1] / "examples" / "sample_dmarc_report.xml"


class TestDmarcReport(unittest.TestCase):
    def test_parse_xml_file(self) -> None:
        res = analyze_dmarc_report(SAMPLE_XML)
        self.assertEqual(res["reports_parsed"], 1)
        self.assertEqual(res["total_messages"], 1510)
        self.assertEqual(res["dmarc_pass_count"], 1200)
        self.assertAlmostEqual(res["dmarc_pass_rate_pct"], 79.47, places=2)
        self.assertEqual(res["shadow_it_count"], 2)
        self.assertEqual(res["failing_sources"][0]["source_ip"], "198.51.100.42")
        self.assertEqual(res["failing_sources"][0]["count"], 215)
        self.assertIn("unaligned-crm.example", res["failing_sources"][0]["remediation"])

    def test_parse_gzip_bytes(self) -> None:
        gz = gzip.compress(SAMPLE_XML.read_bytes())
        res = analyze_dmarc_report(gz, filename="google!acme.xml.gz")
        self.assertEqual(res["total_messages"], 1510)
        self.assertEqual(res["shadow_it_count"], 2)

    def test_parse_zip_bytes(self) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("report1.xml", SAMPLE_XML.read_bytes())
            zf.writestr("report2.xml", SAMPLE_XML.read_bytes())
        res = analyze_dmarc_report(buf.getvalue(), filename="bundle.zip")
        self.assertEqual(res["reports_parsed"], 2)
        self.assertEqual(res["total_messages"], 3020)
        # Failing sources merged across identical IP/header_from/spf/dkim keys
        self.assertEqual(res["failing_sources"][0]["count"], 430)


if __name__ == "__main__":
    unittest.main()
