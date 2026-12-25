"""Unit tests for eml_audit and fix_eml."""

from __future__ import annotations

import unittest

from inbox_doctor.eml_audit import audit_eml, fix_eml


def _codes(res: dict) -> set[str]:
    return {f["code"] for f in res["findings"]}


class TestEmlAudit(unittest.TestCase):
    def test_marketing_missing_rfc8058_and_clip(self) -> None:
        html_pad = "<!-- pad -->\n" * 8000  # ~104 KB
        raw = (
            "From: Sales <sales@acme.com>\n"
            "To: user@gmail.com\n"
            "Subject: HUGE OFFER!! ACT NOW!!\n"
            "Content-Type: text/html; charset=utf-8\n\n"
            f"<html><body><a href='https://bit.ly/x'>https://trusted.com/login</a>{html_pad}</body></html>"
        )
        res = audit_eml(raw, mode="marketing")
        codes = _codes(res)
        self.assertIn("RFC8058_MISSING", codes)
        self.assertIn("GMAIL_CLIP_CRITICAL", codes)
        self.assertIn("MULTIPART_MISSING_TEXT", codes)
        self.assertIn("URL_SHORTENER_USED", codes)
        self.assertIn("ANCHOR_HOST_MISMATCH", codes)
        self.assertIn("SUBJECT_ALL_CAPS", codes)
        self.assertIn("SUBJECT_EXCESS_BANG", codes)
        self.assertEqual(res["estimated_tab"], "Spam Risk")

    def test_transactional_does_not_require_rfc8058(self) -> None:
        raw = (
            "From: Security <no-reply@acme.com>\n"
            "To: user@gmail.com\n"
            "Return-Path: <bounces@acme.com>\n"
            "Date: Fri, 25 Dec 2026 12:00:00 +0000\n"
            "Message-ID: <123@acme.com>\n"
            "DKIM-Signature: v=1; d=acme.com; s=google;\n"
            "Subject: Password reset code\n"
            "Content-Type: text/plain; charset=utf-8\n\n"
            "Your code is 123456.\n"
        )
        res = audit_eml(raw, mode="transactional")
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["grade"], "A")
        self.assertEqual(res["estimated_tab"], "Primary")
        self.assertIn("RFC8058_NOT_REQUIRED_TX", _codes(res))

    def test_fix_eml_improves_broken_message(self) -> None:
        broken = (
            "From: News <news@acme.com>\n"
            "To: reader@gmail.com\n"
            "Subject: Weekly engineering digest\n"
            "Content-Type: text/html; charset=utf-8\n\n"
            "<html><body><p>Hello engineers!</p><p><a href='https://acme.com/u'>Unsubscribe</a></p></body></html>"
        )
        before = audit_eml(broken, mode="marketing")
        self.assertIn("RFC8058_MISSING", _codes(before))
        self.assertIn("MULTIPART_MISSING_TEXT", _codes(before))
        self.assertIn("DATE_MISSING", _codes(before))
        self.assertIn("MESSAGE_ID_MISSING", _codes(before))

        fixed_bytes, fixes = fix_eml(broken, unsubscribe_url="https://acme.com/unsub", mode="marketing")
        self.assertGreaterEqual(len(fixes), 4)
        after = audit_eml(fixed_bytes, mode="marketing")
        self.assertGreater(after["score"], before["score"])
        self.assertEqual(after["critical_count"], 0)
        self.assertIn("RFC8058_OK", _codes(after))
        self.assertIn("MULTIPART_OK", _codes(after))

    def test_dkim_alignment_mismatch(self) -> None:
        raw = (
            "From: Support <help@acme.com>\n"
            "To: user@gmail.com\n"
            "Date: Fri, 25 Dec 2026 12:00:00 +0000\n"
            "Message-ID: <1@acme.com>\n"
            "DKIM-Signature: v=1; d=thirdparty-esp.net; s=s1;\n"
            "Subject: Ticket update\n"
            "Content-Type: text/plain; charset=utf-8\n\n"
            "Your ticket was updated.\n"
        )
        res = audit_eml(raw, mode="transactional")
        self.assertIn("DKIM_UNALIGNED", _codes(res))
        self.assertFalse(res["alignment"]["dkim_aligned"])


if __name__ == "__main__":
    unittest.main()
