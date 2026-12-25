"""Unit tests for domain_audit (MX, recursive SPF, ASN.1 DKIM bits, DMARC, BIMI, TLS)."""

from __future__ import annotations

import base64
import unittest

from inbox_doctor.dns_client import MockDNSClient
from inbox_doctor.domain_audit import audit_domain, extract_rsa_key_bits


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(value)) + value


def _fake_rsa_spki_b64(bits: int) -> str:
    """Build a syntactically valid ASN.1 DER SubjectPublicKeyInfo with an exact modulus bit size."""
    modulus_int = (1 << (bits - 1)) | 1  # exact `bits`-bit odd modulus
    mod_bytes = modulus_int.to_bytes((bits + 7) // 8, "big")
    if mod_bytes[0] & 0x80:
        mod_bytes = b"\x00" + mod_bytes
    rsa_pub = _der_tlv(0x30, _der_tlv(0x02, mod_bytes) + _der_tlv(0x02, b"\x01\x00\x01"))
    alg_id = _der_tlv(0x30, b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00")
    bit_string = _der_tlv(0x03, b"\x00" + rsa_pub)
    spki = _der_tlv(0x30, alg_id + bit_string)
    return base64.b64encode(spki).decode("ascii")


def _codes(res: dict) -> set[str]:
    return {f["code"] for f in res["findings"]}


class TestDomainAudit(unittest.TestCase):
    def test_extract_rsa_key_bits_exact(self) -> None:
        self.assertEqual(extract_rsa_key_bits(_fake_rsa_spki_b64(1024)), 1024)
        self.assertEqual(extract_rsa_key_bits(_fake_rsa_spki_b64(2048)), 2048)
        self.assertIsNone(extract_rsa_key_bits("not-valid-base64!!!"))

    def test_healthy_domain_scores_a(self) -> None:
        dns = MockDNSClient(
            {
                ("acme.com", "MX"): ["1 aspmx.l.google.com."],
                ("acme.com", "TXT"): ["v=spf1 include:_spf.google.com -all"],
                ("_spf.google.com", "TXT"): ["v=spf1 ip4:192.0.2.0/24 ~all"],
                ("google._domainkey.acme.com", "TXT"): [f"v=DKIM1; k=rsa; p={_fake_rsa_spki_b64(2048)}"],
                ("_dmarc.acme.com", "TXT"): ["v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@acme.com"],
                ("default._bimi.acme.com", "TXT"): ["v=BIMI1; l=https://acme.com/logo.svg;"],
                ("_mta-sts.acme.com", "TXT"): ["v=STSv1; id=20261225;"],
                ("_smtp._tls.acme.com", "TXT"): ["v=TLSRPTv1; rua=mailto:tls@acme.com"],
            }
        )
        res = audit_domain("acme.com", dns_client=dns)
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["grade"], "A")
        self.assertEqual(res["mx"]["provider"], "Google Workspace")
        self.assertEqual(res["spf"]["lookup_count"], 1)
        codes = _codes(res)
        self.assertIn("DKIM_KEY_OK", codes)
        self.assertIn("DMARC_ENFORCED_OK", codes)
        self.assertIn("BIMI_OK", codes)
        self.assertIn("MTA_STS_OK", codes)
        self.assertIn("TLS_RPT_OK", codes)

    def test_spf_multiple_and_lookup_overflow(self) -> None:
        includes = " ".join(f"include:s{i}.example" for i in range(1, 13))
        dns = MockDNSClient(
            {
                ("bad.com", "MX"): ["10 mail.bad.com."],
                ("bad.com", "TXT"): [
                    f"v=spf1 {includes} +all",
                    "v=spf1 include:other.example ~all",
                ],
                ("_dmarc.bad.com", "TXT"): [],
            }
        )
        res = audit_domain("bad.com", dns_client=dns)
        codes = _codes(res)
        self.assertIn("SPF_MULTIPLE", codes)
        self.assertIn("SPF_LOOKUP_OVERFLOW", codes)
        self.assertIn("SPF_PASS_ALL", codes)
        self.assertIn("DMARC_MISSING", codes)
        self.assertGreater(res["spf"]["lookup_count"], 10)
        self.assertTrue(len(res["dns_fixes"]) >= 2)

    def test_spf_cycle_and_ptr(self) -> None:
        dns = MockDNSClient(
            {
                ("cyc.com", "MX"): ["10 mail.cyc.com."],
                ("cyc.com", "TXT"): ["v=spf1 include:a.cyc.com ptr ?all"],
                ("a.cyc.com", "TXT"): ["v=spf1 include:cyc.com ~all"],
                ("_dmarc.cyc.com", "TXT"): ["v=DMARC1; p=none"],
            }
        )
        res = audit_domain("cyc.com", dns_client=dns)
        codes = _codes(res)
        self.assertIn("SPF_CYCLE", codes)
        self.assertIn("SPF_DEPRECATED_PTR", codes)
        self.assertIn("SPF_NEUTRAL_ALL", codes)
        self.assertIn("DMARC_NONE_NO_RUA", codes)

    def test_dkim_1024_ed25519_revoked_and_bimi_prereq(self) -> None:
        dns = MockDNSClient(
            {
                ("k.com", "MX"): ["10 mail.k.com."],
                ("k.com", "TXT"): ["v=spf1 ~all"],
                ("s1._domainkey.k.com", "TXT"): [f"v=DKIM1; k=rsa; p={_fake_rsa_spki_b64(1024)}"],
                ("s2._domainkey.k.com", "TXT"): ["v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="],
                ("old._domainkey.k.com", "TXT"): ["v=DKIM1; k=rsa; p="],
                ("_dmarc.k.com", "TXT"): ["v=DMARC1; p=none; rua=mailto:d@k.com"],
                ("default._bimi.k.com", "TXT"): ["v=BIMI1; l=https://k.com/logo.svg;"],
            }
        )
        res = audit_domain("k.com", dns_client=dns, selectors=["old"])
        codes = _codes(res)
        self.assertIn("DKIM_KEY_1024", codes)
        self.assertIn("DKIM_ED25519_OK", codes)
        self.assertIn("DKIM_REVOKED", codes)
        self.assertIn("BIMI_DMARC_PREREQ", codes)


if __name__ == "__main__":
    unittest.main()
