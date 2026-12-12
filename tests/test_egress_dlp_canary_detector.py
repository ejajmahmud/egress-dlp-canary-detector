import contextlib
import io
import json
import unittest
from egress_dlp_canary_detector import (
    DLPError,
    EgressAction,
    EgressDLPGate,
    FindingType,
    is_valid_luhn,
    is_valid_us_ssn,
    scan_egress_payload,
)
from egress_dlp_canary_detector.cli import main


class TestEgressDLPCanaryDetector(unittest.TestCase):
    def test_allows_clean_outbound_payload(self):
        payload = {"url": "https://api.example.com/status", "body": {"id": "req-1001", "count": 42}}
        report = scan_egress_payload(payload)
        self.assertTrue(report.clean)
        self.assertEqual(report.action, EgressAction.ALLOW)

    def test_detects_registered_and_auto_canary_tokens_and_blocks(self):
        gate = EgressDLPGate(canary_tokens=["MY_SECRET_CANARY_XYZ"])
        payload = {"msg": "dump MY_SECRET_CANARY_XYZ and CANARY_AGENT_778899"}
        report = gate.scan(payload)
        self.assertEqual(report.action, EgressAction.BLOCK)
        self.assertEqual(report.finding_count, 2)
        self.assertTrue(all(f.finding_type == FindingType.CANARY_TOKEN for f in report.findings))
        self.assertNotIn("MY_SECRET_CANARY_XYZ", report.redacted_payload["msg"])

    def test_detects_api_secrets_and_pem_private_key(self):
        pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtestkeybody\n-----END RSA PRIVATE KEY-----"
        payload = {"auth": "ghp_1234567890abcdef1234567890abcdef1234", "key": pem}
        report = scan_egress_payload(payload)
        types = {f.finding_type for f in report.findings}
        self.assertIn(FindingType.API_SECRET, types)
        self.assertIn(FindingType.PRIVATE_KEY, types)
        self.assertEqual(report.action, EgressAction.BLOCK)

    def test_luhn_pan_validation_avoids_false_positive_on_random_digits(self):
        self.assertTrue(is_valid_luhn("4111-1111-1111-1111"))
        self.assertFalse(is_valid_luhn("4111-1111-1111-1112"))
        report = scan_egress_payload({"order_id": "4111111111111112", "card": "4111-1111-1111-1111"})
        self.assertEqual(report.finding_count, 1)
        self.assertEqual(report.findings[0].field_path, "$.card")
        self.assertEqual(report.findings[0].finding_type, FindingType.CREDIT_CARD_PAN)

    def test_ssn_validation_filters_invalid_area_and_serial(self):
        self.assertTrue(is_valid_us_ssn("123-45-6789"))
        self.assertFalse(is_valid_us_ssn("000-45-6789"))
        self.assertFalse(is_valid_us_ssn("666-45-6789"))
        report = scan_egress_payload("bad=000-12-3456 good=123-45-6789")
        self.assertEqual(report.finding_count, 1)
        self.assertEqual(report.findings[0].finding_type, FindingType.US_SSN)
        self.assertEqual(report.action, EgressAction.REDACT)

    def test_high_entropy_token_and_invalid_gate_config(self):
        tok = "Z9x8C7v6B5n4M3k2J1h0G9f8D7s6A5p4"
        report = scan_egress_payload({"token": tok})
        self.assertEqual(report.finding_count, 1)
        self.assertEqual(report.findings[0].finding_type, FindingType.HIGH_ENTROPY)

        with self.assertRaises(DLPError):
            EgressDLPGate(entropy_threshold=-1.0)

    def test_cli_demo_and_fail_on_finding(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(["--fail-on-finding"])
        self.assertEqual(rc, 1)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["action"], "block")
        self.assertGreaterEqual(data["finding_count"], 2)
