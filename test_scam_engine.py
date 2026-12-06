"""Unit tests for AI Scam Shield detection engine."""

import unittest
from unittest.mock import patch

from scam_engine import (
    analyze_content,
    analyze_single_url,
    combine_scores,
    mask_sensitive,
    validate_gemini_json,
)
from server import call_gemini_deep_analysis


class TestScamEngine(unittest.TestCase):
    def test_bank_sms_phishing(self) -> None:
        msg = (
            "URGENT: Your Chase Bank account has been locked. Verify your identity within 2 hours "
            "or your account will be suspended: http://chase-secure-verify.xyz/login"
        )
        res = analyze_content(msg, content_type="message")
        self.assertGreaterEqual(res["risk_score"], 75)
        self.assertEqual(res["threat_badge"], "critical")
        signal_ids = {s["id"] for s in res["signals"]}
        self.assertIn("urgency_pressure", signal_ids)
        self.assertIn("credential_otp_request", signal_ids)
        self.assertIn("brand_impersonation_chase", signal_ids)

    def test_typosquatted_paypal_url(self) -> None:
        res = analyze_content("https://paypa1-security-check.com/verify-account", content_type="url")
        self.assertGreaterEqual(res["risk_score"], 50)
        signal_ids = {s["id"] for s in res["signals"]}
        self.assertIn("brand_impersonation_paypal", signal_ids)
        self.assertIn("phishing_path_keywords", signal_ids)

    def test_ip_punycode_and_at_url_signals(self) -> None:
        ip_sigs = {s.id for s in analyze_single_url("http://192.168.1.45/bank/login")}
        self.assertIn("ip_address_url", ip_sigs)

        puny_sigs = {s.id for s in analyze_single_url("https://xn--pple-43d.com/signin")}
        self.assertIn("punycode_homoglyph", puny_sigs)

        at_sigs = {s.id for s in analyze_single_url("https://paypal.com@evil-site.xyz/login")}
        self.assertIn("at_symbol_url", at_sigs)

    def test_email_free_provider_spoofing(self) -> None:
        res = analyze_content(
            content="Your FedEx package is held at customs. Confirm your billing details.",
            content_type="email",
            sender="FedEx Support <fedex.notice@gmail.com>",
            subject="Final Notice: Package held",
        )
        self.assertGreaterEqual(res["risk_score"], 70)
        signal_ids = {s["id"] for s in res["signals"]}
        self.assertIn("free_email_brand_spoof", signal_ids)

    def test_fake_job_giftcard_scam(self) -> None:
        res = analyze_content(
            "Congratulations! You've been selected to earn $450 per day! "
            "Pay a small registration fee via Google Play gift card and message me on Telegram. Do not tell anyone.",
            content_type="offer",
        )
        self.assertGreaterEqual(res["risk_score"], 70)
        signal_ids = {s["id"] for s in res["signals"]}
        self.assertIn("upfront_payment_giftcard", signal_ids)
        self.assertIn("secrecy_isolation", signal_ids)

    def test_legitimate_google_alert_low_risk(self) -> None:
        res = analyze_content(
            content=(
                "Hi Alex, your Google Account was just signed in to from a Windows device. "
                "If this was you, you don't need to do anything. Visit https://accounts.google.com directly."
            ),
            content_type="email",
            sender="Google <no-reply@accounts.google.com>",
            subject="New sign-in to your Google Account",
        )
        self.assertLess(res["risk_score"], 15)
        self.assertEqual(res["threat_badge"], "safe")

    def test_empty_input_raises(self) -> None:
        with self.assertRaises(ValueError):
            analyze_content("   ")

    def test_mask_sensitive_preserves_urls(self) -> None:
        raw = (
            "Call +91 9876543210 or email user@example.com. "
            "Your OTP is 482910 for card 4111 2222 3333 4444. "
            "Visit https://chase-verify.xyz/login?id=12345"
        )
        masked = mask_sensitive(raw)
        self.assertIn("[PHONE]", masked)
        self.assertIn("[EMAIL]", masked)
        self.assertIn("[CODE]", masked)
        self.assertIn("[ACCOUNT]", masked)
        self.assertIn("https://chase-verify.xyz/login?id=12345", masked)

    def test_validate_gemini_json_fences_and_clamping(self) -> None:
        raw = '```json\n{"ai_risk": 145, "is_scam": true, "tactic_scores": {"urgency": -10, "greed": 88}, "plain_summary": "Scam", "unknown_field": "ignore"}\n```'
        parsed = validate_gemini_json(raw)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["ai_risk"], 100)
        self.assertEqual(parsed["tactic_scores"]["urgency"], 0)
        self.assertEqual(parsed["tactic_scores"]["greed"], 88)
        self.assertNotIn("unknown_field", parsed)
        self.assertIsNone(validate_gemini_json("not valid json {"))

    def test_combine_scores_disagreement_and_genuine_otp_cap(self) -> None:
        res = combine_scores(rule_score=10, ai_risk=80, content="Hello", urls_found=[])
        self.assertEqual(res["final_risk"], 45)
        self.assertEqual(res["confidence"], "Low")
        self.assertIn("Signals disagree", res["disagreement_note"])

        otp_res = combine_scores(
            rule_score=40,
            ai_risk=60,
            content="Your OTP is 123456. Do not share this code with anyone.",
            urls_found=[],
        )
        self.assertLessEqual(otp_res["final_risk"], 25)

    def test_gemini_timeout_falls_back_gracefully(self) -> None:
        with patch("server.genai.Client", side_effect=TimeoutError("timed out")):
            out, err = call_gemini_deep_analysis(
                content="Test message",
                content_type="message",
                sender="",
                subject="",
                local_result={"risk_score": 20, "signals": []},
                api_key="dummy-key",
            )
            self.assertIsNone(out)
            self.assertEqual(err, "timeout")


if __name__ == "__main__":
    unittest.main()
