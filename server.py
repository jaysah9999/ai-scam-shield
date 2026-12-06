"""
AI Scam Shield - Backend Web Server & API.

Serves the web application and provides /api/analyze, /api/examples, and /api/health.
Supports zero-dependency local AI/heuristic analysis and optional Gemini API enrichment.
"""

from __future__ import annotations

import json
import os
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from google import genai
from google.genai import types

from scam_engine import (
    _determine_threat_level,
    analyze_content,
    combine_scores,
    mask_sensitive,
    validate_gemini_json,
)

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

SAMPLE_SCENARIOS: list[dict[str, str]] = [
    {
        "id": "bank_sms_phish",
        "label": "Bank SMS Phishing",
        "content_type": "message",
        "sender": "",
        "subject": "",
        "content": (
            "URGENT: Your Chase Bank account has been temporarily locked due to unauthorized login detected. "
            "Verify your identity within 2 hours or your account will be permanently suspended: "
            "http://chase-secure-verify.xyz/login"
        ),
    },
    {
        "id": "fake_delivery_email",
        "label": "Fake Delivery Email",
        "content_type": "email",
        "sender": "FedEx Express Support <fedex.delivery.notice@gmail.com>",
        "subject": "Final Notice: Package held at customs - Action required",
        "content": (
            "Dear Customer,\n\nYour package is held due to an incomplete address and unpaid customs fee ($2.99). "
            "Confirm your billing details today to reschedule delivery: https://bit.ly/3xFakeParcel"
        ),
    },
    {
        "id": "typosquat_url",
        "label": "Typosquatted PayPal URL",
        "content_type": "url",
        "sender": "",
        "subject": "",
        "content": "https://paypa1-security-check.com/verify-account/wallet",
    },
    {
        "id": "job_crypto_scam",
        "label": "Fake Remote Job / Crypto Offer",
        "content_type": "offer",
        "sender": "",
        "subject": "",
        "content": (
            "Congratulations! You've been selected for a remote data-entry role paying $450 per day! "
            "No experience needed, 100% guaranteed income. To unlock your starter kit, pay a small registration fee "
            "via USDT or Google Play gift card and message me on Telegram immediately. Do not tell anyone."
        ),
    },
    {
        "id": "safe_legit_notice",
        "label": "Legitimate Security Alert",
        "content_type": "email",
        "sender": "Google <no-reply@accounts.google.com>",
        "subject": "New sign-in to your Google Account",
        "content": (
            "Hi Alex, your Google Account was just signed in to from a Windows device. "
            "If this was you, you don't need to do anything. If not, visit https://accounts.google.com "
            "directly to review your security activity."
        ),
    },
]


def _classify_ai_error(exc: Exception) -> str:
    msg = str(exc).lower()
    if isinstance(exc, TimeoutError) or "timeout" in msg or "timed out" in msg:
        return "timeout"
    if "404" in msg or "not found" in msg:
        return "http_404"
    if "401" in msg or "403" in msg or "api key" in msg or "permission" in msg or "unauthenticated" in msg:
        return "auth_failed"
    if "429" in msg or "quota" in msg or "rate" in msg:
        return "rate_limit"
    return type(exc).__name__.lower()


def ping_gemini(api_key: str) -> bool:
    """Cheap Gemini reachability ping for /api/health."""
    if not api_key:
        return False
    try:
        client = genai.Client()
        client.models.generate_content(
            model="gemini-3.5-flash",
            contents="ping",
        )
        return True
    except Exception as exc:
        print(f"[ScamShield] Gemini health ping failed: {type(exc).__name__}: {exc}")
        return False


def call_gemini_deep_analysis(
    content: str,
    content_type: str,
    sender: str,
    subject: str,
    local_result: dict[str, Any],
    api_key: str,
) -> tuple[dict[str, Any] | None, str | None]:
    """Call Gemini (gemini-3.5-flash) via google-genai SDK with masked content. 12s timeout."""
    if not api_key:
        return None, "no_key"

    masked_content = mask_sensitive(content)
    masked_sender = mask_sensitive(sender) if sender else "N/A"
    masked_subject = mask_sensitive(subject) if subject else "N/A"
    rule_signals_summary = [
        f"{s['title']} ({s['severity']})" for s in local_result.get("signals", [])
    ]

    prompt = (
        f"Content Type: {content_type}\n"
        f"Sender: {masked_sender}\n"
        f"Subject: {masked_subject}\n"
        f"Masked Content:\n{masked_content}\n\n"
        f"Rule Engine Score: {local_result['risk_score']}/100\n"
        f"Rule Signals: {rule_signals_summary}\n\n"
        "Return ONLY valid JSON matching this exact schema:\n"
        '{"ai_risk":0-100,"is_scam":true/false,'
        '"manipulation_tactics":["urgency","fear","authority","greed","secrecy","technical_deception"],'
        '"tactic_scores":{"urgency":0-100,"fear_authority":0-100,"greed":0-100,"secrecy":0-100,"technical_deception":0-100},'
        '"plain_summary":"2-3 simple sentences explaining why",'
        '"suspicious_phrases":["exact phrases from the message"],'
        '"what_to_do":["short actionable steps"],'
        '"language":"en|hi|hinglish"}\n'
        "Answer plain_summary and what_to_do in the same language as the message."
    )

    try:
        client = genai.Client()
        response = client.models.generate_content(
            model="gemini-3.5-flash",
            contents=prompt,
            config=types.GenerateContentConfig(
                system_instruction="You are a scam-analysis assistant for Indian users. Reply with JSON only, no markdown.",
                temperature=0.2,
                response_mime_type="application/json",
            ),
        )
        parsed = validate_gemini_json(response.text or "")
        if parsed is None:
            print("[ScamShield] Gemini error: ValueError: invalid JSON returned by model")
            return None, "invalid_json"
        return parsed, None
    except Exception as exc:
        print(f"[ScamShield] Gemini error: {type(exc).__name__}: {exc}")
        return None, _classify_ai_error(exc)


class ScamShieldHandler(SimpleHTTPRequestHandler):
    """HTTP handler serving static frontend and JSON API endpoints."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, directory=str(STATIC_DIR), **kwargs)

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/api/health":
            api_key = os.environ.get("GEMINI_API_KEY", "").strip()
            reachable = ping_gemini(api_key) if api_key else False
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "service": "AI Scam Shield",
                    "gemini_env_configured": bool(api_key),
                    "gemini_reachable": reachable,
                },
            )
            return

        if self.path == "/api/examples":
            self._send_json(HTTPStatus.OK, {"examples": SAMPLE_SCENARIOS})
            return

        if self.path == "/":
            self.path = "/index.html"
        super().do_GET()

    def do_POST(self) -> None:
        if self.path not in ("/api/analyze", "/api/analyze-batch"):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length"})
            return

        if length <= 0 or length > 100_000:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Request body must be between 1 and 100,000 bytes."},
            )
            return

        try:
            raw = self.rfile.read(length).decode("utf-8")
            body = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON payload."})
            return

        if self.path == "/api/analyze-batch":
            items = body.get("items", [])
            if not isinstance(items, list) or not items:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Provide a non-empty list of items."})
                return
            results = []
            for raw_item in items[:25]:
                text_item = str(raw_item).strip()
                if not text_item:
                    continue
                try:
                    res = analyze_content(content=text_item, content_type="auto")
                    results.append({
                        "input": text_item,
                        "risk_score": res["risk_score"],
                        "threat_level": res["threat_level"],
                        "threat_badge": res["threat_badge"],
                        "scam_type": res["scam_type"],
                        "signals_count": len(res["signals"]),
                    })
                except ValueError:
                    continue
            self._send_json(HTTPStatus.OK, {"results": results})
            return

        content = str(body.get("content", ""))
        content_type = str(body.get("content_type", "auto"))
        sender = str(body.get("sender", ""))
        subject = str(body.get("subject", ""))
        api_key = os.environ.get("GEMINI_API_KEY", "").strip()

        try:
            result = analyze_content(
                content=content,
                content_type=content_type,
                sender=sender,
                subject=subject,
            )
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        rule_score = result["risk_score"]
        ai_insight = None
        ai_error: str | None = "no_key"
        if api_key:
            ai_insight, ai_error = call_gemini_deep_analysis(
                content=content,
                content_type=result["detected_type"],
                sender=sender,
                subject=subject,
                local_result=result,
                api_key=api_key,
            )

        ai_risk = ai_insight["ai_risk"] if ai_insight else None
        combined = combine_scores(
            rule_score=rule_score,
            ai_risk=ai_risk,
            content=content,
            urls_found=result.get("urls_found", []),
        )
        final_risk = combined["final_risk"]
        threat_level, threat_badge = _determine_threat_level(final_risk)

        result["rule_score"] = rule_score
        result["ai_risk"] = ai_risk
        result["risk_score"] = final_risk
        result["threat_level"] = threat_level
        result["threat_badge"] = threat_badge
        result["confidence"] = combined["confidence"]
        result["disagreement_note"] = combined["disagreement_note"]
        result["engine"] = "hybrid" if ai_insight else "rules_only"
        if result["engine"] == "rules_only" and ai_error:
            result["ai_error"] = ai_error
        result["ai_insight"] = ai_insight

        if ai_insight and ai_insight.get("tactic_scores"):
            ts = ai_insight["tactic_scores"]
            result["tactic_scores"] = {
                "Urgency": ts.get("urgency", 0),
                "Fear & Authority": ts.get("fear_authority", 0),
                "Greed / Lure": ts.get("greed", 0),
                "Secrecy": ts.get("secrecy", 0),
                "Technical Deception": ts.get("technical_deception", 0),
            }

        self._send_json(HTTPStatus.OK, result)

    def log_message(self, format: str, *args: Any) -> None:
        # Keep console output clean and readable
        print(f"[ScamShield] {self.address_string()} - {format % args}")


def run_server(host: str = "0.0.0.0", port: int = 8765) -> None:
    server = ThreadingHTTPServer((host, port), ScamShieldHandler)
    print(f"AI Scam Shield running at http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down AI Scam Shield...")
    finally:
        server.server_close()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8765"))
    run_server(port=port)
