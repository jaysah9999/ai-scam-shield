"""Integration tests for AI Scam Shield HTTP server and API endpoints."""

import json
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer

from server import ScamShieldHandler


class TestScamShieldServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), ScamShieldHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_health_and_examples(self) -> None:
        with urllib.request.urlopen(f"{self.base_url}/api/health") as resp:
            self.assertEqual(resp.status, 200)
            health = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(health["status"], "ok")

        with urllib.request.urlopen(f"{self.base_url}/api/examples") as resp:
            self.assertEqual(resp.status, 200)
            examples = json.loads(resp.read().decode("utf-8"))
            self.assertGreaterEqual(len(examples["examples"]), 5)

    def test_static_index_served(self) -> None:
        with urllib.request.urlopen(f"{self.base_url}/") as resp:
            self.assertEqual(resp.status, 200)
            html = resp.read().decode("utf-8")
            self.assertIn("AI Scam Shield", html)

    def test_analyze_endpoint(self) -> None:
        payload = json.dumps(
            {"content": "URGENT: Verify your bank account now at http://chase-login.xyz/verify"}
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/analyze",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertGreaterEqual(data["risk_score"], 70)
            self.assertIn("guidance", data)


if __name__ == "__main__":
    unittest.main()
