"""Test custom-telegram with the Telegram API mocked."""
import importlib.machinery
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import urllib.error

loader = importlib.machinery.SourceFileLoader(
    "custom_telegram", str(Path(__file__).with_name("custom-telegram")))
spec = importlib.util.spec_from_loader(loader.name, loader)
telegram = importlib.util.module_from_spec(spec)
loader.exec_module(telegram)


class CustomTelegramTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        directory = Path(tmp.name)
        self.alert_file = directory / "alert.json"
        self.log_file = directory / "integrations.log"
        self.token = "<bot_token>"
        self.chat_id = "<chat_id>"
        config = directory / "telegram.json"
        config.write_text(json.dumps({"bot_token": self.token, "chat_id": self.chat_id}))
        patcher = mock.patch.multiple(telegram, CONFIG=config, LOG=self.log_file)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.alert = {
            "rule": {"id": "100105", "level": 13, "description": "Login alert"},
            "agent": {"name": "lab"},
            "location": "access.log",
            "timestamp": "2026-12-03T00:00:00Z",
        }

    def run_script(self):
        self.alert_file.write_text(json.dumps(self.alert))
        return telegram.run(["custom-telegram", self.alert_file, "", "", "debug"])

    def read_log(self):
        lines = self.log_file.read_text().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertNotIn(self.token, lines[0])
        return lines[0]

    def test_message_includes_optional_fields(self):
        self.alert["data"] = {"srcip": "203.0.113.7", "dstuser": "admin", "user": "other"}
        self.alert["rule"]["mitre"] = {"id": ["T1110", "T1110.003"]}
        self.assertEqual(telegram.message(self.alert).splitlines(), [
            "[kmam] Wazuh level 13: Login alert", "rule 100105", "srcip 203.0.113.7",
            "user admin", "mitre T1110,T1110.003", "agent lab", "location access.log",
            "time 2026-12-03T00:00:00Z",
        ])
        del self.alert["data"]["dstuser"]
        self.assertIn("user other", telegram.message(self.alert).splitlines())

    def test_message_omits_missing_optional_fields(self):
        self.assertEqual(telegram.message(self.alert).splitlines(), [
            "[kmam] Wazuh level 13: Login alert", "rule 100105", "agent lab",
            "location access.log", "time 2026-12-03T00:00:00Z",
        ])

    def test_message_is_truncated(self):
        self.alert["rule"]["description"] = "á" * 4100
        self.assertEqual(len(telegram.message(self.alert)), 4096)

    def test_request_and_success_log(self):
        with mock.patch("urllib.request.urlopen", return_value=io.BytesIO(b'{"ok": true}')) as send:
            self.assertEqual(self.run_script(), 0)
        request, = send.call_args.args
        self.assertEqual(send.call_args.kwargs["timeout"], 10)
        self.assertIsInstance(send.call_args.kwargs["context"], telegram.ssl.SSLContext)
        self.assertEqual(request.full_url, f"https://api.telegram.org/bot{self.token}/sendMessage")
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.get_header("Content-type"), "application/json")
        self.assertEqual(json.loads(request.data), {
            "chat_id": self.chat_id, "text": telegram.message(self.alert),
        })
        self.assertIn("custom-telegram: sent rule 100105", self.read_log())

    def test_api_failure_omits_response_details(self):
        response = io.BytesIO(json.dumps({"ok": False, "description": self.token}).encode())
        with mock.patch("urllib.request.urlopen", return_value=response):
            self.assertNotEqual(self.run_script(), 0)
        self.assertIn("Telegram returned a failure", self.read_log())

    def test_http_error_omits_url(self):
        error = urllib.error.HTTPError(
            f"https://api.telegram.org/bot{self.token}/sendMessage",
            401, self.token, None, io.BytesIO(),
        )
        with mock.patch("urllib.request.urlopen", side_effect=error):
            self.assertNotEqual(self.run_script(), 0)
        self.assertIn("Telegram HTTP error 401", self.read_log())
