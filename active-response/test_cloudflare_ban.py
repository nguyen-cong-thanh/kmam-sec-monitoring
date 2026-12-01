"""Unit tests for cloudflare-ban.py with the Cloudflare API mocked.

Run: python3 -m unittest active-response/test_cloudflare_ban.py
"""
import importlib.util
import io
import json
import pathlib
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location(
    "cfban", pathlib.Path(__file__).with_name("cloudflare-ban.py"))
cfban = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cfban)

CFG = {"account_id": "acc", "list_id": "lst", "api_token": "tok"}


def execd_msg(command, srcip="203.0.113.7", rule="100111"):
    return json.dumps({"version": 1, "origin": {"name": "node01", "module": "wazuh-execd"},
                       "command": command,
                       "parameters": {"extra_args": [], "program": cfban.NAME,
                                      "alert": {"rule": {"id": rule}, "data": {"srcip": srcip}}}}) + "\n"


def reply(command):
    return json.dumps({"version": 1, "origin": {"name": "node01", "module": "wazuh-execd"},
                       "command": command, "parameters": {}}) + "\n"


class FakeAPI:
    """Records calls to cfban.api and returns canned responses."""

    def __init__(self, items=()):
        self.calls, self.items = [], list(items)

    def __call__(self, cfg, method, path, body=None):
        self.calls.append((method, path, body))
        if path.startswith("/bulk_operations/"):
            return {"success": True, "result": {"status": "completed"}}
        if method == "GET":
            return {"success": True, "result": self.items}
        return {"success": True, "result": {"operation_id": "op1"}}


class CloudflareBanTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.log = pathlib.Path(tmp.name) / "active-responses.log"
        self.log.touch()
        patcher = mock.patch.object(cfban, "LOG", str(self.log))
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_script(self, stdin, fake):
        out = io.StringIO()
        with mock.patch.object(cfban, "api", fake), mock.patch("sys.stdout", out):
            code = cfban.run(io.StringIO(stdin), CFG)
        return code, out.getvalue(), self.log.read_text()

    def test_add_sends_check_keys_then_adds_item(self):
        fake = FakeAPI()
        code, out, log = self.run_script(execd_msg("add") + reply("continue"), fake)
        self.assertEqual(code, 0)
        sent = json.loads(out)
        self.assertEqual(sent["command"], "check_keys")
        self.assertEqual(sent["parameters"]["keys"], ["203.0.113.7"])
        method, path, body = fake.calls[0]
        self.assertEqual((method, path), ("POST", "/lst/items"))
        self.assertEqual(body[0]["ip"], "203.0.113.7")
        self.assertRegex(body[0]["comment"], r"^wazuh rule 100111 at \d{4}-\d\d-\d\dT")
        self.assertEqual(fake.calls[1][1], "/bulk_operations/op1")
        self.assertIn("add 203.0.113.7 (rule 100111): operation completed", log)

    def test_add_aborted_makes_no_api_call(self):
        fake = FakeAPI()
        code, _, log = self.run_script(execd_msg("add") + reply("abort"), fake)
        self.assertEqual(code, 0)
        self.assertEqual(fake.calls, [])
        self.assertIn("aborted", log)

    def test_delete_removes_matching_items_only(self):
        fake = FakeAPI(items=[{"id": "i1", "ip": "203.0.113.7"}, {"id": "i2", "ip": "203.0.113.70"}])
        code, out, log = self.run_script(execd_msg("delete"), fake)
        self.assertEqual(code, 0)
        self.assertEqual(out, "")  # no check_keys on delete
        self.assertEqual(fake.calls[0][:2], ("GET", "/lst/items?search=203.0.113.7"))
        self.assertEqual(fake.calls[1], ("DELETE", "/lst/items", {"items": [{"id": "i1"}]}))
        self.assertIn("delete 203.0.113.7 (rule 100111): operation completed", log)

    def test_delete_when_not_in_list(self):
        fake = FakeAPI(items=[])
        code, _, log = self.run_script(execd_msg("delete"), fake)
        self.assertEqual(code, 0)
        self.assertEqual(len(fake.calls), 1)
        self.assertIn("not in list", log)

    def test_invalid_srcip_is_rejected(self):
        fake = FakeAPI()
        code, out, log = self.run_script(execd_msg("add", srcip="1.2.3.4; rm -rf /"), fake)
        self.assertEqual(code, 1)
        self.assertEqual((out, fake.calls), ("", []))
        self.assertIn("invalid srcip", log)

    def test_api_error_is_logged(self):
        def failing(cfg, method, path, body=None):
            return {"success": False, "errors": [{"code": 10000, "message": "Authentication error"}]}
        code, _, log = self.run_script(execd_msg("add") + reply("continue"), failing)
        self.assertEqual(code, 1)
        self.assertIn("API error", log)


if __name__ == "__main__":
    unittest.main()
