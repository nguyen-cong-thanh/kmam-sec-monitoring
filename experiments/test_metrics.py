"""Run with python3 -W error -m unittest experiments/test_metrics.py."""
import csv
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("metrics.py")
spec = importlib.util.spec_from_file_location("metrics", SCRIPT)
metrics = importlib.util.module_from_spec(spec)
spec.loader.exec_module(metrics)

SRCIP = "203.0.113.7"
HEADER = ("t_utc", "status", "latency_ms", "error")


class MetricsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.run_dir = Path(tmp.name)
        (self.run_dir / "config.txt").write_text(
            f"# Run metadata\nsrcip={SRCIP}\nscenario=S2\n", encoding="utf-8"
        )

    def write_requests(self, rows):
        with (self.run_dir / "attack.csv").open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(HEADER)
            writer.writerows(rows)

    def request(self, second, status="", error=""):
        return (f"2026-11-10T06:51:{second:02d}.000Z", status, "", error)

    def write_alerts(self, *events):
        with (self.run_dir / "alerts.json").open("w", encoding="utf-8") as stream:
            for second, rule, level, srcip in events:
                stream.write(json.dumps({
                    "timestamp": f"2026-11-10T06:51:{second:02d}.000+0000",
                    "rule": {"id": rule, "level": level},
                    "data": {"srcip": srcip},
                }) + "\n")

    def run_cli(self):
        return subprocess.run(
            [sys.executable, "-W", "error", str(SCRIPT), str(self.run_dir)],
            capture_output=True, text=True, check=False,
        )

    def test_cloudflare(self):
        self.write_requests(
            [self.request(i, 401) for i in range(10)]
            + [self.request(i, 401) for i in range(12, 15)]
            + [self.request(15, 403), self.request(16, 403), self.request(19, 401)]
        )
        self.write_alerts((1, "100110", 3, SRCIP), (3, "100110", 3, SRCIP),
                          (10, "100111", 10, SRCIP))
        (self.run_dir / "active-responses.log").write_text(
            f"2026/11/10 06:51:11 cloudflare-ban.py: add {SRCIP}\n"
            f"2026/11/10 06:51:18 cloudflare-ban.py: delete {SRCIP}\n", encoding="utf-8",
        )
        expected = {
            "config": {"srcip": SRCIP, "scenario": "S2"},
            "t0": "2026-11-10T06:51:00.000Z",
            "requests": {"total": 16, "by_status": {"401": 14, "403": 2}, "errors": {}},
            "first_success_s": None,
            "alerts": {"100110": {"count": 2, "level": 3, "first_s": 1},
                       "100111": {"count": 1, "level": 10, "first_s": 10}},
            "alert": {"rule": "100111", "s": 10},
            "ar_add_s": 11,
            "ar_delete_s": 18,
            "block_s": 15,
            "reached_before_block": 13,
            "reached_after_alert": 3,
            "alert_to_block_s": 5,
            "ar_add_to_block_s": 4,
            "unblock_s": 19,
        }
        result = self.run_cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), expected)
        self.assertEqual(
            (self.run_dir / "metrics.json").read_text(encoding="utf-8"),
            result.stdout,
        )

    def test_iptables(self):
        self.write_requests([self.request(0, 401), self.request(2, 429),
                             self.request(3, error="timeout"), self.request(7, 200)])
        self.write_alerts((1, "100101", 10, SRCIP))
        result = metrics.calculate(self.run_dir)
        self.assertEqual(result["requests"], {
            "total": 4, "by_status": {"401": 1, "429": 1, "200": 1}, "errors": {"timeout": 1}
        })
        self.assertEqual(result["block_s"], 3)
        self.assertEqual(result["alert_to_block_s"], 2)
        self.assertEqual(result["reached_before_block"], 1)
        self.assertEqual(result["reached_after_alert"], 0)
        self.assertEqual(result["unblock_s"], 7)
        self.assertEqual(result["first_success_s"], 7)

    def test_low_rate(self):
        self.write_requests([self.request(0, 401), self.request(40, 401)])
        result = metrics.calculate(self.run_dir)
        self.assertEqual(result["requests"], {
            "total": 2, "by_status": {"401": 2}, "errors": {}
        })
        self.assertEqual(result["alerts"], {})
        self.assertEqual(result["alert"], {"rule": None, "s": None})
        for key in ("ar_add_s", "ar_delete_s", "block_s", "alert_to_block_s",
                    "ar_add_to_block_s", "unblock_s"):
            self.assertIsNone(result[key], key)
        self.assertEqual(result["reached_before_block"], 2)
        self.assertEqual(result["reached_after_alert"], 0)

    def test_source_filter_and_firewall_drop(self):
        self.write_requests([self.request(0, 401), self.request(4, 401)])
        self.write_alerts((1, "other", 12, SRCIP + "0"), (2, "100101", 10, SRCIP))
        with (self.run_dir / "active-responses.log").open("w", encoding="utf-8") as stream:
            for second, command, ip in (
                (1, "add", SRCIP + "0"), (2, "delete", SRCIP),
                (3, "add", SRCIP), (5, "delete", SRCIP),
            ):
                event = {"command": command, "parameters": {"alert": {"data": {"srcip": ip}}}}
                stream.write(f"2026/11/10 06:51:{second:02d} firewall-drop: "
                             + json.dumps(event, separators=(",", ":")) + "\n")
        result = metrics.calculate(self.run_dir)
        self.assertEqual(set(result["alerts"]), {"100101"})
        self.assertEqual(result["ar_add_s"], 3)
        self.assertEqual(result["ar_delete_s"], 5)
        self.assertEqual(result["reached_before_block"], 2)
        self.assertEqual(result["reached_after_alert"], 1)

    def test_missing_srcip(self):
        self.write_requests([self.request(0, 401)])
        (self.run_dir / "config.txt").write_text("scenario=S2\n", encoding="utf-8")
        result = self.run_cli()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("config.txt requires a nonempty srcip", result.stderr)

    def test_phase_five_data(self):
        raw = SCRIPT.parent / "results" / "verify-05-cloudflare" / "2026-11-10T065151Z"
        with (raw / "client.csv").open(encoding="utf-8", newline="") as stream:
            rows = list(csv.DictReader(stream))
        self.write_requests((row["t_utc"], row["http_code"], "", "") for row in rows)
        for name in ("alerts.json", "active-responses.log"):
            shutil.copyfile(raw / name, self.run_dir / name)
        (self.run_dir / "config.txt").write_text("srcip=HOME_PUBLIC_IP\n", encoding="utf-8")
        result = metrics.calculate(self.run_dir)
        self.assertEqual(result["alert"], {"rule": "100111", "s": 6.331})
        self.assertEqual(result["alert_to_block_s"], 2.148)
        tenth_failure = metrics.timestamp(rows[9]["t_utc"])
        t0 = metrics.timestamp(result["t0"])
        self.assertAlmostEqual(result["block_s"] - (tenth_failure - t0).total_seconds(), 3.676)
        # Two 405s follow the alert (59.138 and 00.038); the other two precede it.
        self.assertEqual(result["reached_after_alert"], 2)
        self.assertEqual(result["reached_before_block"], 14)
        self.assertEqual(result["unblock_s"], 637.788)


if __name__ == "__main__":
    unittest.main()
