"""Summarize a monitoring run from attack.csv, config.txt and optional logs.

Times are UTC seconds relative to the first CSV timestamp (t0), rounded to
three decimals. Missing events and intervals are null. Requests count all
rows, with separate counts for nonempty status and error values.
first_success_s is the first 200. Alerts are filtered by config.srcip and
grouped by rule ID with count, level and first_s. alert selects the first
alert of level 10 or higher, with null rule and s if absent. ar_add_s and ar_delete_s mark the first add
and the first delete that follows it, from UTC logs with one-second precision.

block_s marks the first 403 or timeout, refused or reset error. A request
counts as reaching the app if its status is present and is neither 403 nor
429. reached_before_block counts those requests before block_s, or through
the end if there is no block. reached_after_alert counts them from the alert
(inclusive) to block_s (exclusive), or to the end if there is no block. It
is zero without an alert. The two *_to_block_s fields measure elapsed time
from the corresponding event to block_s. unblock_s marks the first request
at a later time than block_s that does not satisfy the block condition.
"""
import argparse
import csv
import datetime
import json
import re
from collections import Counter
from pathlib import Path


def timestamp(value):
    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))


def read_alerts(path, srcip):
    if path.exists():
        with path.open(encoding="utf-8") as stream:
            for line in stream:
                if line.strip():
                    alert = json.loads(line)
                    if (alert.get("data") or {}).get("srcip") == srcip:
                        rule = alert["rule"]
                        yield timestamp(alert["timestamp"]), str(rule["id"]), rule["level"]


def read_responses(path, srcip):
    if path.exists():
        ip_token = re.compile(r"(?<![\w.:])" + re.escape(srcip) + r"(?![\w.:])")
        with path.open(encoding="utf-8") as stream:
            for line in stream:
                if not ip_token.search(line):
                    continue
                for command in ("add", "delete"):
                    if f": {command} " in line or re.search(
                        rf'"command"\s*:\s*"{command}"', line
                    ):
                        time = datetime.datetime.strptime(line[:19], "%Y/%m/%d %H:%M:%S")
                        yield time.replace(tzinfo=datetime.timezone.utc), command
                        break


def calculate(run_dir):
    config = {}
    for line in (run_dir / "config.txt").read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            key, value = line.split("=", 1)
            config[key.strip()] = value.strip()
    if not config.get("srcip"):
        raise ValueError("config.txt requires a nonempty srcip")

    with (run_dir / "attack.csv").open(encoding="utf-8", newline="") as stream:
        rows = csv.DictReader(stream)
        required = {"t_utc", "status", "latency_ms", "error"}
        missing = required.difference(rows.fieldnames or [])
        if missing:
            raise ValueError("attack.csv missing columns: " + ", ".join(sorted(missing)))
        first = next(rows, None)
        if first is None:
            raise ValueError("attack.csv contains no requests")

        t0_text = first["t_utc"]
        t0 = timestamp(t0_text)
        requests = [(t0, first["status"], first["error"])]
        requests.extend((timestamp(row["t_utc"]), row["status"], row["error"]) for row in rows)
    requests.sort(key=lambda request: request[0])

    def seconds(end, start=t0):
        if end is not None and start is not None:
            return round((end - start).total_seconds(), 3)
        return None

    alerts = {}
    alert_time = alert_rule = None
    for time, rule, level in sorted(
        read_alerts(run_dir / "alerts.json", config["srcip"]), key=lambda event: event[0]
    ):
        summary = alerts.setdefault(rule, {"count": 0, "level": level, "first_s": seconds(time)})
        summary["count"] += 1
        if alert_time is None and level >= 10:
            alert_time, alert_rule = time, rule

    add_time = delete_time = None
    for time, command in sorted(
        read_responses(run_dir / "active-responses.log", config["srcip"]),
        key=lambda event: event[0],
    ):
        if add_time is None and command == "add":
            add_time = time
        elif add_time is not None and command == "delete":
            delete_time = time
            break

    block_time = unblock_time = success_time = None
    reached_before_block = reached_after_alert = 0
    by_status, errors = Counter(), Counter()
    for time, status, error in requests:
        if status:
            by_status[status] += 1
        if error:
            errors[error] += 1
        if status == "200" and success_time is None:
            success_time = time
        blocked = status == "403" or error in ("timeout", "refused", "reset")
        if blocked and block_time is None:
            block_time = time
        if not blocked and block_time is not None and time > block_time and unblock_time is None:
            unblock_time = time

    for time, status, _ in requests:
        if status and status not in ("403", "429") and (block_time is None or time < block_time):
            reached_before_block += 1
            if alert_time is not None and time >= alert_time:
                reached_after_alert += 1

    return {
        "config": config,
        "t0": t0_text,
        "requests": {"total": len(requests), "by_status": by_status, "errors": errors},
        "first_success_s": seconds(success_time),
        "alerts": alerts,
        "alert": {"rule": alert_rule, "s": seconds(alert_time)},
        "ar_add_s": seconds(add_time),
        "ar_delete_s": seconds(delete_time),
        "block_s": seconds(block_time),
        "reached_before_block": reached_before_block,
        "reached_after_alert": reached_after_alert,
        "alert_to_block_s": seconds(block_time, alert_time),
        "ar_add_to_block_s": seconds(block_time, add_time),
        "unblock_s": seconds(unblock_time),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("run_dir", type=Path)
    args = parser.parse_args()
    try:
        output = json.dumps(calculate(args.run_dir), indent=2)
        (args.run_dir / "metrics.json").write_text(output + "\n", encoding="utf-8")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")
    print(output)


if __name__ == "__main__":
    main()
