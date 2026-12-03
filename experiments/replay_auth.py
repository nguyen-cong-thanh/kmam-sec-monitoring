"""Append synthetic login_failed events from several IPs to the app's auth.json.

Simulates a distributed attack on one account (scenario S5, rule 100121) without
extra machines: lines use the Go app's format plus "replay": true, and source
IPs from 198.51.100.0/24 (documentation range). Only detection is evaluated;
nothing is blocked, since no traffic is sent.

Run on the server as the owner of the log directory (uid 65532, which has no
passwd entry, hence setpriv rather than sudo -u); the replay schedule
(UTC time, srcip) is written to stdout as CSV. That uid cannot read the home
directory, so run a copy from /tmp:
    install -m 644 experiments/replay_auth.py /tmp/replay_auth.py
    sudo setpriv --reuid=65532 --regid=65532 --clear-groups \
        python3 /tmp/replay_auth.py --user admin --ips 6 --count 12 --interval 1 \
        > experiments/results/<scenario>/<run>/replay.csv
    rm /tmp/replay_auth.py
"""
import argparse
import datetime
import json
import sys
import time

LOG = "/var/log/kmam/app/auth.json"


def line(user, ip, now):
    # Same keys and order as the app's slog.JSONHandler output.
    return json.dumps({"time": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "level": "INFO",
                       "msg": "login_failed", "user": user, "srcip": ip, "replay": True},
                      separators=(",", ":"))


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--user", default="admin")
    p.add_argument("--ips", type=int, default=6, help="number of source IPs (1-254)")
    p.add_argument("--count", type=int, default=12, help="number of events")
    p.add_argument("--interval", type=float, default=1.0, help="seconds between events")
    p.add_argument("--log", default=LOG)
    a = p.parse_args()
    if not 1 <= a.ips <= 254:
        p.error("--ips must be 1-254")

    print("t_utc,srcip")
    with open(a.log, "a") as f:
        for i in range(a.count):
            ip = f"198.51.100.{i % a.ips + 1}"  # round-robin, so consecutive events differ
            now = datetime.datetime.now(datetime.timezone.utc)
            f.write(line(a.user, ip, now) + "\n")
            f.flush()
            print(f"{now:%Y-%m-%dT%H:%M:%S.%f}Z,{ip}", flush=True)
            if i < a.count - 1:
                time.sleep(a.interval)


if __name__ == "__main__":
    sys.exit(main())
