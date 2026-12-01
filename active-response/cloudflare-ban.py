#!/usr/bin/env python3
"""Wazuh Active Response: add/remove the alert's srcip in a Cloudflare IP list.

A WAF custom rule on the zone blocks `ip.src in $kmam_banned` for the lab
hostname, so this script only changes list items.

Install on the agent host:
    install -o root -g wazuh -m 750 cloudflare-ban.py /var/ossec/active-response/bin/
Config (root:wazuh 640), /var/ossec/etc/cloudflare-ban.json:
    {"account_id": "...", "list_id": "...", "api_token": "..."}
"""
import datetime
import ipaddress
import json
import sys
import time
import urllib.error
import urllib.request

CONFIG = "/var/ossec/etc/cloudflare-ban.json"
LOG = "/var/ossec/logs/active-responses.log"
API = "https://api.cloudflare.com/client/v4"
NAME = "active-response/bin/cloudflare-ban.py"


def log(msg):
    with open(LOG, "a") as f:
        f.write(f"{datetime.datetime.now():%Y/%m/%d %H:%M:%S} {NAME}: {msg}\n")


def api(cfg, method, path, body=None):
    req = urllib.request.Request(
        f"{API}/accounts/{cfg['account_id']}/rules/lists{path}",
        data=None if body is None else json.dumps(body).encode(),
        method=method,
        headers={"Authorization": f"Bearer {cfg['api_token']}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as e:
        return json.load(e)


def wait_operation(cfg, op_id, limit=30.0):
    """Poll a bulk list operation; return (status, seconds waited)."""
    start = time.monotonic()
    while True:
        r = api(cfg, "GET", f"/bulk_operations/{op_id}")
        status = (r.get("result") or {}).get("status", "unknown")
        waited = time.monotonic() - start
        if status in ("completed", "failed") or waited > limit:
            return status, waited
        time.sleep(0.5)


def find_items(cfg, ip):
    r = api(cfg, "GET", f"/{cfg['list_id']}/items?search={ip}")
    return [i["id"] for i in r.get("result") or [] if i.get("ip") == ip]


def parse(line):
    """Return (command, srcip, rule_id) from an execd message."""
    msg = json.loads(line)
    alert = msg["parameters"]["alert"]
    return msg["command"], alert.get("data", {}).get("srcip"), alert.get("rule", {}).get("id")


def send(command, parameters):
    print(json.dumps({"version": 1, "origin": {"name": NAME, "module": "active-response"},
                      "command": command, "parameters": parameters}), flush=True)


def run(stdin, cfg):
    command, ip, rule_id = parse(stdin.readline())
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        log(f"invalid srcip {ip!r} (rule {rule_id}), nothing done")
        return 1

    if command == "add":
        # Stateful AR: let execd decide whether this key is already being handled.
        send("check_keys", {"keys": [ip]})
        if json.loads(stdin.readline()).get("command") != "continue":
            log(f"add {ip}: aborted by execd (already banned)")
            return 0
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        r = api(cfg, "POST", f"/{cfg['list_id']}/items",
                [{"ip": ip, "comment": f"wazuh rule {rule_id} at {stamp}"}])
    elif command == "delete":
        ids = find_items(cfg, ip)
        if not ids:
            log(f"delete {ip}: not in list")
            return 0
        r = api(cfg, "DELETE", f"/{cfg['list_id']}/items", {"items": [{"id": i} for i in ids]})
    else:
        log(f"unknown command {command!r}")
        return 1

    if not r.get("success"):
        log(f"{command} {ip}: API error {r.get('errors')}")
        return 1
    status, waited = wait_operation(cfg, r["result"]["operation_id"])
    log(f"{command} {ip} (rule {rule_id}): operation {status} after {waited:.2f}s")
    return 0 if status == "completed" else 1


if __name__ == "__main__":
    with open(CONFIG) as f:
        sys.exit(run(sys.stdin, json.load(f)))
