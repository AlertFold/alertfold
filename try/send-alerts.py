#!/usr/bin/env python3
"""Sends invented alerts to an Alertfold that is running, to see how they arrive.

    try/send-alerts.py
    try/send-alerts.py --url http://127.0.0.1:8099

They open, share a message and end. Where they go is up to its configuration: there
is one for each channel in this folder. It needs a source of `kind = "events"`, whose
token is ALERTFOLD_EVENTS_SECRET, in the environment or in `.env`.
"""

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

TOKEN = "ALERTFOLD_EVENTS_SECRET"

SHOP = {
    "key": "try-shop",
    "title": "The shop is slow",
    "summary": "It takes 4 seconds to answer",
    "severity": "warning",
    "nature": "outage",
    "service": "app-1",
}
SCAN = {
    "key": "try-scan",
    "title": "Somebody tries *passwords* in edge-1",
    "summary": "@everyone @here <!channel> **not bold** <https://example.com|not a link>\n"
    + "198.51.100.7 tried again & again. " * 150,
    "severity": "critical",
    "nature": "security",
    "service": "edge-1",
}
API = {
    "key": "try-api",
    "title": "The API is down",
    "summary": "It answered 502",
    "severity": "critical",
    "nature": "outage",
    "service": "app-2",
}
STEPS = [
    ("A warning opens.", SHOP),
    ("A long one of security: it is cut, has no format and mentions nobody.", SCAN),
    ("Another outage: with `grouping`, one message has both.", API),
]


def main():
    options = arguments()
    token = os.environ.get(TOKEN) or read_env(options.env_file).get(TOKEN)
    if not token:
        sys.exit(f"{TOKEN} is not in the environment or in {options.env_file}")

    def send(status, event):
        post(options.url, token, {"status": status, **event})

    opened = []
    try:
        for number, (text, event) in enumerate(STEPS, 1):
            send("firing", event)
            opened.append(event)
            print(f"{number}. {text}", flush=True)
            time.sleep(options.pause)
        print(f"{len(STEPS) + 1}. All of them end: the messages change.")
    except KeyboardInterrupt:
        print("\nStopped: what was open ends.")
    finally:
        for event in opened:
            send("resolved", {"key": event["key"], "title": event["title"]})


def arguments():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--url", default="http://127.0.0.1:8080", help="the default is %(default)s")
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    parser.add_argument("--pause", type=float, default=10, help="seconds between steps")
    return parser.parse_args()


def read_env(path):
    values = {}
    if path.is_file():
        for line in path.read_text().splitlines():
            if found := re.fullmatch(r"\s*(?:export\s+)?(\w+)=(.*)", line):
                values[found[1]] = found[2].strip().strip("\"'")
    return values


def post(url, token, event):
    request = urllib.request.Request(
        url.rstrip("/") + "/api/v1/events",
        json.dumps(event).encode(),
        {"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=10):
            pass
    except urllib.error.HTTPError as error:
        sys.exit(f"Alertfold answered {error.code}: {error.read().decode()}")
    except OSError as error:
        sys.exit(f"Alertfold does not answer in {url}: {error}")


if __name__ == "__main__":
    main()
