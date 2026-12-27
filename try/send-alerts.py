#!/usr/bin/env python3
"""Sends invented alerts to an Alertfold that is running, to see how they arrive.

    try/send-alerts.py                     the first scenario
    try/send-alerts.py storm attack        two of them, at the same time
    try/send-alerts.py all
    try/send-alerts.py --list

Where they go is up to the configuration of Alertfold: there are some in this folder.
It needs a source of `kind = "events"`, whose token is ALERTFOLD_EVENTS_SECRET, in the
environment or in `.env`.
"""

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from itertools import zip_longest
from pathlib import Path

TOKEN = "ALERTFOLD_EVENTS_SECRET"


# A scenario is a list of steps, and a step is what it says and the events it sends.


def fires(key, nature, severity, title, summary="", service=None, status="firing"):
    return {
        "status": status,
        "key": f"try-{key}",
        "nature": nature,
        "severity": severity,
        "title": title,
        "summary": summary,
        "service": service,
    }


def ends(*keys):
    return [{"status": "resolved", "key": f"try-{key}"} for key in keys]


def happens(key, *details):
    """It has no end. The same one is not told twice, so each time it is another."""
    return fires(f"{key}-{time.time_ns()}", *details, status="notice")


def outage():
    """Two problems that share a message, and end."""
    shop = ("The shop is slow", "It takes 4 seconds to answer", "app-1")
    api = ("The API is down", "It answered 502", "app-2")
    return [
        ("a warning opens", [fires("shop", "outage", "warning", *shop)]),
        ("a critical one joins it", [fires("api", "outage", "critical", *api)]),
        ("one ends", ends("shop")),
        ("the other one ends", ends("api")),
    ]


def worse():
    """A warning that becomes critical: it is told again."""

    def disk(severity, used):
        title = f"The disk of db-1 is {used}% full"
        return fires("disk", "degradation", severity, title, "/var/lib/postgresql", "db-1")

    return [
        ("a warning opens", [disk("warning", 85)]),
        ("it is a bit worse, and still a warning", [disk("warning", 91)]),
        ("it is critical", [disk("critical", 97)]),
        ("it ends", ends("disk")),
    ]


def storm():
    """Twenty problems with the same cause, a few at a time."""
    hosts = ["app-1", "app-2", "db-1", "backup-1"]
    checks = ["does not answer", "has no SSH", "has no metrics", "lost its replica", "is late"]
    every = [
        (f"storm-{host}-{n}", host, f"{host} {check}")
        for n, check in enumerate(checks)
        for host in hosts
    ]
    problems = [
        fires(key, "outage", "critical" if n < 4 else "warning", title, "", host)
        for n, (key, host, title) in enumerate(every)
    ]
    keys = [key for key, _, _ in every]
    return [
        ("four servers go down", problems[:4]),
        ("eight more problems", problems[4:12]),
        ("and another eight", problems[12:]),
        ("half of them end", ends(*keys[:10])),
        ("the rest end", ends(*keys[10:])),
    ]


def flapping():
    """One that ends and comes back, again and again."""
    down = fires("flapping", "outage", "warning", "The VPN of app-2 is down", "", "app-2")
    return [("it opens", [down]), ("it ends", ends("flapping"))] * 3


def attack():
    """A long one, with what could be taken for format or for a mention."""
    summary = "@everyone @here <!channel> **not bold** <https://example.com|not a link>\n"
    summary += "198.51.100.7 tried again & again. " * 150
    title = "Somebody tries *passwords* in edge-1"
    return [
        ("it opens", [fires("attack", "security", "critical", title, summary, "edge-1")]),
        ("it goes on, and nothing changes", []),
        ("it ends", ends("attack")),
    ]


def news():
    """What only happens once, and does not end."""
    release = ("update", "info", "acme/shop 2.5.0 is out", "app-1 has 2.4.1", "app-1")
    flaw = ("vulnerability", "warning", "acme/shop 2.4.1 has 3 known flaws", "", "app-1")
    backup = ("task", "info", "The backup of db-1 is done", "42 GB in 12 minutes", "backup-1")
    return [
        ("a new version", [happens("release", *release)]),
        ("a vulnerability", [happens("flaw", *flaw)]),
        ("a backup", [happens("backup", *backup)]),
    ]


SCENARIOS = {make.__name__: make for make in (outage, worse, storm, flapping, attack, news)}


def main():
    options = arguments()
    token = os.environ.get(TOKEN) or read_env(options.env_file).get(TOKEN)
    if not token:
        sys.exit(f"{TOKEN} is not in the environment or in {options.env_file}")

    opened = {}

    def send(event):
        post(options.url, token, event)
        if event["status"] == "firing":
            opened[event["key"]] = True
        else:
            opened.pop(event["key"], None)

    names = options.scenarios
    try:
        for number, together in enumerate(zip_longest(*(SCENARIOS[name]() for name in names))):
            if number:
                time.sleep(options.pause)
            for name, step in zip(names, together):
                if step:
                    text, events = step
                    print(f"{number + 1}. {name}: {text}", flush=True)
                    for event in events:
                        send(event)
    except KeyboardInterrupt:
        print("\nStopped: what was open ends.")
        for key in list(opened):
            send({"status": "resolved", "key": key})


def arguments():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("scenarios", nargs="*", metavar="scenario", help="or `all`")
    parser.add_argument("--list", action="store_true", help="say which scenarios there are")
    parser.add_argument("--url", default="http://127.0.0.1:8080", help="the default is %(default)s")
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    parser.add_argument("--pause", type=float, default=10, help="seconds between steps")
    options = parser.parse_args()
    if options.list:
        for name, make in SCENARIOS.items():
            print(f"{name:10} {make.__doc__}")
        sys.exit()
    if unknown := set(options.scenarios) - {*SCENARIOS, "all"}:
        parser.error(f"there is no {', '.join(sorted(unknown))}: --list says which there are")
    if "all" in options.scenarios:
        options.scenarios = list(SCENARIOS)
    # Without the repeated ones.
    options.scenarios = list(dict.fromkeys(options.scenarios)) or [next(iter(SCENARIOS))]
    return options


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
