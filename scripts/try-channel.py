#!/usr/bin/env python3
"""Sends invented alerts to a real channel, to see how they look there.

    scripts/try-channel.py discord
    scripts/try-channel.py slack --channel C0123456789

It starts an Alertfold of its own, with a new database, and tells it about alerts
that open, change and end. The secret comes from the environment or from `.env`:
DISCORD_WEBHOOK, or SLACK_BOT_AUTH_TOKEN (and SLACK_CHANNEL, instead of --channel).
It is only given to that Alertfold, and never shown.
"""

import argparse
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SECRETS = {"discord": "DISCORD_WEBHOOK", "slack": "SLACK_BOT_AUTH_TOKEN"}

CONFIG = """
listen = "127.0.0.1:{port}"
database = {database}
[web]
url = "http://127.0.0.1:{port}"
no_password = true
[[sources]]
name = "try"
kind = "events"
token = {{ env = "TRY_TOKEN" }}
[[destinations]]
name = "{kind}"
[destinations.{kind}]
{settings}
[destinations.grouping]
update_seconds = 2
"""


def main():
    options = arguments()
    values = {**read_env(options.env_file), **os.environ}
    name = SECRETS[options.kind]
    secret = values.get(name)
    if not secret:
        sys.exit(f"{name} is not in the environment or in {options.env_file}")
    if options.kind == "discord":
        settings = 'webhook_url = { env = "TRY_SECRET" }'
    else:
        channel = options.channel or values.get("SLACK_CHANNEL")
        if not channel:
            sys.exit("Slack needs --channel, or SLACK_CHANNEL")
        settings = f'token = {{ env = "TRY_SECRET" }}\nchannel = {json.dumps(channel)}'

    token = secrets.token_hex(16)
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    # Alertfold gets the secret under another name, and not the rest of them.
    env = {key: value for key, value in os.environ.items() if key not in SECRETS.values()}
    env |= {"TRY_SECRET": secret, "TRY_TOKEN": token, "NO_COLOR": "1"}

    with tempfile.TemporaryDirectory() as folder:
        config = Path(folder, "alertfold.toml")
        database = json.dumps(str(Path(folder, "alerts.db")))
        config.write_text(
            CONFIG.format(port=port, database=database, kind=options.kind, settings=settings)
        )
        log_path = Path(folder, "log")
        with open(log_path, "w") as log:
            command = [binary(options.binary), "--config", config]
            program = subprocess.Popen(command, env=env, stdout=log, stderr=log)
        try:
            server = Server(f"http://127.0.0.1:{port}", token)
            if not server.starts(program):
                sys.exit("Alertfold did not start:\n" + log_path.read_text())
            tell(server, options.pause)
            if sys.stdin.isatty():
                input("The links work until you press Enter. ")
        finally:
            program.terminate()
            program.wait(20)
        report(log_path.read_text())


def arguments():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("kind", choices=SECRETS)
    parser.add_argument("--channel", help="for Slack: the number of the channel")
    parser.add_argument("--env-file", type=Path, default=ROOT / ".env")
    parser.add_argument("--binary", help="an Alertfold that is already built")
    parser.add_argument("--pause", type=float, default=8, help="seconds between steps")
    return parser.parse_args()


def read_env(path):
    values = {}
    if path.is_file():
        for line in path.read_text().splitlines():
            if found := re.fullmatch(r"\s*(?:export\s+)?(\w+)=(.*)", line):
                values[found[1]] = found[2].strip().strip("\"'")
    return values


def binary(given):
    if given:
        return given
    build = ["cargo", "build", "--package", "alertfold", "--message-format", "json"]
    built = subprocess.run(build, cwd=ROOT, stdout=subprocess.PIPE, text=True)
    if built.returncode:
        sys.exit("It does not build")
    made = [json.loads(line).get("executable") for line in built.stdout.splitlines()]
    return next(path for path in reversed(made) if path)


class Server:
    def __init__(self, url, token):
        self.url = url
        self.token = token

    def starts(self, program):
        for _ in range(100):
            if program.poll() is not None:
                return False
            try:
                with urllib.request.urlopen(self.url + "/healthz", timeout=2):
                    return True
            except OSError:
                time.sleep(0.1)
        return False

    def post(self, path, body):
        headers = {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"}
        request = urllib.request.Request(self.url + path, json.dumps(body).encode(), headers)
        with urllib.request.urlopen(request, timeout=10):
            pass

    def fires(self, key, **event):
        self.post("/api/v1/events", {"status": "firing", "key": key, **event})

    def ends(self, key):
        self.post("/api/v1/events", {"status": "resolved", "key": key})


def tell(server, pause):
    def step(text):
        print(text, flush=True)

    step("1. A warning opens.")
    server.fires(
        "shop",
        title="The shop is slow",
        summary="It takes 4 seconds to answer",
        severity="warning",
        nature="outage",
        service="app-1",
    )
    time.sleep(pause)
    step("2. Somebody is on it: the same message changes.")
    server.post("/api/v1/incidents/1/actions", {"action": "acknowledge"})
    time.sleep(pause)
    step("3. A long one of security: it is cut, it has no format, and it mentions nobody.")
    server.fires(
        "scan",
        title="Somebody tries *passwords* in edge-1",
        summary="@everyone @here <!channel> **not bold** <https://example.com|not a link>\n"
        + "198.51.100.7 tried again & again. " * 150,
        severity="critical",
        nature="security",
        service="edge-1",
    )
    time.sleep(pause)
    step("4. Another outage: a new message has both, and the first one goes away.")
    server.fires(
        "api",
        title="The API is down",
        summary="It answered 502",
        severity="critical",
        nature="outage",
        service="app-2",
    )
    time.sleep(pause)
    step("5. All of them end: the messages change, and there are no new ones.")
    for key in ("shop", "scan", "api"):
        server.ends(key)
    time.sleep(pause)


def report(log):
    problems = [line for line in log.splitlines() if " WARN " in line or " ERROR " in line]
    if problems:
        sys.exit("\n".join(["Alertfold had problems:", *problems]))
    print("Alertfold sent all of it without problems. Now look at the channel.")


if __name__ == "__main__":
    main()
