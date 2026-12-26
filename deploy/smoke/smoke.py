#!/usr/bin/env python3
"""Bring up the whole compose stack in a throwaway project and use it from outside.

    deploy/smoke/smoke.py [--port-base 18080] [--no-build] [--keep]

Generates its own secrets, talks to the stack only through published ports, and
removes its containers, volumes and image afterwards. Needs Docker with Compose
and Python 3.9+, nothing else.
"""

import argparse
import base64
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

from turn import TurnClient

ROOT = pathlib.Path(__file__).resolve().parents[2]
PROJECT = "bysyc-smoke"


class Stack:
    def __init__(self, env_file, port_base):
        self.proxy_port = port_base
        self.s3_port = port_base + 2
        self.turn_port = port_base + 3
        self.origin = f"http://localhost:{self.proxy_port}"
        self.command = [
            "docker", "compose", "--project-name", PROJECT, "--env-file", str(env_file),
            "-f", str(ROOT / "docker-compose.yml"),
            "-f", str(ROOT / "deploy/smoke/docker-compose.smoke.yml"),
        ]  # fmt: skip
        # Variables in the caller's shell would win over the env file.
        self.env = {
            k: v for k, v in os.environ.items() if k in ("PATH", "HOME") or k.startswith("DOCKER_")
        }
        subprocess.run([ROOT / "deploy/init-env.sh", env_file], check=True)
        with open(env_file, "a", encoding="utf-8") as env:
            env.write(
                f"PROXY_PORT={self.proxy_port}\n"
                f"HTTP_PORT={port_base + 1}\n"
                f"S3_PORT={self.s3_port}\n"
                f"TURN_PORT={self.turn_port}\n"
                f"TURN_MIN_PORT={port_base + 10}\n"
                f"TURN_MAX_PORT={port_base + 20}\n"
                f"TURN_ADDR=localhost:{self.turn_port}\n"
                f"S3_PUBLIC_ENDPOINT={self.origin}\n"
                "TRUSTED_PROXY_HOPS=1\n"
            )

    def compose(self, *args, **kwargs):
        return subprocess.run([*self.command, *args], env=self.env, **kwargs)

    def exec(self, service, *args):
        """Run a command in a service; returns (exit code, stdout)."""
        done = self.compose("exec", "-T", service, *args, stdout=subprocess.PIPE, text=True)
        return done.returncode, done.stdout.strip()


def docker(*args):
    return subprocess.run(
        ["docker", *args], stdout=subprocess.PIPE, text=True, check=True
    ).stdout.strip()


def http(method, url, body=None, token=None, headers=None):
    """Returns (status, body); HTTP errors are results, not exceptions."""
    headers = dict(headers or {})
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if isinstance(body, dict):
        body = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def api(stack, method, path, body=None, token=None):
    status, reply = http(method, stack.origin + path, body, token)
    assert status == 200, f"{method} {path}: HTTP {status} {reply[:200]!r}"
    return json.loads(reply)


def expect(what, actual, *wanted):
    assert actual in wanted, f"{what}: expected {' or '.join(map(repr, wanted))}, got {actual!r}"
    print(f"  ok: {what}", flush=True)


def check_accounts(stack):
    """Register two accounts through the proxy, each with a minted invite."""
    expect("healthz through the proxy", http("GET", stack.origin + "/healthz"), (200, b"ok"))
    accounts = []
    for name in ("smoke_a", "smoke_b"):
        _, invite = stack.exec("server", "bysyc-server", "make-invite")
        assert invite.isalnum(), "make-invite must print the bare code on stdout"
        accounts.append(
            api(stack, "POST", "/auth/register", {
                "username": name,
                "password": base64.b64encode(os.urandom(18)).decode(),
                "invite_code": invite,
                "identity_key": base64.b64encode(os.urandom(32)).decode(),
            })  # fmt: skip
        )
    expect("registered with minted invites", len(accounts), 2)
    return accounts


def check_attachments(stack, token):
    """Upload and download through the presigned URLs clients get."""

    def reserve(size):
        return api(stack, "POST", "/attachments", {
            "name": "blob",
            "size": size,
            "nonce": base64.b64encode(os.urandom(12)).decode(),
        }, token)  # fmt: skip

    sized = reserve(100)["upload_url"]
    expect("upload larger than declared is refused", http("PUT", sized, bytes(101))[0], 403)
    expect("upload smaller than declared is refused", http("PUT", sized, bytes(99))[0], 403)

    blob = os.urandom(6 * 1024 * 1024)
    created = reserve(len(blob))
    upload = created["upload_url"]
    assert upload.startswith(stack.origin + "/"), "upload URL is not on the public endpoint"
    expect("presigned upload", http("PUT", upload, blob)[0], 200)

    attachment = created["attachment"]["id"]
    download = api(stack, "GET", f"/attachments/{attachment}/download-url", token=token)["url"]
    status, body = http("GET", download)
    expect("presigned download returns the same bytes", (status, body == blob), (200, True))

    # A server-side upload goes over the internal endpoint instead.
    image = b"RIFF\x24\0\0\0WEBPVP8 " + os.urandom(64)
    stored = json.loads(http("POST", stack.origin + "/attachments/image", image, token)[1])
    url = api(stack, "GET", f"/attachments/{stored['attachment']['id']}/download-url", token=token)
    expect("image stored by the server", http("GET", url["url"]), (200, image))

    path = download.split("?")[0][len(stack.origin) :]
    gateway = f"http://localhost:{stack.s3_port}"
    expect("proxy keeps unsigned requests from the gateway", http("GET", stack.origin + path)[0], 404)
    expect("gateway refuses an unsigned download", http("GET", gateway + path)[0], 403)
    expect("gateway refuses an unsigned listing", http("GET", gateway + "/bysyc")[0], 403)
    expect("gateway refuses an unsigned upload", http("PUT", gateway + path, b"x")[0], 403)


def check_turn(stack, accounts):
    """The credentials work, and the relay reaches other clients but nothing private."""
    clients = []
    for account in accounts:
        info = api(stack, "GET", "/turn", token=account["token"])
        expect("TURN url", info["urls"], [f"turn:localhost:{stack.turn_port}"])
        owner = info["username"].split(":")[1]
        expect("TURN username names the account", owner, str(account["account"]["id"]))
        clients.append(
            TurnClient("127.0.0.1", stack.turn_port, info["username"], info["credential"])
        )
    a, b = clients
    forged = TurnClient("127.0.0.1", stack.turn_port, a.username.decode(), "forged")
    expect("TURN refuses a wrong credential", forged.allocate()[0], 401)

    (code_a, relay_a), (code_b, relay_b) = a.allocate(), b.allocate()
    expect("TURN accepts the minted credentials", (code_a, code_b), (0, 0))
    expect("relay to relay is permitted", (a.permit(*relay_b), b.permit(*relay_a)), (0, 0))
    a.send(relay_b, b"over the relay")
    expect("relay to relay delivers", b.receive(), b"over the relay")

    _, address = stack.exec("coturn", "hostname", "-i")
    gateway = address.rsplit(".", 1)[0] + ".1"
    for peer in (gateway, "10.0.0.1", "172.17.0.1", "192.168.0.1", "100.64.0.1", "169.254.169.254"):
        expect(f"relay refuses private peer {peer}", a.permit(peer), 403)


def check_isolation(stack):
    code, reply = stack.exec("redis", "env", "-u", "REDISCLI_AUTH", "redis-cli", "ping")
    expect("Redis refuses unauthenticated access", reply.split()[0], "NOAUTH")
    expect("Redis accepts the password", stack.exec("redis", "redis-cli", "ping")[1], "PONG")
    engine = docker("info", "--format", "{{.OperatingSystem}}")
    for source, target, port in (
        ("coturn", "server", 8080),
        ("coturn", "redis", 6379),
        ("coturn", "seaweedfs", 8333),
        ("seaweedfs", "postgres", 5432),
        ("seaweedfs", "redis", 6379),
        ("redis", "postgres", 5432),
    ):
        if source in ("coturn", "seaweedfs") and engine == "OrbStack":
            # Their networks are not internal, and unlike Docker Engine,
            # OrbStack routes from those to any other bridge.
            print(f"  SKIPPED on OrbStack: {source} cannot reach {target}", flush=True)
            continue
        # By address, so this does not pass merely because DNS is separate.
        container = stack.compose(
            "ps", "-q", target, stdout=subprocess.PIPE, text=True, check=True
        ).stdout.strip()
        networks = json.loads(docker("inspect", "-f", "{{json .NetworkSettings.Networks}}", container))
        for network in networks.values():
            code, _ = stack.exec(source, "nc", "-z", "-w2", network["IPAddress"], str(port))
            assert code != 0, f"{source} can reach {target}:{port}"
        print(f"  ok: {source} cannot reach {target}", flush=True)


def check_rate_limit(stack):
    """The limit is keyed on the address the proxy saw, not on one a client claims."""
    statuses = [
        http(
            "POST", stack.origin + "/auth/login",
            {"username": "smoke_a", "password": "not the password"},
            headers={"X-Forwarded-For": f"203.0.113.{n}"},
        )[0]
        for n in range(6)
    ]  # fmt: skip
    expect("login rate limit ignores a forged X-Forwarded-For", statuses[-1], 429)


def run(stack, build):
    if build:
        stack.compose("build", "server", check=True)
    stack.compose("up", "-d", "--no-build", "--wait", "--wait-timeout", "180", check=True)
    accounts = check_accounts(stack)
    check_attachments(stack, accounts[0]["token"])
    check_turn(stack, accounts)
    check_isolation(stack)
    check_rate_limit(stack)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port-base", type=int, default=18080, help="uses the 21 ports from here")
    parser.add_argument("--no-build", action="store_true", help="reuse the image from a --keep run")
    parser.add_argument("--keep", action="store_true", help="leave the stack running")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as directory:
        stack = Stack(pathlib.Path(directory) / "env", args.port_base)
        cleanup = ["down", "--volumes", "--remove-orphans"]
        stack.compose(*cleanup, check=True)  # leftovers of an interrupted run
        try:
            run(stack, build=not args.no_build)
        except (AssertionError, OSError, subprocess.CalledProcessError) as error:
            print(f"SMOKE TEST FAILED: {error}", file=sys.stderr)
            stack.compose("ps", "--all")
            stack.compose("logs", "--no-color", "--tail", "60")
            return 1
        finally:
            if not args.keep:
                stack.compose(*cleanup, "--rmi", "local")
    print("smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
