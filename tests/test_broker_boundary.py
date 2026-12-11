"""The loopback relay and the server-side Tier-2 proof, with synthetic keys and data."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from dashboard import tier2
from dashboard.broker import create_broker, require_loopback
from dashboard.server import create_app

ROOT = Path(__file__).resolve().parents[1]
KEY = "synthetic-tier2-key-0123456789abcdef"
BROKER_TOKEN = "synthetic-broker-token-0123456789abcdef"
SERVICE_TOKEN = "synthetic-service-token-0123456789abcdef"
AUTH = {"Authorization": f"Bearer {BROKER_TOKEN}"}


@pytest.fixture
def configured(monkeypatch):
    monkeypatch.setenv("DRIVESCAN_BROKER_TOKEN", BROKER_TOKEN)
    monkeypatch.setenv("DRIVESCAN_SERVICE_TOKEN", SERVICE_TOKEN)
    monkeypatch.setenv("DRIVESCAN_TIER2_HMAC_KEY", KEY)


def test_signature_covers_every_part_and_is_single_use():
    key = KEY.encode()
    headers = tier2.sign(key, "POST", "/api/databases", "a=1", b"{}", now=1000)
    verifier = tier2.Verifier()

    def check(method="POST", path="/api/databases", query="a=1", body=b"{}", now=1000, use=key):
        return verifier.problem(use, headers, method, path, query, body, now=now)

    assert check(method="GET") == "bad_signature"
    assert check(path="/api/secrets") == "bad_signature"
    assert check(query="a=2") == "bad_signature"
    assert check(body=b"{ }") == "bad_signature"
    assert check(use=b"x" * 40) == "bad_signature"
    assert check(now=1000 + tier2.MAX_SKEW_SECONDS + 1) == "stale"
    assert check(use=b"") == "no_signing_key"
    assert check() is None
    assert check() == "replayed"
    assert tier2.Verifier().problem(key, {}, "POST", "/api/databases", "", b"") == "missing_or_malformed"


def test_short_keys_are_not_used(monkeypatch):
    monkeypatch.setenv("DRIVESCAN_TIER2_HMAC_KEY", "short")
    assert tier2.tier2_key() == b""


@pytest.mark.parametrize("path", ["/api/databases", "/api/databases/", "/api/recommendations/7/execute"])
def test_tier2_routes(path):
    assert tier2.is_tier2("post", path)
    assert not tier2.is_tier2("GET", path)


@pytest.mark.parametrize("host", ["0.0.0.0", "100.85.253.44", "192.168.1.50", "example.com", ""])
def test_only_loopback_is_accepted(host):
    with pytest.raises(ValueError):
        require_loopback(host)
    with pytest.raises(ValueError):
        create_broker(f"http://{host}:8460")


@pytest.mark.parametrize(
    "method,path,headers,status",
    [
        ("GET", "/api/files", {}, 401),
        ("GET", "/api/files", {"Authorization": "Bearer wrong"}, 401),
        ("GET", "/api/files", {"x-drivescan-token": SERVICE_TOKEN}, 401),
        ("GET", "/", AUTH, 404),
        ("GET", "/api/files/1", AUTH, 404),
        ("DELETE", "/api/files", AUTH, 404),
        ("GET", "/api/scans/%2e%2e/status", AUTH, 404),
        ("POST", "/api/databases", AUTH, 403),
        ("POST", "/api/databases", {**AUTH, "x-drivescan-tier": "2"}, 403),
    ],
)
def test_broker_refusals_never_reach_the_scanner(configured, method, path, headers, status):
    # Nothing listens on the upstream port: a forwarded request would be a 502.
    client = TestClient(create_broker("http://127.0.0.1:1"))
    assert client.request(method, path, headers=headers).status_code == status


def test_broker_forwards_only_with_a_scanner_token(configured, monkeypatch):
    client = TestClient(create_broker("http://127.0.0.1:1"))
    assert client.get("/api/files", headers=AUTH).status_code == 502
    monkeypatch.setenv("DRIVESCAN_SERVICE_TOKEN", "")
    assert client.get("/api/files", headers=AUTH).status_code == 503


def test_broker_without_its_own_token_refuses_everyone(configured, monkeypatch):
    monkeypatch.setenv("DRIVESCAN_BROKER_TOKEN", "")
    client = TestClient(create_broker("http://127.0.0.1:1"))
    assert client.get("/api/files", headers={"Authorization": "Bearer "}).status_code == 401


def test_scanner_itself_requires_the_signature_once_a_key_is_set(tmp_path, configured, monkeypatch):
    client = TestClient(create_app(db_path=tmp_path / "t.db", enforce_access=False))
    body = json.dumps({"limit": 5}).encode()
    headers = {"content-type": "application/json"}
    assert client.post("/api/databases", content=body, headers=headers).status_code == 403
    signed = {**headers, **tier2.sign(KEY.encode(), "POST", "/api/databases", "", body)}
    reply = client.post("/api/databases", content=body, headers=signed)
    assert reply.status_code == 200 and "databases" in reply.json()
    assert client.post("/api/databases", content=body, headers=signed).status_code == 403

    monkeypatch.delenv("DRIVESCAN_TIER2_HMAC_KEY")
    assert client.post("/api/databases", content=body, headers=headers).status_code == 200


def _free_port() -> int:
    with socket.socket() as handle:
        handle.bind(("127.0.0.1", 0))
        return handle.getsockname()[1]


def _call(url: str, headers: dict, data: bytes | None = None) -> int:
    request = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=10) as reply:
            return reply.status
    except urllib.error.HTTPError as error:
        return error.code


def test_real_processes_end_to_end(tmp_path):
    scanner_port, broker_port = _free_port(), _free_port()
    env = {
        **os.environ,
        "DRIVESCAN_BROKER_TOKEN": BROKER_TOKEN,
        "DRIVESCAN_SERVICE_TOKEN": SERVICE_TOKEN,
        "DRIVESCAN_TIER2_HMAC_KEY": KEY,
        "DRIVESCAN_TRUSTED_CLIENTS": "192.0.2.1",  # loopback is not implicitly trusted
        "DRIVESCAN_BROKER_PORT": str(broker_port),
        "DRIVESCAN_BROKER_UPSTREAM": f"http://127.0.0.1:{scanner_port}",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    app = (
        "import uvicorn; from dashboard.server import create_app; "
        f"uvicorn.run(create_app(db_path={str(tmp_path / 'e2e.db')!r}, enforce_access=True), "
        f"host='127.0.0.1', port={scanner_port}, log_level='warning')"
    )
    processes = [
        subprocess.Popen([sys.executable, "-c", app], cwd=ROOT, env=env),
        subprocess.Popen([sys.executable, "-m", "dashboard.broker"], cwd=ROOT, env=env),
    ]
    try:
        broker = f"http://127.0.0.1:{broker_port}"
        deadline = time.monotonic() + 60
        while True:
            try:
                if _call(f"{broker}/health", {}) == 200:
                    break
            except OSError:
                pass
            assert time.monotonic() < deadline, "broker and scanner did not become ready"
            time.sleep(0.25)

        scanner = f"http://127.0.0.1:{scanner_port}"
        assert _call(f"{scanner}/api/storage/summary", {}) == 403
        assert _call(f"{broker}/api/storage/summary", {}) == 401
        assert _call(f"{broker}/api/storage/summary", AUTH) == 200
        body = b'{"limit": 5}'
        headers = {**AUTH, "content-type": "application/json"}
        assert _call(f"{broker}/api/databases", headers, body) == 403
        signed = {**headers, **tier2.sign(KEY.encode(), "POST", "/api/databases", "", body)}
        assert _call(f"{broker}/api/databases", signed, body) == 200
        assert _call(f"{broker}/api/databases", signed, body) == 403
    finally:
        for process in processes:
            process.terminate()
        for process in processes:
            process.wait(timeout=20)
