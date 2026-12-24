import dataclasses
import hashlib

from starlette.testclient import TestClient

from mcp_bridge.server import Bridge, build_http_app

AUTH = "test-token-for-" + "unit-tests-only"
INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}
HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


def client(settings):
    s = dataclasses.replace(settings, public_host="testserver", token_sha256=hashlib.sha256(AUTH.encode()).hexdigest())
    return TestClient(build_http_app(Bridge(s)))


def test_missing_or_wrong_token_rejected(settings):
    with client(settings) as c:
        assert c.post("/mcp", json=INIT, headers=HEADERS).status_code == 401
        assert c.post("/mcp", json=INIT, headers={**HEADERS, "Authorization": "Bearer wrong"}).status_code == 401
        assert c.get("/other").status_code == 404


def test_valid_token_and_tool_list(settings):
    h = {**HEADERS, "Authorization": f"Bearer {AUTH}"}
    with client(settings) as c:
        r = c.post("/mcp", json=INIT, headers=h)
        assert r.status_code == 200, r.text
        r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, headers=h)
        names = {t["name"] for t in r.json()["result"]["tools"]}
        assert {"list_dir", "read_file", "write_file", "send_message", "ask_agent"} <= names
        r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                 "params": {"name": "read_file", "arguments": {"path": "notes/hello.md"}}}, headers=h)
        text = r.json()["result"]["content"][0]["text"]
        assert "normal text" in text and "correct-horse-battery" not in text


def test_no_token_configured_fails_closed(settings):
    with TestClient(build_http_app(Bridge(settings))) as c:
        assert c.post("/mcp", json=INIT, headers={**HEADERS, "Authorization": "Bearer "}).status_code == 503
