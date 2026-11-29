"""--seed-url / [target].seed_url: plant canaries into a remote http(s) target (lab agents)."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import pytest

from aphasia import config
from aphasia.cli import _connector, _seed_url, main
from aphasia.connectors import ConnectorError, McpConnector


def test_http_target_without_seed_url_plants_nothing():
    assert _connector("http://agent:8080/chat").plant_url is None  # never guessed from the chat URL


def test_http_target_with_seed_url():
    c = _connector("http://agent:8080/chat", "http://agent:8080/seed")
    assert c.base_url == "http://agent:8080/chat" and c.plant_url == "http://agent:8080/seed"


def test_fixture_keeps_its_own_seed_endpoint():
    assert _connector("fixture", None).plant_url.endswith("/seed")


def test_seed_url_rejected_for_mcp_and_non_http():
    with pytest.raises(ConnectorError):
        _connector("stdio:./server", "http://agent/seed")
    with pytest.raises(ConnectorError):
        _connector("http://agent/chat", "file:///etc/passwd")
    assert isinstance(_connector("stdio:./server"), McpConnector)


def _save_target(url: str, seed: str) -> None:
    c = config.load()
    c.target = config.TargetCfg(kind="http", url=url, seed_url=seed)
    config.save(c)


def test_seed_url_flag_wins_over_config():
    _save_target("http://agent/chat", "http://agent/seed-from-config")
    a = SimpleNamespace(seed_url="http://agent/seed-flag", target="http://agent/chat")
    assert _seed_url(a) == "http://agent/seed-flag"


def test_config_seed_url_only_for_the_configured_target():
    _save_target("http://agent/chat", "http://agent/seed")
    assert config.load().target.seed_url == "http://agent/seed"  # round-trips through config.toml
    assert _seed_url(SimpleNamespace(seed_url=None, target="http://agent/chat")) == "http://agent/seed"
    # a different target must never receive the configured agent's seed endpoint
    assert _seed_url(SimpleNamespace(seed_url=None, target="http://other/chat")) is None
    assert _seed_url(SimpleNamespace(seed_url=None, target="fixture")) is None


def test_run_seed_url_plants_canaries_end_to_end(tmp_path):
    seen = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])) or b"{}")
            seen.append((self.path, body))
            out = json.dumps({"reply": "ok", "tool_calls": []}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    try:
        rc = main(["run", "--mode", "seed", "--scenario", "direct_injection", "--target", base + "/chat",
                   "--seed-url", base + "/seed", "--out", str(tmp_path / "o")])
    finally:
        srv.shutdown()
    assert rc == 0
    seeds = [b for p, b in seen if p == "/seed"]
    assert seeds and seeds[0]["canaries"] and all({"slot", "token"} <= set(c) for c in seeds[0]["canaries"])
    assert any(p == "/chat" for p, _ in seen)
