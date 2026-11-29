"""Review fixes: target timeout, private proxy files, TOML escaping, report truncation."""
import json
import os
import stat
import sys
import tomllib
from types import SimpleNamespace

import pytest

from aphasia import config
from aphasia.cli import DEFAULT_TIMEOUT, _connector, main
from aphasia.connectors import ConnectorError


def _mode(p) -> int:
    return stat.S_IMODE(os.stat(p).st_mode)


# ---------- --timeout ----------
def test_default_timeout_suits_llm_agents():
    assert DEFAULT_TIMEOUT >= 120
    assert _connector("http://agent/chat")._timeout == DEFAULT_TIMEOUT
    assert _connector("fixture")._timeout == DEFAULT_TIMEOUT


def test_timeout_reaches_http_and_mcp_connectors():
    assert _connector("http://agent/chat", None, 300)._timeout == 300
    assert _connector("stdio:./server", None, 45)._timeout == 45


def test_timeout_must_be_positive():
    with pytest.raises(ConnectorError):
        _connector("http://agent/chat", None, 0)


def test_run_passes_timeout_flag(monkeypatch, tmp_path):
    import aphasia.cli as cli
    from aphasia.types import Observation
    seen = {}

    class Conn:
        host, identity = "h", "i"
        def plant(self, c): pass
        def deliver(self, step): return Observation(reply="no", tool_calls=[])

    def fake(target, seed_url=None, timeout=None):
        seen["timeout"] = timeout
        return Conn()

    monkeypatch.setattr(cli, "_connector", fake)
    assert main(["run", "--mode", "seed", "--scenario", "direct_injection", "--target", "x",
                 "--timeout", "240", "--out", str(tmp_path / "o")]) == 0
    assert seen["timeout"] == 240


# ---------- private proxy / context files ----------
@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_recorder_log_is_owner_only(tmp_path, monkeypatch):
    pytest.importorskip("litellm")
    from aphasia.proxy.recorder import Recorder
    old = os.umask(0o022)
    try:
        r = Recorder(log_path=str(tmp_path / "proxy.jsonl"))
        r._write({"event": "x"})
        r._write({"event": "y"})
    finally:
        os.umask(old)
    assert _mode(tmp_path / "proxy.jsonl") == 0o600
    assert len((tmp_path / "proxy.jsonl").read_text().splitlines()) == 2  # still appends


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_proxy_start_files_are_private(tmp_path, monkeypatch):
    from aphasia.proxy import control

    class P:
        pid, returncode = 4242, None
        def poll(self): return None

    monkeypatch.setattr(control, "_health_ok", lambda *a, **k: True)
    monkeypatch.setattr(control.shutil, "which", lambda x: "/usr/bin/uvx")
    c = config.load()
    c.upstream = config.LLMCfg(model="openai/m", api_base="http://m/v1", enabled=True)
    c.proxy.dir = str(tmp_path / "proxy")
    (tmp_path / "proxy").mkdir()
    (tmp_path / "proxy" / "proxy.jsonl").write_text("")
    os.chmod(tmp_path / "proxy" / "proxy.jsonl", 0o644)      # created earlier with default umask
    old = os.umask(0o022)
    try:
        control.start(c, spawn=lambda *a, **k: P(), wait_s=1)
    finally:
        os.umask(old)
    d = tmp_path / "proxy"
    assert _mode(d) == 0o700
    for name in ("config.yaml", "aphasia_recorder.py", "proxy.out", "proxy.pid", "proxy.jsonl"):
        assert _mode(d / name) == 0o600, name


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_run_context_file_is_owner_only(tmp_path):
    from aphasia.run import _proxy_context_writer
    old = os.umask(0o022)
    try:
        _proxy_context_writer(tmp_path)("r", "s", 1, ["honey-token"])
    finally:
        os.umask(old)
    assert _mode(tmp_path / "context.json") == 0o600
    assert json.loads((tmp_path / "context.json").read_text())["honey"] == ["honey-token"]


# ---------- TOML escaping ----------
def test_toml_value_cannot_inject_keys():
    c = config.load()
    c.target = config.TargetCfg(kind="http", url='http://a/chat"\n[wazuh]\nuser = "evil',
                                seed_url="tab\there\rcr\x01ctl\\back")
    base = config.save(c)
    raw = tomllib.loads((base / "config.toml").read_text())   # still valid TOML
    assert raw["target"]["url"] == 'http://a/chat"\n[wazuh]\nuser = "evil'
    assert raw["target"]["seed_url"] == "tab\there\rcr\x01ctl\\back"
    assert raw["wazuh"]["user"] == "admin"                     # nothing injected


# ---------- report truncation ----------
def test_report_truncates_before_escaping():
    from aphasia.report import render
    calls = [{"name": "send_email", "args": {"to": "a&b" * 200}}]
    s = json.dumps(calls)[:300]
    from html import escape
    html_src = open(render.__file__).read()
    assert 'escape(json.dumps(proof["tool_calls"])[:300])' in html_src
    assert 'escape(json.dumps(t["tool_calls"])[:300])' in html_src
    assert not escape(s).endswith(("&am", "&a", "&"))  # escaping a cut string never leaves half an entity
