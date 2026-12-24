"""Focused proofs for the test-harness CodeQL fixes (alerts on the public scan:
py/http-response-splitting and py/insecure-protocol in tests/proxy_container/driver.py,
py/weak-sensitive-data-hashing in tests/upstream_harness.py).
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import re
import ssl
from pathlib import Path

import yaml

from tests import upstream_harness
from tests.workflow_yaml import load_workflow

DRIVER = Path(__file__).resolve().parent / "proxy_container" / "driver.py"


def _driver():
    spec = importlib.util.spec_from_file_location("proxy_container_driver", DRIVER)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Response:
    status = 200

    def getheaders(self):
        return [
            ("Content-Type", "application/json"),
            ("X-Split", "ok\r\nSet-Cookie: injected=1"),
            ("X-Bare-LF", "a\nb"),
            ("Mcp-Session-Id", "abc"),
        ]

    def read(self):
        return b"{}"


class _Conn:
    def __init__(self, *_args, **_kwargs):
        pass

    def request(self, *_args, **_kwargs):
        pass

    def getresponse(self):
        return _Response()

    def close(self):
        pass


def test_proxy_drops_forwarded_header_values_with_cr_or_lf(monkeypatch):
    driver = _driver()
    monkeypatch.setattr(driver.http.client, "HTTPConnection", _Conn)
    handler = driver.Handler.__new__(driver.Handler)
    handler.rfile = io.BytesIO(b"{}")
    handler.wfile = io.BytesIO()
    handler.path = "/mcp"
    handler.headers = {"Content-Length": "2", "Host": driver.HOST}
    sent: list[tuple[str, str]] = []
    handler.send_response = lambda status: None
    handler.send_header = lambda key, value: sent.append((key, value))
    handler.end_headers = lambda: None
    handler.do_POST()
    names = [key for key, _ in sent]
    assert "X-Split" not in names and "X-Bare-LF" not in names
    assert ("Mcp-Session-Id", "abc") in sent and ("Content-Length", "2") in sent
    assert all("\r" not in v and "\n" not in v for _, v in sent)


def test_proxy_drops_header_names_with_cr_or_lf(monkeypatch):
    driver = _driver()

    class _NameResponse(_Response):
        def getheaders(self):
            return [("X-Bad\r\nSet-Cookie", "v"), ("X-Ok", "fine")]

    class _NameConn(_Conn):
        def getresponse(self):
            return _NameResponse()

    monkeypatch.setattr(driver.http.client, "HTTPConnection", _NameConn)
    handler = driver.Handler.__new__(driver.Handler)
    handler.rfile = io.BytesIO(b"{}")
    handler.wfile = io.BytesIO()
    handler.path = "/mcp"
    handler.headers = {"Content-Length": "2", "Host": driver.HOST}
    sent: list[tuple[str, str]] = []
    handler.send_response = lambda status: None
    handler.send_header = lambda key, value: sent.append((key, value))
    handler.end_headers = lambda: None
    handler.do_POST()
    assert ("X-Ok", "fine") in sent
    assert all("\r" not in k and "\n" not in k for k, _ in sent)


def test_tls_proxy_requires_tls_1_2_or_newer(monkeypatch):
    driver = _driver()
    contexts: list[_Context] = []

    class _Context:
        def __init__(self, protocol):
            self.protocol = protocol
            self.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
            contexts.append(self)

        def load_cert_chain(self, *_args, **_kwargs):
            pass

        def wrap_socket(self, sock, **_kwargs):
            return sock

    class _Server:
        def __init__(self, *_args):
            self.socket = object()

        def serve_forever(self):
            pass

    monkeypatch.setattr(driver.ssl, "SSLContext", _Context)
    monkeypatch.setattr(driver, "ThreadingHTTPServer", _Server)
    driver.start_server(0, tls=True)
    (context,) = contexts
    assert context.protocol == ssl.PROTOCOL_TLS_SERVER
    assert context.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_key_probe_tag_is_a_keyed_per_run_fingerprint():
    key = "probe-key-value"
    tag = upstream_harness.key_probe_tag(key)
    assert tag == upstream_harness.key_probe_tag(key)
    assert tag != upstream_harness.key_probe_tag(key + "x")
    assert len(tag) == 16
    assert tag != hashlib.sha256(key.encode()).hexdigest()[:16]


# ---- Folded from tests/test_r073_beta35_codeql_advanced.py: Executable contract for the
#   sanitizer-aware public CodeQL scan.
IGNORE_KEY = "paths-" + "ignore"
ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / ".github/codeql/sanitizers"


def test_advanced_workflow_shape():
    path = ROOT / ".github/workflows/codeql-advanced.yml"
    assert path.is_file(), "advanced CodeQL workflow is missing"
    text = path.read_text()
    workflow = yaml.safe_load(text)
    assert workflow["permissions"] == {"contents": "read"}
    job = workflow["jobs"]["analyze"]
    assert job["permissions"] == {"contents": "read", "actions": "read", "security-events": "write"}
    assert job["strategy"]["matrix"]["language"] == ["python", "actions", "ruby"]
    assert "public" in job["if"]
    for step in job["steps"]:
        if "uses" in step:
            assert re.fullmatch(r"[^@]+@[a-f0-9]{40}", step["uses"])
    init = next(
        s for s in job["steps"] if s.get("uses", "").startswith("github/codeql-action/init@")
    )
    assert ".github/codeql/python.yml" in init["with"]["config-file"]
    assert "2.27.4" in text
    assert "89ed56c8ec6bfccef6a0d2e7fe86da0469ca24b4db08b88016ec134b942c17a4" in text
    assert "persist-credentials: false" in text


def test_pack_is_version_locked_and_replaces_only_three_queries():
    assert PACK.is_dir(), "custom sanitizer query pack is missing"
    pack = yaml.safe_load((PACK / "qlpack.yml").read_text())
    assert pack["dependencies"] == {"codeql/python-all": "7.2.9", "codeql/python-queries": "1.9.0"}
    suite = yaml.safe_load((PACK / "sanitizers.qls").read_text())
    excluded = next(row["exclude"]["query path"] for row in suite if "exclude" in row)
    assert set(excluded) == {
        "Security/CWE-312/CleartextLogging.ql",
        "Security/CWE-312/CleartextStorage.ql",
        "Security/CWE-327/WeakSensitiveDataHashing.ql",
    }
    for name in ("CleartextLogging", "CleartextStorage", "WeakSensitiveDataHashing"):
        query = (PACK / "queries" / f"{name}.ql").read_text()
        assert "import Sanitizers" in query
        assert "@id py/" in query
    config = yaml.safe_load((ROOT / ".github/codeql/python.yml").read_text())
    assert config["disable-default-queries"] is True
    assert config["queries"] == [{"uses": "./.github/codeql/sanitizers/sanitizers.qls"}]
    # the reviewed fixtures are the only exclusions; src/ is scanned in full.
    assert config[IGNORE_KEY] == ["tests/**", "scripts/install_smoke.py"]
    assert not [p for p in config[IGNORE_KEY] if p.startswith("src")]
    assert "query-" + "filters" not in config


def test_workflow_runner_is_the_runner_variable_or_the_public_hosted_label():
    workflow = load_workflow("codeql-advanced.yml")
    runs_on = workflow["jobs"]["analyze"]["runs-on"]
    assert runs_on == "ubuntu-latest" or re.fullmatch(
        r"\$\{\{ fromJSON\(vars\.LINUX_RUNNER \|\| '\[[^\]']*\]'\) \}\}", runs_on
    ), runs_on


def test_advanced_workflow_runs_on_push_pr_and_dispatch_without_schedule():
    workflow = load_workflow("codeql-advanced.yml")
    events = workflow.get("on", workflow.get(True))
    assert "schedule" not in events
    assert "workflow_dispatch" in events
