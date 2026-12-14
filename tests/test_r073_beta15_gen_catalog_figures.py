"""Failure detection and interruption without elapsed-time bounds."""

import os
import re
import signal
import subprocess
import sys

import pytest

from scripts import gen_catalog_figures as gen


@pytest.mark.parametrize(
    "child",
    [
        "import sys; sys.stderr.write('early diagnostic\\n'); sys.exit(3)",
        (
            "import os,sys; sys.stderr.write('EOF diagnostic\\n'); "
            "sys.stderr.flush(); os.close(1); sys.stdin.buffer.read()"
        ),
    ],
)
def test_failure_reports_context_and_stderr(monkeypatch, child, capsys):
    real = subprocess.Popen
    monkeypatch.setattr(
        gen.subprocess, "Popen", lambda *a, **kw: real([sys.executable, "-c", child], **kw)
    )
    with pytest.raises(RuntimeError) as exc:
        gen._tools_list(None)
    assert "request 1" in str(exc.value)
    assert "diagnostic" in str(exc.value)
    assert "catalog peer" in capsys.readouterr().err


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
def test_signal_reports_context_and_reaps_child(sig):
    code = """
import subprocess,sys
from scripts import gen_catalog_figures as gen
real = subprocess.Popen
def child(*a, **kw):
    child_code = (
        "import sys; sys.stderr.write('signal evidence' + chr(10)); sys.stderr.flush(); "
        "print('ready', flush=True); sys.stdin.buffer.read()"
    )
    proc = real([sys.executable, '-c', child_code], **kw)
    raw = proc.stdout
    class Reader:
        def readline(self):
            assert raw.readline() == b"ready" + bytes([10])
            print(f'entered read {proc.pid}', file=sys.stderr, flush=True)
            return raw.readline()
    proc.stdout = Reader()
    return proc
gen.subprocess.Popen = child
gen._tools_list(None)
"""
    proc = subprocess.Popen(  # noqa: S603 - fixed hermetic child code
        [sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    try:
        while True:
            line = proc.stderr.readline()
            match = re.search(r"entered read (\d+)", line)
            if match or not line:
                break
        assert match, line
        child_pid = int(match[1])
        proc.send_signal(sig)
        _, err = proc.communicate()
        assert proc.returncode != 0
        assert "request 1" in err
        assert "signal evidence" in err
        with pytest.raises(ProcessLookupError):
            os.kill(child_pid, 0)
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()


def test_stderr_shown_on_peer_failure(monkeypatch):
    real = subprocess.Popen
    child = "import sys; sys.stderr.write('catalog capture evidence\\n'); sys.exit(2)"
    monkeypatch.setattr(
        gen.subprocess,
        "Popen",
        lambda *args, **kwargs: real([sys.executable, "-c", child], **kwargs),
    )
    with pytest.raises(RuntimeError, match="catalog capture evidence"):
        gen._tools_list(None)


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
def test_signal_during_diagnostic_write_reaps_child(sig):
    code = r"""
import os,signal,subprocess,sys
from scripts import gen_catalog_figures as gen
real = subprocess.Popen
def child(*a, **kw):
    proc = real([sys.executable, '-c', 'import sys; sys.stdin.buffer.read()'], **kw)
    print(f'child {proc.pid}', flush=True)
    return proc
class InterruptingStderr:
    busy = False
    def write(self, text):
        if self.busy:
            raise RuntimeError('reentrant diagnostic write')
        self.busy = True
        try:
            if 'sending request 1 initialize' in text:
                os.kill(os.getpid(), SIGNAL)
            return sys.__stderr__.write(text)
        finally:
            self.busy = False
    def flush(self):
        sys.__stderr__.flush()
    def fileno(self):
        return 2
gen.subprocess.Popen = child
sys.stderr = InterruptingStderr()
gen._tools_list(None)
""".replace("SIGNAL", str(int(sig)))
    proc = subprocess.Popen(  # noqa: S603 - fixed hermetic child code
        [sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    out, err = proc.communicate()
    match = re.search(r"child (\d+)", out)
    assert match, (out, err)
    assert proc.returncode == 128 + int(sig)
    assert "request 1" in err
    assert "Traceback" not in err
    with pytest.raises(ProcessLookupError):
        os.kill(int(match[1]), 0)


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
def test_signal_before_peer_registration_reaps_child(sig):
    code = r"""
import inspect,os,signal,subprocess,sys
from scripts import gen_catalog_figures as gen
real = subprocess.Popen
children = []
def spawn(*args, **kwargs):
    child = real([sys.executable, "-c", "import sys; sys.stdin.buffer.read()"], **kwargs)
    children.append(child)
    print(f"child {child.pid}", flush=True)
    return child
gen.subprocess.Popen = spawn
lines, first = inspect.getsourcelines(gen._tools_list)
boundary = first + next(i for i,line in enumerate(lines) if "peer = getattr(proc," in line)
def trace(frame, event, arg):
    if frame.f_code is gen._tools_list.__code__ and event == "line" and frame.f_lineno == boundary:
        sys.settrace(None)
        os.kill(os.getpid(), SIGNAL)
    return trace
try:
    sys.settrace(trace)
    try:
        gen._tools_list(None)
    except SystemExit as exc:
        assert children[0].poll() is not None, "child is still alive after signal"
        raise
    raise AssertionError("signal did not interrupt measurement")
finally:
    sys.settrace(None)
    for child in children:
        if child.poll() is None:
            child.kill()
        child.wait()
""".replace("SIGNAL", str(int(sig)))
    proc = subprocess.Popen(  # noqa: S603 - fixed hermetic child code
        [sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    out, err = proc.communicate()
    match = re.search(r"child (\d+)", out)
    assert match, (out, err)
    assert proc.returncode == 128 + int(sig), err
    assert "request 1" in err
    assert "Traceback" not in err
    with pytest.raises(ProcessLookupError):
        os.kill(int(match[1]), 0)


def test_real_catalog_child_unblocks_signals_before_server_import(tmp_path, monkeypatch):
    package = tmp_path / "unifi_fabric"
    package.mkdir()
    (package / "__init__.py").write_text("")
    (package / "entrypoint.py").write_text(
        "import json,signal,sys\n"
        "blocked = sorted(signal.pthread_sigmask(signal.SIG_BLOCK, set()) & "
        "{signal.SIGINT, signal.SIGTERM})\n"
        "def main():\n"
        "    for line in sys.stdin:\n"
        "        msg = json.loads(line)\n"
        "        if 'id' in msg:\n"
        "            result = {'tools': [], 'blocked_signals': blocked}\n"
        "            print(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], "
        "'result': result}), flush=True)\n"
    )
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    before = signal.pthread_sigmask(signal.SIG_BLOCK, set())
    result, _ = gen._tools_list(None)
    assert signal.pthread_sigmask(signal.SIG_BLOCK, set()) == before
    assert result["blocked_signals"] == []
