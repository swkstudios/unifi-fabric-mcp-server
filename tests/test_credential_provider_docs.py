"""The key file / helper command documentation says what the code does.

Each statement the section makes about a helper's lifetime, output and arguments is pinned
to behaviour here, so the page cannot drift from :mod:`unifi_fabric.credential_providers`.
"""

from __future__ import annotations

import os
import re
import sys
import threading
from pathlib import Path
from queue import Queue

import pytest

from unifi_fabric import credential_providers as cp

ROOT = Path(__file__).resolve().parents[1]
CONFIGURATION = ROOT / "docs" / "CONFIGURATION.md"

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX helper scripts")


@pytest.fixture(autouse=True)
def _fresh_providers():
    cp.reset()
    yield
    cp.reset()


def _section() -> str:
    text = CONFIGURATION.read_text(encoding="utf-8")
    start = text.index("## Key files and helper commands")
    return text[start : text.index("\n### ", start)]


def _bullet(label: str) -> str:
    """The text of the section's bullet that opens with ``**label.**``."""
    body = _section()
    start = body.index(f"- **{label}.**")
    nxt = re.search(r"\n- \*\*", body[start + 1 :])
    return body[start : start + 1 + nxt.start()] if nxt else body[start:]


def _helper(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "helper"
    path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
    path.chmod(0o700)
    return path


# ------------------------------------------------- F5: a lingering child holds stdout open


@posix_only
def test_a_background_child_holding_stdout_is_read_after_the_helper_exits(tmp_path, monkeypatch):
    """Read the child's output at EOF, strictly after the helper has exited.

    Keep the gate open until the runner finishes: closing its last descriptor before
    the child opens the FIFO discards the queued release and strands the child.
    Process wait, rather than a last-line notification, establishes the helper's exit.
    Nothing here measures elapsed time.
    """
    gate = tmp_path / "gate"
    os.mkfifo(gate)
    key = "-".join(("synthetic", "docs", "key", "0" * 8))
    helper = _helper(
        tmp_path,
        f"( read _ < '{gate}'; printf TAIL ) &\nprintf %s '{key}'",
    )
    # O_RDWR opens without a partner and retains the release even if the child has
    # not opened its read end yet. Do not close it until the child has consumed it.
    gate_fd = os.open(gate, os.O_RDWR)
    started = Queue()
    popen = cp.subprocess.Popen

    def observe_helper(*args, **kwargs):
        proc = popen(*args, **kwargs)
        started.put(proc)
        return proc

    monkeypatch.setattr(cp.subprocess, "Popen", observe_helper)
    result: list[str] = []
    errors: list[BaseException] = []

    def run() -> None:
        try:
            result.append(cp._run_command("UNIFI_API_KEY_COMMAND", str(helper)))
        except BaseException as exc:  # also unblock the observer if startup failed
            errors.append(exc)
            started.put(exc)

    runner = threading.Thread(target=run)
    runner.start()
    try:
        proc = started.get()
        if isinstance(proc, BaseException):
            raise proc
        # The child still owns stdout and is blocked on gate. Waiting on the helper
        # is independent of the runner's read-to-EOF; joining the runner here is not.
        assert proc.wait() == 0
    finally:
        os.write(gate_fd, b"go\n")
        runner.join()
        os.close(gate_fd)
    assert not errors
    assert result == [key + "TAIL"]


def test_the_page_says_a_lingering_child_holding_stdout_blocks_startup():
    text = " ".join(_bullet("Helper commands").split())
    assert "background process" in text
    assert "standard output" in text and "open" in text
    assert "even after the helper itself exits" in text


# ------------------------------------------------- F7: what a trailing line break means


@pytest.mark.parametrize(
    ("content", "expected"),
    [("KEY\n", "KEY"), ("KEY\r\n", "KEY"), ("KEY\n\n", "KEY"), ("KEY\r\n\r\n", "KEY")],
)
def test_every_trailing_line_break_is_removed_from_a_key(content, expected):
    """The code strips a run of trailing CR / LF characters, not exactly one line break."""
    assert cp._parse("UNIFI_API_KEY_FILE", content, cp._KEY) == expected


def test_the_page_describes_the_run_of_trailing_line_breaks_the_code_removes():
    text = " ".join(_bullet("What the value must look like").split())
    assert "any number of trailing line breaks" in text
    assert "a trailing line break (`\\n` or `\\r\\n`)" not in text


def test_the_module_docstring_matches_the_page():
    doc = " ".join((cp.__doc__ or "").split())
    assert "any number of trailing line breaks" in doc


# ------------------------------------------------- F8: helper arguments show in ps


@posix_only
def test_helper_arguments_are_visible_to_other_processes(tmp_path):
    """The helper's argv is in the process table while it runs; it is not a secret store."""
    seen = tmp_path / "cmdline"
    dump = f"cat /proc/$$/cmdline > '{seen}' 2>/dev/null || ps -ww -o args= -p $$ > '{seen}'"
    body = f"{dump}\nprintf %s KEY"
    helper = _helper(tmp_path, body)
    marker = "visible-marker-argument"
    assert cp._run_command("UNIFI_API_KEY_COMMAND", f"{helper} {marker}") == "KEY"
    assert marker in seen.read_text()


def test_the_page_says_helper_arguments_show_in_ps_and_are_not_secret():
    text = " ".join(_bullet("Helper commands").split())
    assert "`ps`" in text
    assert "not secret" in text
    assert "no credential" in text
