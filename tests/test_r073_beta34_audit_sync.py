"""The audit integration tests must synchronize on delivery, without counted sleeps."""

from pathlib import Path

from scripts import check_no_timeouts as check


def test_audit_sink_tests_have_no_counted_wait():
    path = Path("tests/test_audit_remote_sink.py")
    assert check.python_findings(path, path.read_text()) == []
