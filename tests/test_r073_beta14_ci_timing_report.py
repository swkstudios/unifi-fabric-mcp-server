from __future__ import annotations

from scripts import ci_timing_report


def test_reports_interval_occupancy_and_observed_runner_slots():
    run = {
        "id": 4,
        "run_attempt": 1,
        "event": "push",
        "head_branch": "main",
        "head_sha": "abcdef12",
        "created_at": "2026-01-01T00:00:00Z",
        "run_started_at": "2026-01-01T00:00:00Z",
        "conclusion": "success",
    }
    jobs = [
        {
            "name": "build",
            "runner_id": 1,
            "runner_name": "runner-a",
            "created_at": "2026-01-01T00:00:00Z",
            "started_at": "2026-01-01T00:00:00Z",
            "completed_at": "2026-01-01T00:00:10Z",
            "status": "completed",
            "conclusion": "success",
        },
        {
            "name": "test 1",
            "runner_id": 2,
            "runner_name": "runner-b",
            "created_at": "2026-01-01T00:00:00Z",
            "started_at": "2026-01-01T00:00:02Z",
            "completed_at": "2026-01-01T00:00:08Z",
            "status": "completed",
            "conclusion": "success",
        },
    ]
    report = ci_timing_report.render(run, jobs)
    assert "occupied runner time" in report and "idle runner time" in report
    assert "runner-a" in report and "runner-b" in report
    assert "observed peak runner identities (lower bound on fleet capacity)" in report
    assert ci_timing_report.slot_usage(run, jobs)[:3] == (16.0, 4.0, 2)
    assert ci_timing_report.slot_usage(run, jobs, 3)[:3] == (16.0, 14.0, 3)
    import pytest

    with pytest.raises(ci_timing_report.ReportError, match="below measured peak"):
        ci_timing_report.slot_usage(run, jobs, 1)


def test_overlapping_jobs_on_one_runner_are_union_measured():
    run = {"run_started_at": "2026-01-01T00:00:00Z"}
    jobs = [
        {
            "runner_id": 1,
            "started_at": "2026-01-01T00:00:00Z",
            "completed_at": "2026-01-01T00:00:10Z",
        },
        {
            "runner_id": 1,
            "started_at": "2026-01-01T00:00:05Z",
            "completed_at": "2026-01-01T00:00:15Z",
        },
        {
            "runner_id": 2,
            "started_at": "2026-01-01T00:00:12Z",
            "completed_at": "2026-01-01T00:00:20Z",
        },
    ]
    assert ci_timing_report.slot_usage(run, jobs)[:3] == (23.0, 17.0, 2)


def test_api_uses_no_redirect_opener(monkeypatch):
    captured = []

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def read(self):
            return b"{}"

    monkeypatch.setenv("GH_TOKEN", "secret")
    monkeypatch.setattr(
        ci_timing_report,
        "_API_OPENER",
        type(
            "Opener", (), {"open": lambda self, request: captured.append(request) or Response()}
        )(),
    )
    ci_timing_report.api("/repos/o/r/actions/runs/1")
    assert captured[0].get_header("Authorization") == "Bearer secret"


def test_cross_origin_redirect_never_reaches_target_with_auth(monkeypatch):
    import urllib.error
    import urllib.request
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    received = []

    class TargetHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            received.append(self.headers.get("Authorization"))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *_):
            pass

    target = ThreadingHTTPServer(("127.0.0.1", 0), TargetHandler)

    class RedirectHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{target.server_port}/collect")
            self.end_headers()

        def log_message(self, *_):
            pass

    source = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    import threading

    target_thread = threading.Thread(target=target.serve_forever, daemon=True)
    source_thread = threading.Thread(target=source.serve_forever, daemon=True)
    try:
        target_thread.start()
        source_thread.start()
        # Bypass machine proxy variables so both requests stay on loopback.
        monkeypatch.setenv("GH_TOKEN", "secret")
        monkeypatch.setenv("GITHUB_API_URL", f"http://127.0.0.1:{source.server_port}")
        monkeypatch.setenv("NO_PROXY", "*")
        monkeypatch.setattr(
            urllib.request, "_opener", urllib.request.build_opener(urllib.request.ProxyHandler({}))
        )
        try:
            ci_timing_report.api("/api")
        except ci_timing_report.ReportError as error:
            assert "302" in str(error)
            assert isinstance(error.__cause__, urllib.error.HTTPError)
            assert error.__cause__.code == 302
        else:
            assert received == []
            raise AssertionError("redirect should be refused")
        assert received == []
    finally:
        for server, thread in ((source, source_thread), (target, target_thread)):
            if thread.is_alive():
                server.shutdown()
                thread.join()
            server.server_close()
