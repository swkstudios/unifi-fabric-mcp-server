"""Model eval retries only documented rate-limit and overload responses."""

import json
from types import SimpleNamespace

import pytest

from tests.test_description_eval import ev


@pytest.mark.parametrize(
    "answer",
    [
        {"is_error": True, "api_error_status": 401, "result": "Invalid API key"},
        {
            "is_error": True,
            "api_error_status": 403,
            "result": "Rate limit information is forbidden",
        },
        {"is_error": True, "error": {"type": "invalid_request_error"}, "result": "Unknown model"},
        {"is_error": True, "result": "API Error: 400 invalid request"},
        {"is_error": True, "result": "unavailable"},
    ],
)
def test_permanent_model_error_returns_after_one_attempt(monkeypatch, answer):
    calls = []

    def run(*args, **kwargs):
        calls.append(args)
        return SimpleNamespace(stdout=json.dumps(answer), returncode=1)

    monkeypatch.setattr(ev.subprocess, "run", run)
    result = ev.call_model("prompt", "model", retries=2)
    assert len(calls) == 1
    assert result["error"]
    assert result["answers"] == {}


@pytest.mark.parametrize(
    "failure",
    [
        {"is_error": True, "api_error_status": 429, "result": "Rate limited"},
        {"is_error": True, "api_error_status": 529, "result": "Overloaded"},
        {"is_error": True, "error": {"type": "rate_limit_error"}, "result": "Try again"},
        {"is_error": True, "error": {"type": "overloaded_error"}, "result": "Try again"},
        {"is_error": True, "result": "API Error: 429 rate limit exceeded"},
        {"is_error": True, "result": "API Error: 529 overloaded"},
    ],
)
def test_transient_model_error_retries_real_call_then_stops_on_success(monkeypatch, failure):
    calls = []
    success = {
        "result": '[{"id":"t001","tool":"example","arguments":{}}]',
        "usage": {"input_tokens": 3},
    }

    def run(*args, **kwargs):
        calls.append(args)
        answer = failure if len(calls) == 1 else success
        return SimpleNamespace(stdout=json.dumps(answer), returncode=int(len(calls) == 1))

    monkeypatch.setattr(ev.subprocess, "run", run)
    result = ev.call_model("prompt", "model", retries=2)
    assert len(calls) == 2
    assert result["error"] is None
    assert result["answers"]["t001"]["tool"] == "example"
    assert result["tokens"] == 3
