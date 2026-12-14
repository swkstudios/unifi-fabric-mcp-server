"""Retry-After is a peer instruction, including HTTP dates and large values."""

import sys
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import check_doc_links as links  # noqa: E402


@pytest.mark.parametrize("header, expected", [("120", 120), ("9999", 9999), ("bad", 1), ("inf", 1)])
def test_retry_after_is_honoured(header, expected):
    error = HTTPError("https://example.test", 429, "throttled", {"Retry-After": header}, None)
    with (
        patch.object(links, "urlopen", side_effect=error),
        patch.object(links.time, "sleep") as nap,
    ):
        result = links.probe("https://example.test", retries=1)
    nap.assert_called_once_with(expected)
    assert result["not_tested"]


def test_http_date_retry_after():
    error = HTTPError(
        "https://example.test", 503, "busy", {"Retry-After": "Wed, 21 Oct 2015 07:28:00 GMT"}, None
    )
    with (
        patch.object(links, "urlopen", side_effect=error),
        patch.object(links.time, "time", return_value=1445412470),
        patch.object(links.time, "sleep") as nap,
    ):
        links.probe("https://example.test", retries=1)
    nap.assert_called_once_with(10)


def test_permanent_error_is_not_retried():
    error = HTTPError("https://example.test", 404, "gone", {}, None)
    with (
        patch.object(links, "urlopen", side_effect=error) as request,
        patch.object(links.time, "sleep") as nap,
    ):
        assert links.probe("https://example.test")["status"] == 404
    assert request.call_count == 1
    nap.assert_not_called()
