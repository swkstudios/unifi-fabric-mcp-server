"""window_seconds of the Protect event resources: bounded ASCII digits, ResourceError only.

str.isdigit accepts superscripts (which int() rejects) and other scripts' digits (which
int() reads as a number); a numeral past the interpreter's digit limit makes int() raise.
Each is the documented ResourceError, never a bare ValueError, and no value reaches int().
"""

from __future__ import annotations

import pytest
from fastmcp import Client
from fastmcp.exceptions import ResourceError

from tests.test_protect_resources import HOST, _env_key, _read_error, upstream  # noqa: F401
from unifi_fabric import server
from unifi_fabric.protect_resources import parse_window_seconds


@pytest.mark.parametrize(
    "window",
    ["²", "9²", "٣٠٠", "９００", "9" * 5000],
    ids=["superscript", "digit-superscript", "arabic-indic", "fullwidth", "5000-digits"],
)
def test_window_is_ascii_digits_and_bounded(window: str) -> None:
    with pytest.raises(ResourceError, match="window_seconds") as caught:
        parse_window_seconds(window)
    assert "4300" not in str(caught.value) and len(str(caught.value)) < 400


@pytest.mark.parametrize(
    ("window", "seconds"),
    [("900", 900), (" 900 ", 900), ("0900", 900), ("0" * 5000 + "900", 900), ("1", 1)],
)
def test_every_positive_ascii_window_still_parses(window: str, seconds: int) -> None:
    assert parse_window_seconds(window) == seconds


async def test_an_overlong_window_fails_before_any_request(monkeypatch, upstream):  # noqa: F811
    _env_key(monkeypatch)
    async with Client(server.mcp) as client:
        text = await _read_error(
            client, f"unifi-protect://hosts/{HOST}/events/recent?window_seconds={'9' * 5000}"
        )
    assert "window_seconds is longer than" in text
    assert "ValueError" not in text and "4300" not in text
    assert upstream.protect_requests() == []
