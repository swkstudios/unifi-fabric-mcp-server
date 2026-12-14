"""A response that declares a charset which is not a character set does not crash the call.

Python accepts ``hex``, ``base64``, ``rot13`` (and ``zlib``, ``bz2``, ``uu``, ``quopri``,
``undefined``) as codec names, but they are transforms, not text encodings. An upstream
(or a proxy in front of it) that sends ``Content-Type: ...; charset=hex`` made every read
of the response text raise an ``AssertionError`` or ``TypeError`` from inside the HTTP
library. Such a charset is unusable: the body is read as it is for a missing charset
(UTF-8), and the client returns the body or raises its own error with the status.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest
import respx

from unifi_fabric.client import UniFiClient, UniFiConnectionError
from unifi_fabric.config import Settings

BASE = "https://api.ui.com"
PATH = "/v1/hosts"

#: Codec names Python knows that are not character sets.
NOT_CHARSETS = ["hex", "base64", "rot13", "zlib", "bz2", "uu", "quopri", "undefined", "HEX"]


def _client(tmp_path: Any = None, *, redact: bool = False) -> UniFiClient:
    extra: dict[str, Any] = {}
    if tmp_path is not None:
        extra = {"audit_log": str(tmp_path / "audit.log"), "audit_log_format": "text"}
    return UniFiClient(Settings(api_key="k" * 24, redact_secrets=redact, **extra))


def _answer(status: int, media: str, charset: str, body: bytes, **headers: str) -> httpx.Response:
    return httpx.Response(
        status, headers={"Content-Type": f"{media}; charset={charset}", **headers}, content=body
    )


@pytest.mark.parametrize("charset", NOT_CHARSETS)
@pytest.mark.parametrize("redact", [False, True])
@respx.mock
async def test_a_text_body_is_returned_as_for_a_missing_charset(charset: str, redact: bool) -> None:
    respx.get(BASE + PATH).mock(return_value=_answer(200, "text/plain", charset, b"plain words"))
    assert await _client(redact=redact).get(PATH) == "plain words"


@pytest.mark.parametrize("charset", NOT_CHARSETS)
@respx.mock
async def test_a_json_body_is_still_parsed(charset: str) -> None:
    respx.get(BASE + PATH).mock(
        return_value=_answer(200, "application/json", charset, b'{"data": [1, 2]}')
    )
    assert await _client().get(PATH) == {"data": [1, 2]}


@pytest.mark.parametrize("charset", NOT_CHARSETS)
@pytest.mark.parametrize("redact", [False, True])
@pytest.mark.parametrize(
    ("status", "media", "body", "expected"),
    [
        (400, "application/json", b'{"error": "bad filter"}', "bad filter"),
        (404, "text/html", b"<html>not here</html>", "404"),
        (403, "text/plain", b"forbidden for this key", "forbidden for this key"),
    ],
)
@respx.mock
async def test_an_error_status_raises_the_client_error_with_its_body(
    charset: str, redact: bool, status: int, media: str, body: bytes, expected: str
) -> None:
    respx.get(BASE + PATH).mock(return_value=_answer(status, media, charset, body))
    with pytest.raises(UniFiConnectionError) as caught:
        await _client(redact=redact).get(PATH)
    text = str(caught.value)
    assert str(status) in text and expected in text, text


@pytest.mark.parametrize("charset", NOT_CHARSETS)
@respx.mock
async def test_a_redirect_raises_the_redirect_error(charset: str) -> None:
    respx.get(BASE + PATH).mock(
        return_value=_answer(302, "text/plain", charset, b"moved", Location=f"{BASE}/elsewhere")
    )
    with pytest.raises(UniFiConnectionError, match="HTTP 302 redirect from GET /v1/hosts"):
        await _client().get(PATH)


@pytest.mark.parametrize("charset", NOT_CHARSETS)
@respx.mock
async def test_a_failed_write_is_audited_and_raises_the_client_error(
    charset: str, tmp_path: Any
) -> None:
    respx.post(BASE + PATH).mock(
        return_value=_answer(500, "application/json", charset, b'{"error": "boom"}')
    )
    with pytest.raises(UniFiConnectionError) as caught:
        await _client(tmp_path).post(PATH, json={"name": "x"})
    assert "500" in str(caught.value) and "boom" in str(caught.value)
    assert "outcome=http_500" in (tmp_path / "audit.log").read_text()


@pytest.mark.parametrize("charset", ["hex", "base64", "rot13"])
@respx.mock
async def test_the_raw_response_can_be_read_as_text(charset: str) -> None:
    # Tools that take the raw response (raise_on_error=False) read ``.text`` themselves.
    respx.get(BASE + PATH).mock(
        return_value=_answer(409, "application/json", charset, b'{"meta": {"rc": "error"}}')
    )
    response = await _client().request("GET", PATH, raise_on_error=False)
    assert response.status_code == 409
    assert response.text == '{"meta": {"rc": "error"}}'
    # The header is passed through as received; only the decoding ignores it.
    assert response.headers["content-type"] == f"application/json; charset={charset}"


@pytest.mark.parametrize("charset", ["hex", "rot13"])
@respx.mock
async def test_bytes_that_are_not_utf8_do_not_raise_either(charset: str) -> None:
    respx.get(BASE + PATH).mock(
        return_value=_answer(400, "text/plain", charset, b"bad \xff\xfe request")
    )
    with pytest.raises(UniFiConnectionError, match="400"):
        await _client().get(PATH)


@pytest.mark.parametrize(
    ("charset", "body", "expected"),
    [
        ("utf-8", "café".encode(), "café"),
        ("iso-8859-1", "café".encode("latin-1"), "café"),
        ("utf-16", "café".encode("utf-16"), "café"),
        ("no-such-charset", "café".encode(), "café"),
    ],
)
@respx.mock
async def test_real_and_unknown_charsets_are_read_as_before(
    charset: str, body: bytes, expected: str
) -> None:
    respx.get(BASE + PATH).mock(return_value=_answer(200, "text/plain", charset, body))
    assert await _client().get(PATH) == expected
