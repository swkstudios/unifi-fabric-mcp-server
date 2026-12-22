"""Streaming response-size and decompression-bomb bounds in UniFiClient."""

from __future__ import annotations

import gzip
import json
import zlib
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import brotli
import httpx
import pytest

from unifi_fabric import client as client_module
from unifi_fabric.client import UniFiClient, UniFiConnectionError
from unifi_fabric.config import Settings

KEY = "sk-response-bounds-test"


class _TrackedStream(httpx.AsyncByteStream):
    """AsyncByteStream that counts chunks yielded and records whether aclose() ran."""

    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks
        self.chunks_read = 0
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            self.chunks_read += 1
            yield chunk

    async def aclose(self) -> None:
        self.closed = True


def _client_with_handler(
    monkeypatch: pytest.MonkeyPatch,
    handler: Callable[[httpx.Request], httpx.Response],
    *,
    audit_log: Path | None = None,
) -> tuple[UniFiClient, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def _wrapped(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    transport = httpx.MockTransport(_wrapped)
    settings = (
        Settings(api_key=KEY, audit_log=str(audit_log), audit_log_format="json")
        if audit_log is not None
        else Settings(api_key=KEY)
    )
    cli = UniFiClient(settings)
    monkeypatch.setattr(
        cli,
        "_new_http_client",
        lambda _kc: httpx.AsyncClient(base_url="https://api.ui.com", transport=transport),
    )
    return cli, seen


async def test_unencoded_oversized_content_length_refused_without_reading_body(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(client_module, "MAX_RESPONSE_BYTES", 1024)
    stream = _TrackedStream([b"x" * 512, b"x" * 512, b"x" * 512])
    cli, seen = _client_with_handler(
        monkeypatch,
        lambda _req: httpx.Response(
            200,
            headers={"content-type": "application/json", "content-length": "1025"},
            stream=stream,
        ),
    )
    try:
        with pytest.raises(UniFiConnectionError) as exc:
            await cli.get("/v1/hosts")
        assert exc.value.request_sent is True
        assert exc.value.status == 200
        assert stream.chunks_read == 0
        assert stream.closed is True
        assert len(seen) == 1
    finally:
        await cli.close()


async def test_huge_digit_content_length_rejected_without_int_overflow(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(client_module, "MAX_RESPONSE_BYTES", 1024)
    stream = _TrackedStream([b"{}"])
    cli, _ = _client_with_handler(
        monkeypatch,
        lambda _req: httpx.Response(
            200,
            headers={"content-type": "application/json", "content-length": "9" * 5000},
            stream=stream,
        ),
    )
    try:
        with pytest.raises(UniFiConnectionError) as exc:
            await cli.get("/v1/hosts")
        assert exc.value.request_sent is True
        assert stream.chunks_read == 0
        assert stream.closed is True
    finally:
        await cli.close()


async def test_unencoded_streaming_oversized_body_stops_at_cap_and_closes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(client_module, "MAX_RESPONSE_BYTES", 1024)
    # 20 chunks of 256 bytes = 5120 bytes; should stop at chunk 5 (1280 > 1024).
    stream = _TrackedStream([b"a" * 256 for _ in range(20)])
    cli, _ = _client_with_handler(
        monkeypatch,
        lambda _req: httpx.Response(
            200,
            headers={"content-type": "text/plain"},
            stream=stream,
        ),
    )
    try:
        with pytest.raises(UniFiConnectionError) as exc:
            await cli.get("/v1/hosts")
        assert exc.value.request_sent is True
        assert exc.value.status == 200
        assert stream.chunks_read == 5
        assert stream.closed is True
    finally:
        await cli.close()


def _deflate_raw(data: bytes) -> bytes:
    comp = zlib.compressobj(level=9, wbits=-zlib.MAX_WBITS)
    return comp.compress(data) + comp.flush()


@pytest.mark.parametrize(
    ("encoding", "compressor"),
    [
        ("gzip", gzip.compress),
        ("deflate", zlib.compress),
        ("deflate", _deflate_raw),
        ("br", brotli.compress),
    ],
)
async def test_decompression_bomb_refused_incrementally_and_closes(
    monkeypatch: pytest.MonkeyPatch,
    encoding: str,
    compressor: Callable[[bytes], bytes],
) -> None:
    monkeypatch.setattr(client_module, "MAX_RESPONSE_BYTES", 2048)
    # 512 KiB of zeroes compresses to < 1 KiB on the wire, far under cap,
    # but inflates far past MAX_RESPONSE_BYTES.
    bomb = compressor(b"\x00" * (512 * 1024))
    assert len(bomb) < 2048
    stream = _TrackedStream([bomb])
    cli, seen = _client_with_handler(
        monkeypatch,
        lambda _req: httpx.Response(
            200,
            headers={"content-type": "application/json", "content-encoding": encoding},
            stream=stream,
        ),
    )
    try:
        with pytest.raises(UniFiConnectionError, match="inflates past 2048 bytes") as exc:
            await cli.get("/v1/hosts")
        assert exc.value.request_sent is True
        assert exc.value.status == 200
        assert stream.closed is True
        assert len(seen) == 1
    finally:
        await cli.close()


async def test_wire_byte_backstop_refuses_oversized_compressed_stream(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(client_module, "MAX_RESPONSE_BYTES", 512)
    monkeypatch.setattr(client_module, "_RESPONSE_WIRE_OVERHEAD_BYTES", 256)
    # Wire cap is 768 bytes; send 1024 bytes of gzip data in small chunks.
    # Use incompressible-like chunks or enough compressed bytes to exceed wire cap.
    # Concatenated empty gzip members produce 0 decoded bytes while exceeding the 768-byte wire cap.
    wire = gzip.compress(b"") * 60
    assert len(wire) > 768
    stream = _TrackedStream([wire[i : i + 128] for i in range(0, len(wire), 128)])
    cli, _ = _client_with_handler(
        monkeypatch,
        lambda _req: httpx.Response(
            200,
            headers={"content-type": "application/octet-stream", "content-encoding": "gzip"},
            stream=stream,
        ),
    )
    try:
        with pytest.raises(UniFiConnectionError) as exc:
            await cli.get("/v1/hosts")
        assert exc.value.request_sent is True
        assert stream.closed is True
    finally:
        await cli.close()


@pytest.mark.parametrize(
    ("encoding", "compressor"),
    [
        (None, lambda b: b),
        ("gzip", gzip.compress),
        ("deflate", zlib.compress),
        ("deflate", _deflate_raw),
        ("br", brotli.compress),
    ],
)
async def test_exact_limit_responses_succeed(
    monkeypatch: pytest.MonkeyPatch,
    encoding: str | None,
    compressor: Callable[[bytes], bytes],
) -> None:
    prefix = b'{"data":"'
    suffix = b'"}'
    cap = 1024
    body = prefix + (b"x" * (cap - len(prefix) - len(suffix))) + suffix
    assert len(body) == cap
    monkeypatch.setattr(client_module, "MAX_RESPONSE_BYTES", cap)
    wire = compressor(body)
    headers: dict[str, str] = {"content-type": "application/json"}
    if encoding is not None:
        headers["content-encoding"] = encoding
    stream = _TrackedStream([wire[: len(wire) // 2], wire[len(wire) // 2 :]])
    cli, _ = _client_with_handler(
        monkeypatch,
        lambda _req: httpx.Response(200, headers=headers, stream=stream),
    )
    try:
        result = await cli.get("/v1/hosts")
        assert result == json.loads(body)
        assert stream.closed is True
    finally:
        await cli.close()


async def test_multi_encoding_chain_bounded_and_decoded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(client_module, "MAX_RESPONSE_BYTES", 512)
    ok_body = b'{"ok":true}'
    wire_ok = gzip.compress(zlib.compress(ok_body))
    cli, _ = _client_with_handler(
        monkeypatch,
        lambda _req: httpx.Response(
            200,
            headers={"content-type": "application/json", "content-encoding": "deflate, gzip"},
            stream=_TrackedStream([wire_ok]),
        ),
    )
    try:
        assert await cli.get("/v1/hosts") == {"ok": True}
    finally:
        await cli.close()

    bomb_wire = gzip.compress(zlib.compress(b"a" * 4096))
    stream_bomb = _TrackedStream([bomb_wire])
    cli2, _ = _client_with_handler(
        monkeypatch,
        lambda _req: httpx.Response(
            200,
            headers={"content-type": "application/json", "content-encoding": "deflate, gzip"},
            stream=stream_bomb,
        ),
    )
    try:
        with pytest.raises(UniFiConnectionError, match="inflates past 512 bytes"):
            await cli2.get("/v1/hosts")
        assert stream_bomb.closed is True
    finally:
        await cli2.close()


async def test_oversized_write_response_sets_unknown_outcome_and_audits_error(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(client_module, "MAX_RESPONSE_BYTES", 256)
    audit_log = tmp_path / "audit.jsonl"
    stream = _TrackedStream([gzip.compress(b"z" * 4096)])
    cli, seen = _client_with_handler(
        monkeypatch,
        lambda _req: httpx.Response(
            201,
            headers={"content-type": "application/json", "content-encoding": "gzip"},
            stream=stream,
        ),
        audit_log=audit_log,
    )
    try:
        with pytest.raises(UniFiConnectionError) as exc:
            await cli.post(
                "/v1/connector/consoles/c1/proxy/network/api/s/default/rest/wlanconf",
                json={"name": "test"},
            )
        assert exc.value.request_sent is True
        assert exc.value.status == 201
        assert "outcome unknown" in str(exc.value)
        assert "fabric_connector_get" in str(exc.value)
        assert len(seen) == 1  # never retried
        assert stream.closed is True
    finally:
        await cli.close()

    records: list[dict[str, Any]] = [
        json.loads(line) for line in audit_log.read_text(encoding="utf-8").splitlines() if line
    ]
    assert len(records) == 1
    assert records[0]["outcome"] == "error"
    assert records[0]["status"] == 201
