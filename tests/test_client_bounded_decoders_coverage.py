"""Unit tests for client bounded decoders, undeclared gzip inflation, and header scrubbing."""

from __future__ import annotations

import gzip
import importlib
import types
import zlib
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest

from unifi_fabric import client as cl


class _ChunkStream(httpx.AsyncByteStream):
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            yield chunk


def test_readable_response_handles_already_decoded_text_and_is_utf8_text() -> None:
    resp = httpx.Response(
        200, content=b"hello", headers={"content-type": "text/plain; charset=hex"}
    )
    resp.encoding = "utf-8"
    # Reading .text locks resp.encoding so subsequent assignment raises ValueError (ignored).
    assert resp.text == "hello"
    out = cl.readable_response(resp)
    assert out is resp

    assert cl._is_utf8_text(b"valid utf-8") is True
    assert cl._is_utf8_text(b"\xff\xfeinvalid") is False
    assert cl._is_utf8_text(b"has\x00nul") is False


def test_base_and_zlib_bounded_decoder_edge_cases() -> None:
    base = cl._BoundedDecoder()
    assert base.finish(100, status_code=200, cap=100) == b""

    gz = cl._ZlibBoundedDecoder(gzip_mode=True)
    assert gz.feed(b"", 100, status_code=200, cap=100) == b""

    # Corrupt gzip stream raises DecodingError.
    with pytest.raises(httpx.DecodingError):
        gz.feed(b"not-a-gzip-stream", 100, status_code=200, cap=100)

    # Concatenated multi-member gzip stream decodes both members.
    gz2 = cl._ZlibBoundedDecoder(gzip_mode=True)
    payload = gzip.compress(b"part1-") + gzip.compress(b"part2")
    assert (
        gz2.feed(payload, 100, status_code=200, cap=100) + gz2.finish(100, status_code=200, cap=100)
        == b"part1-part2"
    )

    # Partial decompress with non-empty unconsumed_tail loops on chunk = tail.
    class _TwoStepZlib:
        def __init__(self) -> None:
            self.unconsumed_tail = b""
            self.eof = False
            self.unused_data = b""
            self._step = 0

        def decompress(self, _chunk: bytes, _budget: int) -> bytes:
            self._step += 1
            if self._step == 1:
                self.unconsumed_tail = b"rest"
                return b"first-"
            self.unconsumed_tail = b""
            return b"second"

    gz_two = cl._ZlibBoundedDecoder(gzip_mode=True)
    gz_two._dec = _TwoStepZlib()  # type: ignore[assignment]
    assert gz_two.feed(b"all", 100, status_code=200, cap=100) == b"first-second"

    # No-forward-progress guard when unconsumed_tail equals chunk and piece is empty.
    class _StuckZlib:
        unconsumed_tail = b"xxxx"
        eof = False
        unused_data = b""

        def decompress(self, _chunk: bytes, _budget: int) -> bytes:
            return b""

        def flush(self, _budget: int) -> bytes:
            raise zlib.error("flush fail")

    gz_stuck = cl._ZlibBoundedDecoder(gzip_mode=True)
    gz_stuck._dec = _StuckZlib()  # type: ignore[assignment]
    with pytest.raises(httpx.DecodingError, match="no forward progress"):
        gz_stuck.feed(b"xxxx", 100, status_code=200, cap=100)
    with pytest.raises(httpx.DecodingError, match="flush fail"):
        gz_stuck.finish(100, status_code=200, cap=100)

    # finish() returning more than remaining bytes raises _ResponseTooLarge.
    class _OverflowFlushZlib:
        def flush(self, _budget: int) -> bytes:
            return b"0123456789"

    gz_overflow = cl._ZlibBoundedDecoder(gzip_mode=True)
    gz_overflow._dec = _OverflowFlushZlib()  # type: ignore[assignment]
    with pytest.raises(cl._ResponseTooLarge):
        gz_overflow.finish(5, status_code=200, cap=5)


def test_brotli_bounded_decoder_edge_cases() -> None:
    class _FakeBrotliError(Exception):
        pass

    class _FakeDecompressor:
        def __init__(self, *, mode: str = "normal") -> None:
            self._mode = mode
            self._calls = 0
            self._finished = False

        def process(self, data: bytes, output_buffer_limit: int = 0) -> bytes:
            self._calls += 1
            if self._mode == "error":
                raise _FakeBrotliError("bad brotli")
            if self._mode == "stall":
                return b""
            if self._mode == "finish_overflow":
                if data:
                    return b"a"
                return b"x" * (output_buffer_limit + 1)
            if self._mode == "finish_error":
                if data:
                    return b"a"
                raise _FakeBrotliError("bad finish")
            if self._mode == "finish_empty":
                if data:
                    return b"a"
                return b""
            # Normal multi-step: first call returns half with can_accept_more_data=False,
            # second call (chunk=b"") returns rest, finish() emits trailer.
            if self._calls == 1:
                return b"ab"
            if self._calls == 2:
                return b"cd"
            self._finished = True
            return b"ef"

        def can_accept_more_data(self) -> bool:
            if self._mode in ("stall", "normal"):
                return self._calls >= 2
            return True

        def is_finished(self) -> bool:
            return self._finished

    def _make(mode: str) -> cl._BrotliBoundedDecoder:
        mod = types.SimpleNamespace(
            Decompressor=lambda: _FakeDecompressor(mode=mode),
            error=_FakeBrotliError,
        )
        return cl._BrotliBoundedDecoder(mod)

    dec = _make("normal")
    assert dec.feed(b"", 10, status_code=200, cap=10) == b""
    assert dec.feed(b"in", 10, status_code=200, cap=10) == b"abcd"
    assert dec.finish(10, status_code=200, cap=10) == b"ef"

    dec_stall = _make("stall")
    assert dec_stall.feed(b"in", 10, status_code=200, cap=10) == b""

    dec_err = _make("error")
    with pytest.raises(httpx.DecodingError, match="bad brotli"):
        dec_err.feed(b"in", 10, status_code=200, cap=10)

    dec_fin_over = _make("finish_overflow")
    assert dec_fin_over.feed(b"in", 10, status_code=200, cap=10) == b"a"
    with pytest.raises(cl._ResponseTooLarge):
        dec_fin_over.finish(2, status_code=200, cap=2)

    dec_fin_err = _make("finish_error")
    assert dec_fin_err.feed(b"in", 10, status_code=200, cap=10) == b"a"
    with pytest.raises(httpx.DecodingError, match="bad finish"):
        dec_fin_err.finish(10, status_code=200, cap=10)

    dec_fin_empty = _make("finish_empty")
    assert dec_fin_empty.feed(b"in", 10, status_code=200, cap=10) == b"a"
    assert dec_fin_empty.finish(10, status_code=200, cap=10) == b""


def test_zstd_bounded_decoder_and_factory_edge_cases(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeZstdError(Exception):
        pass

    class _FakeReader:
        def __init__(self, source: Any, *, mode: str = "normal") -> None:
            self._source = source
            self._mode = mode
            self.closed = False
            self._finish_emitted = False

        def read(self, budget: int) -> bytes:
            if self._mode == "error":
                raise _FakeZstdError("corrupt zstd")
            if self._mode == "overflow":
                data = self._source.read(budget)
                return b"z" * (budget + 1) if data else b""
            if self._mode == "finish_overflow":
                if self._source.read(1):
                    return b"a"
                if not self._finish_emitted:
                    self._finish_emitted = True
                    return b""
                return b"z" * (budget + 1)
            if self._mode == "finish_error":
                if self._source.read(1):
                    return b"a"
                if not self._finish_emitted:
                    self._finish_emitted = True
                    return b""
                raise _FakeZstdError("finish zstd fail")
            # Normal: pull 2 bytes at a time from source.read(size) to test partial read() too.
            chunk = self._source.read(2)
            if chunk:
                return chunk
            if not self._finish_emitted:
                self._finish_emitted = True
                return b"!"
            return b""

        def close(self) -> None:
            self.closed = True

    def _make_mod(mode: str = "normal") -> Any:
        class _FakeZstdDecompressor:
            def stream_reader(self, source: Any, **_kwargs: Any) -> _FakeReader:
                return _FakeReader(source, mode=mode)

        return types.SimpleNamespace(
            ZstdDecompressor=_FakeZstdDecompressor,
            ZstdError=_FakeZstdError,
        )

    # Normal read (empty, partial, full) + feed + finish.
    dec = cl._ZstdBoundedDecoder(_make_mod("normal"))
    assert dec.read(4) == b""
    assert dec.feed(b"", 10, status_code=200, cap=10) == b""
    assert dec.feed(b"hello", 10, status_code=200, cap=10) == b"hello!"
    # Call read() directly with negative size (full drain) and partial size.
    dec._in_buf.extend(b"abcdef")
    assert dec.read(2) == b"ab"
    assert dec.read(-1) == b"cdef"
    assert dec.finish(10, status_code=200, cap=10) == b""
    assert dec._reader.closed is True

    # Feed overflow and feed error.
    dec_over = cl._ZstdBoundedDecoder(_make_mod("overflow"))
    with pytest.raises(cl._ResponseTooLarge):
        dec_over.feed(b"hello", 3, status_code=200, cap=3)

    dec_err = cl._ZstdBoundedDecoder(_make_mod("error"))
    with pytest.raises(httpx.DecodingError, match="corrupt zstd"):
        dec_err.feed(b"hello", 10, status_code=200, cap=10)

    # Finish overflow and finish error (both still close reader).
    dec_fin_over = cl._ZstdBoundedDecoder(_make_mod("finish_overflow"))
    assert dec_fin_over.feed(b"x", 10, status_code=200, cap=10) == b"a"
    with pytest.raises(cl._ResponseTooLarge):
        dec_fin_over.finish(2, status_code=200, cap=2)
    assert dec_fin_over._reader.closed is True

    dec_fin_err = cl._ZstdBoundedDecoder(_make_mod("finish_error"))
    assert dec_fin_err.feed(b"x", 10, status_code=200, cap=10) == b"a"
    with pytest.raises(httpx.DecodingError, match="finish zstd fail"):
        dec_fin_err.finish(10, status_code=200, cap=10)
    assert dec_fin_err._reader.closed is True

    # _make_bounded_decoder: brotli/zstd ImportError, zstd present, and unknown encoding.
    assert cl._make_bounded_decoder("unknown-enc") is None

    real_import = importlib.import_module

    def _missing_optional(name: str, *args: Any, **kwargs: Any) -> Any:
        if name in ("brotli", "zstandard"):
            raise ImportError(f"no {name}")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(importlib, "import_module", _missing_optional)
    assert cl._make_bounded_decoder("br") is None
    assert cl._make_bounded_decoder("zstd") is None

    fake_zstd = _make_mod("normal")
    monkeypatch.setattr(
        importlib,
        "import_module",
        lambda name, *a, **kw: fake_zstd if name == "zstandard" else real_import(name, *a, **kw),
    )
    assert isinstance(cl._make_bounded_decoder("zstd"), cl._ZstdBoundedDecoder)


@pytest.mark.asyncio
async def test_read_bounded_response_unknown_encoding_prematerialized_and_chained_finish(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cl, "MAX_RESPONSE_BYTES", 64)

    # Pre-materialized response over MAX_RESPONSE_BYTES without Content-Length fails closed.
    big_mat = httpx.Response(200, content=b"a" * 65)
    del big_mat.headers["content-length"]
    with pytest.raises(cl._ResponseTooLarge):
        await cl._read_bounded_response(big_mat)

    # Unknown Content-Encoding falls back to raw bounded read without decoding.
    dummy_req = httpx.Request("GET", "https://api.ui.com/v1/hosts")
    raw_resp = httpx.Response(
        200,
        headers={"content-encoding": "custom-enc"},
        stream=_ChunkStream([b"raw-bytes"]),
        request=dummy_req,
    )
    out = await cl._read_bounded_response(raw_resp)
    assert out.content == b"raw-bytes"

    # Chained multi-stage decoders where stage 0 emits bytes during finish() into stage 1.
    class _BufferedFlushDecoder(cl._BoundedDecoder):
        def __init__(self, tag: bytes) -> None:
            self._tag = tag
            self._buf = bytearray()

        def feed(self, data: bytes, remaining: int, *, status_code: int, cap: int) -> bytes:
            self._buf.extend(data)
            return b""

        def finish(self, remaining: int, *, status_code: int, cap: int) -> bytes:
            out_bytes = bytes(self._buf) + self._tag
            self._buf.clear()
            return out_bytes

    stage_iter = iter([_BufferedFlushDecoder(b"-s0"), _BufferedFlushDecoder(b"-s1")])
    monkeypatch.setattr(cl, "_make_bounded_decoder", lambda _enc: next(stage_iter))

    chained_resp = httpx.Response(
        200,
        headers={"content-encoding": "deflate, gzip"},
        stream=_ChunkStream([b"hello"]),
        request=dummy_req,
    )
    rebuilt = await cl._read_bounded_response(chained_resp)
    assert rebuilt.content == b"hello-s0-s1"
    assert rebuilt.extensions["unifi_decoded_content_encoding"] is True


def test_inflate_undeclared_gzip_and_scrub_content_type_edge_cases(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Non-text media type is left untouched even when starting with gzip magic.
    gz_bytes = gzip.compress(b'{"ok":true}')
    bin_resp = httpx.Response(
        200,
        content=gz_bytes,
        headers={"content-type": "application/octet-stream"},
    )
    assert cl._inflate_undeclared_gzip(bin_resp).content == gz_bytes

    # Valid undeclared gzip with application/json is inflated.
    json_resp = httpx.Response(
        200,
        content=gz_bytes,
        headers={"content-type": "application/json"},
        request=httpx.Request("GET", "https://api.ui.com/v1/hosts"),
    )
    assert cl._inflate_undeclared_gzip(json_resp).content == b'{"ok":true}'

    # Corrupt gzip stream is returned unchanged (never partially inflated).
    corrupt_resp = httpx.Response(
        200,
        content=b"\x1f\x8bnot-actually-gzip",
        headers={"content-type": "text/plain"},
    )
    assert cl._inflate_undeclared_gzip(corrupt_resp).content == b"\x1f\x8bnot-actually-gzip"

    # Oversized undeclared gzip raises _UndeclaredGzipTooLarge.
    monkeypatch.setattr(cl, "MAX_UNDECLARED_GZIP_BYTES", 4)
    with pytest.raises(cl._UndeclaredGzipTooLarge):
        cl._inflate_undeclared_gzip(json_resp)

    # _scrub_content_type preserves known media/charset while scrubbing unknown values/params.
    secret = "example-secret-token"
    assert (
        cl._scrub_content_type(b"application/json; charset=utf-8", (secret,))
        == b"application/json; charset=utf-8"
    )
    scrubbed = cl._scrub_content_type(
        f"application/x-custom-{secret}; charset=\xff; extra={secret}".encode("latin-1"),
        (secret,),
    )
    assert secret.encode("ascii") not in scrubbed
