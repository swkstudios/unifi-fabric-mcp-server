"""Async HTTP client for UniFi Site Manager API with backoff, pagination, and multi-key support."""

from __future__ import annotations

import asyncio
import codecs
import gzip
import importlib
import inspect
import io
import itertools
import json
import logging
import math
import mimetypes
import os
import random
import re
import socket
import time
import zlib
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from contextlib import ExitStack, asynccontextmanager, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from functools import lru_cache, partial
from typing import Any, Final, cast
from urllib.parse import parse_qs, quote, unquote, urlsplit

import h11
import httpcore
import httpx
from fastmcp.exceptions import ToolError

from . import _harness_hook, pacing, route_secrets
from . import fingerprint as _fingerprint
from ._mutation_guard import (
    UNKNOWN_OUTCOME_STATUSES,
    WriteNotSentError,
    _definite_mutation_response,
    _MutationPending,
    _require_mutation_reconciliation,
    _SendAdmissionChanged,
    _SendStoppedError,
    _WriteEvidenceChanged,
)
from ._paging_identity import (
    PageHistory,
    page_stop,
    record_identity,
    site_record_identity,
    unique_page_rows,
)
from .audit import (
    AuditStream,
    _safe_path,
    audit_ref,
    close_audit_stream,
    configure_audit_stream,
)
from .audit_vocabulary import MASKED_BODY, UNSAFE_PATH
from .config import APIKeyConfig, Settings
from .console_keys import ConsoleKeys, scope_of
from .header_credentials import (
    CredentialCache,
    full_key_digest,
    header_mode_enabled,
    key_fingerprint,
    request_key_configs,
)
from .lane import current_lane, read_post_scope
from .policy import note_upstream_call
from .read_only import (
    AreaOptOutError,
    ReadOnlyModeError,
    decoded_path,
    guard_area_write,
    guard_request,
    guard_tool_write,
    is_write_request,
    state_changing_get_route,
)
from .redaction import (
    REDACTION_MASK,
    drop_and_note_masked_fields,
    mask_error_text,
    redact_credentials,
    unnote_dropped_fields,
    write_redaction_enabled,
    write_redaction_scope,
)
from .route_secrets import (
    mask_request_body,
    mask_response_body,
    masks_whole_body,
    matching,
    response_secrets,
)
from .secret_scrub import (
    call_secret_values,
    configured_secrets,
    contains_secret,
    install_log_scrubber,
    request_secret_scope,
    scrub,
    scrub_bytes,
    scrub_json_strings,
    track_settings_holder,
)
from .selector_args import unknown_key_label_problem
from .switches import READ_ONLY_ENV, dry_run_active, preview_mode
from .transport_security import MAX_LENGTH_DIGITS, length_digits
from .write_body import require_unmasked_fields

_logger = logging.getLogger(__name__)


UNSENT_META_KEY = "unifi-fabric/request-disposition"
_GUARDED_VALIDATION_ATTEMPTS = 3
GUARD_CAPACITY_SECONDS: Final = 15 * 60


#: How much of an upstream error body the write-error log line keeps.
_UPSTREAM_ERROR_LOG_MAX = 2048


#: Transport failures raised before the request left this process: nothing was sent.
_NOT_SENT_ERRORS: tuple[type[httpx.HTTPError], ...] = (
    httpx.ConnectError,
    httpx.ConnectTimeout,
    httpx.PoolTimeout,
    httpx.ProxyError,
    httpx.UnsupportedProtocol,
    httpx.LocalProtocolError,
)


class _SendRecord:
    """One attempt's physical send boundary, called when the request left (its headers
    were sent, a response arrived, or a transport error came after it left).

    The tool's upstream call count and the console's pacing window both count the
    request here, once: a reservation is stamped into the window only at this call.
    """

    __slots__ = ("counted", "reservation")

    def __init__(self) -> None:
        self.counted = False
        self.reservation: pacing.Reservation | None = None

    def __call__(self) -> None:
        if not self.counted:
            note_upstream_call()
            self.counted = True
        if self.reservation is not None:
            self.reservation.commit()

    def release(self) -> None:
        """Detach the reservation and give back its place if the send never left."""
        reservation, self.reservation = self.reservation, None
        if reservation is not None:
            reservation.release()


def _request_left(exc: httpx.HTTPError) -> bool:
    """False for a transport failure before the request left (it never reached the
    controller); anything later may have reached it."""
    return not isinstance(exc, _NOT_SENT_ERRORS)


#: Read tools that verify a write, by upstream family (path prefix, tool names).
_VERIFY_TOOLS: tuple[tuple[str, str], ...] = (
    ("/v1/carrier/", "list_carrier_subscribers / list_carrier_service_plans"),
    ("/v1/mobility/", "list_mobility_devices / list_mobility_workspaces"),
)

_CONSOLE_ROUTE = re.compile(r"^/v1/connector/consoles/([^/]+)/proxy/(.*)\Z")


def unknown_outcome_hint(path: str) -> str:
    """Advice appended after an uncertain write; the upstream status and body stay intact.

    Names the read tool that verifies the affected resource: a console route
    (``/v1/connector/consoles/{id}/proxy/...``) is read back with ``fabric_connector_get``
    on the same console (or the typed get_/list_ tool for that resource). A state-changing
    GET route (:func:`~.read_only.state_changing_get_route`) is verified through the camera
    it acts on, never by sending the action GET again.
    """
    verify = "the get_/list_ tool for the affected resource"
    if re.fullmatch(r"/ea/sites/[^/]+/rest/firewallrule", path):
        verify = "list_firewall_rules for the same host and site"
    for prefix, tools in _VERIFY_TOOLS:
        if path.startswith(prefix):
            verify = tools
            break
    else:
        match = _CONSOLE_ROUTE.match(path)
        if match is not None and state_changing_get_route(path):
            # The action is itself a GET: reading the same path back would repeat it.
            camera = match.group(2).rsplit("/", 1)[0]
            verify = (
                f"get_camera, or fabric_connector_get on console {match.group(1)} (GET "
                f"{camera}, not GET {match.group(2)}, which repeats the action)"
            )
        elif match is not None:
            verify = (
                f"fabric_connector_get on console {match.group(1)} (GET {match.group(2)}, "
                "or its collection for a create, delete or action route) or the typed "
                "get_/list_ tool for that resource"
            )
    return (
        "; outcome unknown: the write may have been applied; it was not retried. "
        f"Verify with {verify} before retrying."
    )


_secure_random = random.SystemRandom()


NON_CHARSET_CODECS = frozenset(
    {"idna", "punycode", "unicode-escape", "raw-unicode-escape", "undefined", "charmap"}
)


def text_codec(charset: str) -> str | None:
    """A real character-set codec, excluding Python transforms and non-text codecs."""
    try:
        info = codecs.lookup(charset)
    except Exception:
        return None
    if not getattr(info, "_is_text_encoding", True) or info.name in NON_CHARSET_CODECS:
        return None
    return info.name


def content_type_charset(content_type: str | None) -> str | None:
    """The raw charset parameter (None when absent or empty)."""
    for param in (content_type or "").split(";")[1:]:
        name, _, value = param.partition("=")
        if name.strip().lower() == "charset":
            return value.strip().strip('"').strip("'") or None
    return None


def declared_text_codec(content_type: str | None) -> str | None:
    """Declared text codec, UTF-8 when absent, or None for an unusable charset."""
    charset = content_type_charset(content_type)
    return text_codec(charset) if charset else "utf-8"


def readable_response(resp: httpx.Response) -> httpx.Response:
    """``resp``, with a declared charset that is not a character set ignored for decoding.

    ``resp.text`` decodes with whatever codec the ``charset`` parameter names. Python
    knows codec names that are transforms, not text encodings (``hex``, ``base64``,
    ``rot13``, ``zlib`` ...), and reading the text of a response that declares one raises
    from inside the codec. Such a charset is unusable (:func:`declared_text_codec` is
    None): the body is then decoded as for a missing charset, UTF-8 with replacement. The
    header itself is left as received.

    Every response the client receives or rebuilds passes through here, so a caller that
    reads ``.text`` on a raw response is covered too.
    """
    if declared_text_codec(resp.headers.get("content-type")) is None:
        try:
            resp.encoding = "utf-8"
        except ValueError:  # the text was already read (and so already decoded)
            pass
    return resp


def _is_utf8_text(content: bytes) -> bool:
    """True when ``content`` is UTF-8 text: it decodes strictly and carries no NUL byte."""
    try:
        bytes(content).decode("utf-8")
    except UnicodeDecodeError:
        return False
    return b"\x00" not in content


def _with_content(resp: httpx.Response, content: bytes) -> httpx.Response:
    """``resp`` rebuilt around a masked ``content``; its other headers are kept as received."""
    headers = [
        (name, value)
        for name, value in resp.headers.raw
        if name.lower() not in (b"content-length", b"content-encoding")
    ]
    return readable_response(
        httpx.Response(
            resp.status_code,
            headers=headers,
            content=content,
            request=resp.request,
            extensions=resp.extensions,
        )
    )


#: Most decoded bytes an upstream HTTP response body may produce.
MAX_RESPONSE_BYTES: int = 64 * 1024 * 1024
#: Framing allowance above :data:`MAX_RESPONSE_BYTES` on raw wire bytes before decoding.
_RESPONSE_WIRE_OVERHEAD_BYTES: int = 1024 * 1024


class _ResponseTooLarge(Exception):
    """An upstream HTTP response exceeds :data:`MAX_RESPONSE_BYTES` (or its wire cap)."""

    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


class _BoundedDecoder:
    """Incremental Content-Encoding decoder with a hard output-byte cap."""

    def feed(self, data: bytes, remaining: int, *, status_code: int, cap: int) -> bytes:
        raise NotImplementedError

    def finish(self, remaining: int, *, status_code: int, cap: int) -> bytes:
        return b""


class _ZlibBoundedDecoder(_BoundedDecoder):
    def __init__(self, *, gzip_mode: bool) -> None:
        self._gzip_mode = gzip_mode
        self._first = True
        self._dec = zlib.decompressobj(16 + zlib.MAX_WBITS if gzip_mode else zlib.MAX_WBITS)

    def feed(self, data: bytes, remaining: int, *, status_code: int, cap: int) -> bytes:
        if not data:
            return b""
        out = bytearray()
        chunk = data
        while chunk:
            budget = (remaining - len(out)) + 1
            try:
                piece = self._dec.decompress(chunk, budget)
            except zlib.error as exc:
                if not self._gzip_mode and self._first:
                    self._first = False
                    self._dec = zlib.decompressobj(-zlib.MAX_WBITS)
                    continue
                raise httpx.DecodingError(str(exc)) from exc
            self._first = False
            out.extend(piece)
            if len(out) > remaining:
                raise _ResponseTooLarge(status_code, f"inflates past {cap} bytes")
            tail = self._dec.unconsumed_tail
            if tail:
                if not piece and len(tail) == len(chunk):
                    raise httpx.DecodingError("compressed stream made no forward progress")
                chunk = tail
            elif self._gzip_mode and self._dec.eof and self._dec.unused_data:
                chunk = self._dec.unused_data
                self._dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
            else:
                chunk = b""
        return bytes(out)

    def finish(self, remaining: int, *, status_code: int, cap: int) -> bytes:
        try:
            piece = self._dec.flush(max(1, remaining + 1))
        except zlib.error as exc:
            raise httpx.DecodingError(str(exc)) from exc
        if len(piece) > remaining:
            raise _ResponseTooLarge(status_code, f"inflates past {cap} bytes")
        return piece


class _BrotliBoundedDecoder(_BoundedDecoder):
    def __init__(self, brotli_mod: Any) -> None:
        self._dec = brotli_mod.Decompressor()
        self._error = brotli_mod.error

    def feed(self, data: bytes, remaining: int, *, status_code: int, cap: int) -> bytes:
        if not data:
            return b""
        out = bytearray()
        chunk = data
        try:
            while True:
                budget = (remaining - len(out)) + 1
                piece = self._dec.process(chunk, output_buffer_limit=budget)
                out.extend(piece)
                if len(out) > remaining:
                    raise _ResponseTooLarge(status_code, f"inflates past {cap} bytes")
                if self._dec.can_accept_more_data():
                    break
                chunk = b""
                if not piece:
                    break
        except self._error as exc:
            raise httpx.DecodingError(str(exc)) from exc
        return bytes(out)

    def finish(self, remaining: int, *, status_code: int, cap: int) -> bytes:
        out = bytearray()
        try:
            while not self._dec.is_finished():
                budget = (remaining - len(out)) + 1
                piece = self._dec.process(b"", output_buffer_limit=budget)
                out.extend(piece)
                if len(out) > remaining:
                    raise _ResponseTooLarge(status_code, f"inflates past {cap} bytes")
                if not piece:
                    break
        except self._error as exc:
            raise httpx.DecodingError(str(exc)) from exc
        return bytes(out)


class _ZstdBoundedDecoder(_BoundedDecoder):
    def __init__(self, zstd_mod: Any) -> None:
        self._zstd = zstd_mod
        self._error = zstd_mod.ZstdError
        self._in_buf = bytearray()
        self._reader = zstd_mod.ZstdDecompressor().stream_reader(
            self, read_across_frames=True, closefd=False
        )

    def read(self, size: int = -1) -> bytes:
        if not self._in_buf:
            return b""
        if size < 0 or size >= len(self._in_buf):
            data = bytes(self._in_buf)
            self._in_buf.clear()
            return data
        data = bytes(self._in_buf[:size])
        del self._in_buf[:size]
        return data

    def feed(self, data: bytes, remaining: int, *, status_code: int, cap: int) -> bytes:
        if not data:
            return b""
        self._in_buf.extend(data)
        out = bytearray()
        try:
            while True:
                budget = (remaining - len(out)) + 1
                piece = self._reader.read(budget)
                if not piece:
                    break
                out.extend(piece)
                if len(out) > remaining:
                    raise _ResponseTooLarge(status_code, f"inflates past {cap} bytes")
        except self._error as exc:
            raise httpx.DecodingError(str(exc)) from exc
        return bytes(out)

    def finish(self, remaining: int, *, status_code: int, cap: int) -> bytes:
        out = bytearray()
        try:
            while True:
                budget = (remaining - len(out)) + 1
                piece = self._reader.read(budget)
                if not piece:
                    break
                out.extend(piece)
                if len(out) > remaining:
                    raise _ResponseTooLarge(status_code, f"inflates past {cap} bytes")
        except self._error as exc:
            raise httpx.DecodingError(str(exc)) from exc
        finally:
            self._reader.close()
        return bytes(out)


def _content_encodings(headers: httpx.Headers) -> list[str]:
    return [
        token.strip().lower()
        for value in headers.get_list("content-encoding")
        for token in value.split(",")
        if token.strip()
    ]


def _make_bounded_decoder(encoding: str) -> _BoundedDecoder | None:
    if encoding in ("gzip", "x-gzip"):
        return _ZlibBoundedDecoder(gzip_mode=True)
    if encoding == "deflate":
        return _ZlibBoundedDecoder(gzip_mode=False)
    if encoding == "br":
        try:
            brotli = importlib.import_module("brotli")
        except ImportError:
            return None
        return _BrotliBoundedDecoder(brotli)
    if encoding == "zstd":
        try:
            zstandard = importlib.import_module("zstandard")
        except ImportError:
            return None
        return _ZstdBoundedDecoder(zstandard)
    return None


async def _read_bounded_response(sent: httpx.Response) -> httpx.Response:
    """Stream ``sent`` into a materialized response bounded by :data:`MAX_RESPONSE_BYTES`."""
    cap = MAX_RESPONSE_BYTES
    wire_cap = cap + _RESPONSE_WIRE_OVERHEAD_BYTES
    status_code = sent.status_code
    encodings = _content_encodings(sent.headers)
    non_identity = [e for e in encodings if e != "identity"]

    decoders: list[_BoundedDecoder] = []
    if non_identity:
        for enc in reversed(non_identity):
            dec = _make_bounded_decoder(enc)
            if dec is None:
                # Unknown or unsupported encoding: keep raw bytes subject to the byte cap.
                decoders = []
                break
            decoders.append(dec)

    decoded_any = bool(decoders)
    length_cap = wire_cap if decoded_any else cap
    for raw_len in sent.headers.get_list("content-length"):
        digits = length_digits(raw_len.strip())
        if digits is not None and (len(digits) > MAX_LENGTH_DIGITS or int(digits) > length_cap):
            raise _ResponseTooLarge(
                status_code,
                f"Content-Length exceeds {length_cap} bytes",
            )

    # Pre-materialized responses (e.g. httpx.Response(200, json=...) from MockTransport/respx)
    # already populated ``_content`` and marked the stream consumed; enforce the cap directly.
    if hasattr(sent, "_content"):
        if len(sent.content) > cap:
            raise _ResponseTooLarge(status_code, f"exceeds {cap} bytes")
        return readable_response(sent)

    wire_total = 0
    if not decoded_any:
        raw_out = bytearray()
        async for chunk in sent.aiter_raw():
            wire_total += len(chunk)
            if wire_total > cap:
                raise _ResponseTooLarge(status_code, f"exceeds {cap} bytes")
            raw_out.extend(chunk)
        return readable_response(
            httpx.Response(
                status_code,
                headers=list(sent.headers.raw),
                content=bytes(raw_out),
                request=sent.request,
                extensions=sent.extensions,
                history=sent.history,
            )
        )

    stage_totals = [0] * len(decoders)
    decoded_out = bytearray()
    async for chunk in sent.aiter_raw():
        wire_total += len(chunk)
        if wire_total > wire_cap:
            raise _ResponseTooLarge(status_code, f"exceeds {wire_cap} wire bytes")
        data = chunk
        for idx, dec in enumerate(decoders):
            remaining = cap - stage_totals[idx]
            data = dec.feed(data, remaining, status_code=status_code, cap=cap)
            stage_totals[idx] += len(data)
            if not data:
                break
        if data:
            decoded_out.extend(data)
    if wire_total > 0:
        for idx, dec in enumerate(decoders):
            remaining = cap - stage_totals[idx]
            tail = dec.finish(remaining, status_code=status_code, cap=cap)
            stage_totals[idx] += len(tail)
            if not tail:
                continue
            data = tail
            for next_idx in range(idx + 1, len(decoders)):
                next_rem = cap - stage_totals[next_idx]
                data = decoders[next_idx].feed(data, next_rem, status_code=status_code, cap=cap)
                stage_totals[next_idx] += len(data)
                if not data:
                    break
            if data:
                decoded_out.extend(data)
    rebuilt = _with_content(sent, bytes(decoded_out))
    rebuilt.extensions["unifi_decoded_content_encoding"] = True
    return rebuilt


#: Most bytes a gzip body sent without ``Content-Encoding`` may inflate to.
MAX_UNDECLARED_GZIP_BYTES: int = 32 * 1024 * 1024


class _UndeclaredGzipTooLarge(Exception):
    """An undeclared gzip body inflates past :data:`MAX_UNDECLARED_GZIP_BYTES`."""


def _inflate_undeclared_gzip(resp: httpx.Response) -> httpx.Response:
    """``resp`` with a textual body inflated when it is gzip with no ``Content-Encoding``.

    The Site Manager connector can drop that header. Anything that is not a complete,
    valid gzip stream is returned unchanged, never partly inflated.
    """
    if (
        "content-encoding" in resp.headers
        or resp.extensions.get("unifi_decoded_content_encoding")
        or not resp.content.startswith(b"\x1f\x8b")
    ):
        return resp
    media = resp.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if not (
        media.startswith("text/")
        or media.endswith("+json")
        or media in ("application/json", "application/x-ndjson", "application/csv")
    ):
        return resp
    inflated = bytearray()
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(resp.content)) as stream:
            while chunk := stream.read(64 * 1024):
                inflated += chunk
                if len(inflated) > MAX_UNDECLARED_GZIP_BYTES:
                    raise _UndeclaredGzipTooLarge
    except (OSError, EOFError, zlib.error):
        return resp
    return _with_content(resp, bytes(inflated))


def _scrub_content_type(value: bytes, secrets: tuple[str, ...]) -> bytes:
    """Keep recognised media/codec identifiers; scrub other header text as usual."""
    parts = value.split(b";")
    media = parts[0].strip().decode("ascii", errors="replace").lower()
    if mimetypes.guess_extension(media) is None:
        parts[0] = scrub_bytes(parts[0], secrets)
    for index in range(1, len(parts)):
        name, sep, parameter = parts[index].partition(b"=")
        if sep and name.strip().lower() == b"charset":
            try:
                codec = text_codec(parameter.strip().strip(b'"').strip(b"'").decode("ascii"))
            except UnicodeError:
                pass
            else:
                if codec is not None:
                    continue
        parts[index] = scrub_bytes(parts[index], secrets)
    return b";".join(parts)


class UniFiConnectionError(Exception):
    """Raised when a network-level error prevents reaching the UniFi API.

    request_sent records whether a transport failure occurred before or after
    dispatch. None means the disposition is unknown.
    """

    def __init__(
        self, message: str, *, request_sent: bool | None = None, status: int | None = None
    ) -> None:
        super().__init__(message)
        self.request_sent = request_sent
        #: The upstream HTTP status of an error answer (None for a transport failure).
        self.status = status


class UniFiHTTPError(UniFiConnectionError, ToolError):
    """An upstream HTTP error safely reported by FastMCP."""


def _add_auth_hint(response: httpx.Response, text: str) -> None:
    hint = response.extensions.get("unifi_auth_hint", "")
    response.extensions["unifi_auth_hint"] = (hint + text).lstrip("; ")


def log_reason(exc: BaseException) -> str:
    """A bounded reason code for a log line about a failed upstream call.

    The exception text carries the complete upstream body for the caller; a log line
    never does (``UNIFI_LOG_LEVEL``: request/response bodies are not logged; the one
    exception is the audited write-error line, :meth:`UniFiClient._audit_write`). This is
    ``HTTP <status>`` for an upstream error answer (also when a wrapping error chains
    it as its cause), else the exception type name.
    """
    seen: set[int] = set()
    cause: BaseException | None = exc
    while cause is not None and id(cause) not in seen:
        seen.add(id(cause))
        status = getattr(cause, "status", None)
        if isinstance(cause, UniFiConnectionError) and isinstance(status, int):
            return f"HTTP {status}"
        cause = cause.__cause__
    return type(exc).__name__


class ResponseShapeError(UniFiConnectionError, ValueError):
    """An upstream field of the wrong JSON type (an int or list where a string is
    expected, a string where an object is expected).

    Both a :class:`UniFiConnectionError` (the upstream answered something unusable) and a
    ``ValueError`` (so a caller that skips one bad record on ``ValueError`` keeps doing
    so), never a bare ``TypeError`` / ``AttributeError``.
    """


class ClassicApiError(UniFiConnectionError):
    """A Classic controller route answered HTTP 2xx without ``meta.rc == "ok"``.

    The Classic surface (``api/s/<site>/...``, ``api/self``, ``api/stat/sites``) reports
    its outcome in the body: ``{"meta": {"rc": "error", "msg": "api.err.X"}, "data": []}``
    with HTTP 200 is a rejected request, not a success. The message carries the complete
    upstream body (meta and data, verbatim) like every other upstream error.
    """


#: The controller's Classic envelope is used on the connector's legacy Network API
#: and on Site Manager's Early Access Classic REST routes (e.g. firewall-rule creation).
CLASSIC_ROUTE_RE = re.compile(
    r"^(?:/v1/connector/consoles/[^/]+/proxy/network/api|/ea/sites/[^/]+/rest)(?:/|\Z)"
)


#: True inside :func:`unmasked_read`: the read-before of a read-merge-write.
_UNMASKED_READ: ContextVar[bool] = ContextVar("unifi_unmasked_read", default=False)


@contextmanager
def unmasked_read() -> Iterator[None]:
    """The internal read-before of a read-merge-write, exempt from the response mask.

    A whole-record write (read the stored record, lay the caller's change over it, send
    the record back) must send the stored secrets back as they are. Under
    ``UNIFI_REDACT_SECRETS`` a masked read puts ``***REDACTED***`` in their place, the
    write path drops every masked field, and the record would be sent without its secret,
    which a replace-semantics route clears. Inside this scope a successful GET is returned
    unmasked (neither route-masked nor scrubbed of the call's bound values; configured
    server secrets are still scrubbed); its values are still bound into the call's scrub
    scope, so no log, audit line or error shows them, and a dry-run preview masks the
    request body. Wrap only the read whose record is merged and written; mask a record
    the caller also sees with :func:`masked_read`.
    """
    token = _UNMASKED_READ.set(True)
    try:
        yield
    finally:
        _UNMASKED_READ.reset(token)


def is_classic_route(path: Any) -> bool:
    """True when ``path`` (a request path, query string ignored) is a Classic route."""
    return isinstance(path, str) and CLASSIC_ROUTE_RE.match(path.split("?", 1)[0]) is not None


def classic_rc_error(path: Any, status: Any, body: Any) -> str | None:
    """Why a Classic response is not a success, or ``None``.

    The one rule for the whole server (typed tools through :meth:`UniFiClient.request`,
    the generic relay through its ``_classicRcError`` marker): a Classic route's response
    is a success only when the HTTP status is 2xx AND ``meta.rc == "ok"``. ``None`` for a
    non-Classic path, a non-2xx status (already an HTTP error), ``rc == "ok"``, or a body
    that carries no ``meta`` at all (no envelope states an outcome; passed through).
    Otherwise the reason names the status, ``meta.rc`` and ``meta.msg`` as received; the
    caller attaches the complete body verbatim.

    ``body`` is the decoded body (:func:`decode_body`).
    """
    if not is_classic_route(path):
        return None
    if not isinstance(status, int) or isinstance(status, bool) or not 200 <= status < 300:
        return None
    if not isinstance(body, dict) or "meta" not in body:
        # No Classic envelope (an empty, text or bare-JSON body, or an object without
        # ``meta``): nothing in it states an outcome, so it passes through verbatim like
        # any 2xx body, and an applied write is never reported as failed on its shape.
        return None
    meta = body["meta"]
    if not isinstance(meta, dict):
        return (
            f"HTTP {status} with a meta that is not an object ({describe_shape(meta)}): "
            "the controller did not report success"
        )
    rc = meta.get("rc")
    if rc == "ok":
        return None
    reason = (
        f"HTTP {status} with meta.rc {upstream_error_text(rc)!r}"
        if "rc" in meta
        else f"HTTP {status} without meta.rc"
    )
    if "msg" in meta:
        reason += f" (meta.msg {upstream_error_text(meta['msg'])!r})"
    return reason + ": the controller did not report success"


#: ``httpx.Response.extensions`` key on a reply returned with ``raise_on_error=False`` whose
#: 2xx is an upstream error: ``(outcome, reason)``, ``outcome`` being ``"classic_rc_error"``
#: or ``"upstream_error_body"``. Classified from the response as received, so it holds even
#: when the opt-in redaction masked the body.
UPSTREAM_ERROR_EXTENSION = "unifi_upstream_error"


class UpstreamErrorBodyError(UniFiConnectionError):
    """A Network v2 route answered HTTP 2xx with a bare ``{"error": {...}}`` envelope.

    The console can refuse a request with HTTP 200 and a body whose only member is an
    ``error`` object (``{"error": {"code": 400, "message": "api.err.X"}}``). That is a
    rejected request, not a success. The message carries the complete upstream body,
    verbatim, like every other upstream error.
    """


#: A Network v2 route reached through the Fabric connector (``network/v2/api/...``), the
#: surface whose refusals can arrive as an ``error`` envelope with HTTP 2xx.
V2_ROUTE_RE = re.compile(r"^/v1/connector/consoles/[^/]+/proxy/network/v2/api(?:/|\Z)")


def is_v2_route(path: Any) -> bool:
    """True when ``path`` (a request path, query string ignored) is a Network v2 route."""
    return isinstance(path, str) and V2_ROUTE_RE.match(path.split("?", 1)[0]) is not None


def _bulk_partial_failure(body: Any) -> str | None:
    """Why an HTTP 207 body is a partial failure, or ``None``.

    Ubiquiti's v2 API answers a bulk operation that failed for some devices (the rolling-upgrade
    eligibility and time-estimate routes, ``ucore/devices/update``) with HTTP 207 and
    ``{"success": [...], "errors": [...]}``. A non-empty ``errors`` list means the console did
    not report full success; an empty one, or any other 207 shape, is passed through.
    """
    if not isinstance(body, dict):
        return None
    success, errors = body.get("success"), body.get("errors")
    if not isinstance(success, list) or not isinstance(errors, list) or not errors:
        return None
    return (
        f"HTTP 207 with {len(errors)} entries in errors ({len(success)} in success): "
        "the console did not report full success"
    )


def v2_error_envelope(path: Any, status: Any, body: Any) -> str | None:
    """Why a Network v2 response is an error answered with HTTP 2xx, or ``None``.

    The one rule for the whole server (typed tools through :meth:`UniFiClient.request`,
    the generic relay through its ``_upstreamError`` marker). It matches two shapes on a v2
    route. (1) A 2xx status and a decoded body that is a JSON object whose ONLY member is
    ``error``, itself an object carrying a ``code`` (a number or a string) and a string
    ``message``, at any 2xx status including 207. (2) HTTP 207 with
    ``{"success": [...], "errors": [non-empty]}``, Ubiquiti's bulk partial failure
    (:func:`_bulk_partial_failure`). Anything else is passed through as a
    success body: a record or list, an object with ``data`` or any other member beside
    ``error`` (``{"data": [...], "error": {}}``), a string ``error``, an ``error`` nested
    deeper, a 207 whose ``errors`` is empty, a non-v2 route, a non-2xx status (already an HTTP
    error).

    ``body`` is the decoded body (:func:`decode_body`); the caller attaches it verbatim.
    """
    if not is_v2_route(path):
        return None
    if not isinstance(status, int) or isinstance(status, bool) or not 200 <= status < 300:
        return None
    if status == 207:
        # The bulk partial failure is the 207-only shape. Any other 207 body still meets
        # the ordinary envelope rule below (an intermediary can rewrite the status).
        partial = _bulk_partial_failure(body)
        if partial is not None:
            return partial
    if not isinstance(body, dict) or set(body) != {"error"}:
        return None
    error = body["error"]
    if not isinstance(error, dict) or not isinstance(error.get("message"), str):
        return None
    code = error.get("code")
    if isinstance(code, bool) or not isinstance(code, int | str) or code == "":
        return None
    return (
        f"HTTP {status} with an error object (code {upstream_error_text(code)}, message "
        f"{upstream_error_text(error['message'])!r}): the console did not report success"
    )


#: Where HTTP 408 comes from on this server's routes, and what it means. The pinned Site
#: Manager spec documents 408 on the five ``/v1/connector/consoles/{id}/*path`` verbs: the
#: connector terminates a proxied request that does not finish within its per-request
#: limit, and the route needs console firmware at or above the connector minimum.
_HINT_408 = (
    "HTTP 408 comes from the Fabric connector (Site Manager spec, connector consoles "
    "routes): the proxied request did not finish within the connector's request time "
    "limit of 25 seconds, or the console is offline or restarting, or its firmware is "
    "below the connector minimum of 5.0.3. Check the console state with list_hosts; for "
    "a wide read send a smaller window or page size."
)

#: The same spec: "Each console is limited to 100 requests per minute".
_HINT_429_CONNECTOR = (
    "the Fabric connector limits each console to 100 requests per minute (Site Manager "
    "spec, connector consoles routes); wait for the window to reopen, and prefer fewer, "
    "larger requests (a bigger page size) over many small ones."
)

#: The same spec: "the upstream response body is limited to 10 MB; larger responses are
#: not supported". The spec names no status for it; the connector answers 502 when it
#: cannot return the proxied response, so a 502 on a wide read is hinted as a possible match.
_HINT_502_CONNECTOR = (
    "HTTP 502 from the Fabric connector: the console's response could not be returned. "
    "Possible causes: the console is offline or restarting, or the response body is over "
    "the connector's 10 MB limit (Site Manager spec: larger responses are not supported); "
    "for a wide read send a smaller window or page size."
)

#: A request routed through the Fabric connector (``/v1/connector/consoles/{id}/...``).
_CONNECTOR_ROUTE_RE = re.compile(r"^/v1/connector/consoles/[^/]+/")


def is_connector_route(path: Any) -> bool:
    """True when ``path`` goes through the Fabric connector (any console route)."""
    return isinstance(path, str) and _CONNECTOR_ROUTE_RE.match(path) is not None


def connector_rate_hint(path: Any) -> str:
    """The per-console request limit hint for a 429 on a connector route, else ``""``."""
    return f"\nHint: {_HINT_429_CONNECTOR}" if is_connector_route(path) else ""


#: The Network statistics service route family (``network/v2/api/stats`` and below).
_V2_STATS_ROUTE_RE = re.compile(r"/proxy/network/v2/api/stats(?:/|\Z)")

_HINT_STATS_404 = (
    "an HTML 404 from the Network v2 statistics routes (/v2/api/stats/*) means this "
    "console's Network application does not serve that statistics route. The route family is "
    "in Ubiquiti's Network 10.6.109 and 11.0.99 server packages, so the Network version alone "
    "does not explain it (check the version and that the application is running with "
    "get_network_application_info)."
)


def _looks_like_html(text: str) -> bool:
    head = text.lstrip()[:512].lower()
    return head.startswith("<!doctype html") or head.startswith("<html") or "<html" in head


def route_hint(status: int, path: str, text: str) -> str:
    """Advice for an upstream status that has one beyond a key problem, or ``""``.

    Appended after the verbatim upstream body, never in place of it: HTTP 408 (the
    connector's 25 s request limit, an offline console or firmware below 5.0.3), HTTP 502
    on a connector route (an unreachable console, or a response over the 10 MB limit) and an
    HTML 404 from ``/v2/api/stats/*`` (a Network application that does not serve that route).
    """
    if status == 408:
        return f"\nHint: {_HINT_408}"
    if status == 502 and is_connector_route(path):
        return f"\nHint: {_HINT_502_CONNECTOR}"
    if (
        status == 404
        and _V2_STATS_ROUTE_RE.search(path.split("?", 1)[0])
        and _looks_like_html(text)
    ):
        return f"\nHint: {_HINT_STATS_404}"
    return ""


def parse_retry_after(value: Any, *, now: float | None = None) -> float | None:
    """Seconds to wait from a ``Retry-After`` header value, or ``None`` when unusable.

    The header is either delay-seconds (a non-negative number) or an HTTP date; a date in
    the past is a zero wait. A missing, empty, negative, non-finite or unparsable value is
    ``None``: the caller keeps its own backoff.
    """
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    try:
        seconds = float(text)
    except ValueError:
        pass
    else:
        return seconds if math.isfinite(seconds) and seconds >= 0 else None
    try:
        moment = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        return None
    if moment.tzinfo is None:
        return None
    return max(0.0, moment.timestamp() - (time.time() if now is None else now))


def wrong_type_error(name: str, value: Any, expected: str = "a string") -> ResponseShapeError:
    """The actionable shape error for a field ``name`` holding ``value`` of the wrong type."""
    return ResponseShapeError(
        f"Unexpected response shape: {name!r} is {describe_shape(value)} ("
        f"{upstream_error_text(value)}), "
        f"expected {expected}"
    )


def is_finite_number(value: Any) -> bool:
    """True for a JSON number (an ``int`` or ``float``, never a ``bool``) that is finite."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return False
    return not isinstance(value, float) or math.isfinite(value)


def finite_number(value: Any, name: str) -> int | float | None:
    """An upstream number field read strictly: the number when it is a finite
    JSON number, ``None`` when it is not a number at all (absent, null, a string -- never
    coerced). NaN / Infinity (which Python's JSON decoder accepts as bare tokens) is a
    :class:`ResponseShapeError` naming the field: it is not a JSON number, and a
    non-finite value must never reach arithmetic or a serializer that rejects it."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        raise wrong_type_error(name, value, "a finite number")
    return value


# --------------------------------------------------------------------------- paging fields
# One strict reader per pagination control a drain consumes. A wrong-typed
# control (an int nextToken, a string totalCount, a links that is not an object) is a
# ResponseShapeError naming the field and the request -- never a TypeError from a set
# lookup, a truthy string read as "more", or a total silently ignored.


def read_page_token(data: Any, field: str, path: str, name: str | None = None) -> str | None:
    """The cursor ``data[field]`` (``nextToken`` / ``nextCursor``): a string, or ``None``
    when absent, null or empty (the last page)."""
    value = data.get(field) if isinstance(data, dict) else None
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise wrong_type_error(f"{name or field} of GET {path}", value, "a string or null")
    return value


def page_total(data: Any, path: str) -> int | None:
    """The upstream total (``totalCount``; Mobility's ``total``): a non-negative integer,
    or ``None`` when the upstream reports none (absent or null)."""
    if not isinstance(data, dict):
        return None
    for field in ("totalCount", "total"):
        if field not in data or data[field] is None:
            continue
        value = data[field]
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise wrong_type_error(
                f"{field} of GET {path}", value, "a non-negative integer or null"
            )
        return value
    return None


def page_has_next_link(data: Any, path: str) -> bool:
    """True when ``data.links.next`` names a next page. ``links`` must be an object (or
    absent / null) and ``links.next`` a string (or absent / null)."""
    if not isinstance(data, dict):
        return False
    links = data.get("links")
    if links is None:
        return False
    if not isinstance(links, dict):
        raise wrong_type_error(f"links of GET {path}", links, "an object ({prev, next}) or null")
    nxt = links.get("next")
    if nxt is None:
        return False
    if not isinstance(nxt, str):
        raise wrong_type_error(f"links.next of GET {path}", nxt, "a string or null")
    return bool(nxt)


def page_has_more(meta: dict[str, Any], path: str) -> bool:
    """Carrier Fabric ``meta.hasMore``: a boolean (absent / null reads as false), never
    a truthy string such as ``"false"``."""
    value = meta.get("hasMore")
    if value is None:
        return False
    if not isinstance(value, bool):
        raise wrong_type_error(f"meta.hasMore of GET {path}", value, "a boolean")
    return value


class RateLimitError(ToolError):
    """Raised when rate limit is exceeded after all retries."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.status = 429


_ID_SAFE_RE = re.compile(r"^[a-zA-Z0-9_-]+\Z")
_HOST_ID_SAFE_RE = re.compile(r"^[a-zA-Z0-9_:-]+\Z")
_UNSAFE_PATH_RE = re.compile(r"\.\.|[\x00\r\n]")
_SCHEME_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+.-")


def _starts_with_scheme(value: str) -> bool:
    """True when ``value`` starts with a URL scheme (``https:``, ``javascript:``,
    ``C:`` ...): a letter, then letters, digits, ``+``, ``.`` or ``-``, then ``:``."""
    colon = value.find(":")
    if colon <= 0:
        return False
    scheme = value[:colon]
    return scheme[0].isascii() and scheme[0].isalpha() and all(c in _SCHEME_CHARS for c in scheme)


_UNSAFE_CONTROL_RE = re.compile(r"[\x00\r\n]")


def has_dot_segment(path: str) -> bool:
    """True when ``path`` (query dropped), or any percent-decoding of it, holds a ``.`` /
    ``..`` segment (``/`` or ``\\`` separated); fail-closed when it is still changing after
    as many rounds as :func:`~unifi_fabric.read_only.decoded_path` undoes, one more than
    a :func:`path_segment` value's own check allows, so an id that check accepted (and
    then encoded once more into the path) always decodes in time."""
    seen = path.split("?", 1)[0]
    for _ in range(_PATH_DECODE_ROUNDS):
        if any(part in (".", "..") for part in re.split(r"[/\\]", seen)):
            return True
        decoded = unquote(seen)
        if decoded == seen:
            return False
        seen = decoded
    return True


#: Decoding rounds for the request-path dot-segment check (a path_segment value is
#: checked over 4; the path holds it encoded once more).
_PATH_DECODE_ROUNDS = 8


def unsafe_path_reason(path: Any) -> str | None:
    """Why ``path`` cannot be sent by :meth:`UniFiClient.request`, or None.

    Defense in depth for the one request chokepoint: the path must be a string that
    starts with ``/`` (never an absolute URL, a scheme-bearing value or a scheme-relative
    ``//host`` -- httpx would send the API key header to that host). The path as given
    may not hold ``..`` or a NUL, CR or LF, and its percent-decoded form
    (:func:`~unifi_fabric.read_only.decoded_path`, so ``%2e%2e``, ``%252e%252e`` and
    ``%0a`` count) may not hold a ``.`` / ``..`` segment or a NUL, CR or LF. An id that
    :func:`path_segment` encoded (``a..b`` -> ``a%2E%2Eb``) is one segment, never a dot
    segment, so it still passes.
    """
    if not isinstance(path, str):
        return f"is {type(path).__name__}, not a string"
    if _starts_with_scheme(path) or "://" in path.split("?", 1)[0]:
        return "is an absolute URL or carries a scheme; pass a path starting with '/'"
    if not path.startswith("/"):
        return "does not start with '/'"
    decoded = decoded_path(path)
    if path.startswith("//") or decoded.startswith("//") or "://" in decoded:
        return "is (or decodes to) a URL with a host ('//host'); pass a path starting with one '/'"
    if _UNSAFE_PATH_RE.search(path) or _UNSAFE_CONTROL_RE.search(decoded) or has_dot_segment(path):
        return "contains traversal sequences or control characters (percent-encoded included)"
    return None


# Write-vs-read request classification lives in ``read_only.is_write_request``: one
# classifier decides read-only refusal, dry-run, audit and additive-key stripping, so
# those modes can never disagree about which request is a write. Re-exported here.


def _outcome_label(status: int | None) -> str:
    if status is None:
        return "no_response"
    if 200 <= status < 300:
        return "success"
    # A 3xx is not a success: redirects are never followed, so the request did not land.
    return f"http_{status}"


def _transport_label(exc: Exception) -> str:
    if isinstance(exc, httpx.TimeoutException):
        return "Request timed out"
    if isinstance(exc, httpx.ConnectError):
        return "Connection failed"
    if isinstance(exc, httpx.NetworkError):
        return "Network error"
    if isinstance(exc, httpx.RemoteProtocolError | httpx.LocalProtocolError):
        return "Protocol error"
    return "Transport error"


def _transport_cause(exc: BaseException) -> str:
    """``Class: message`` for a transport error, following the cause chain when the
    httpx message is empty (e.g. a refused connection on a non-TLS port)."""
    parts: list[str] = []
    current: BaseException | None = exc
    seen = 0
    while current is not None and seen < 4:
        text = str(current).strip()
        parts.append(f"{type(current).__name__}: {text}" if text else type(current).__name__)
        current = current.__cause__  # explicit chain only (httpx maps from httpcore)
        seen += 1
    joined = " <- ".join(parts)
    if not any(str(p).partition(": ")[2] for p in parts):
        joined += " (no further detail from the network stack)"
    return joined


def strip_additive_keys(body: Any) -> Any:
    """Drop the additive ``_``-prefixed top-level keys this server adds to read results.

    Read results may carry server-added keys (``_keyLabel``, ``_resolved_networks``,
    ``_warnings``, ...); a caller that feeds a read result back into a write must not
    send them upstream. ``_id`` is a real Classic REST field and is kept. A non-dict
    body is returned unchanged; the input is never mutated.
    """
    if not isinstance(body, dict):
        return body
    return {k: v for k, v in body.items() if not k.startswith("_") or k == "_id"}


def multipart_summary(files: dict[str, Any]) -> list[dict[str, Any]]:
    """What a multipart ``files`` mapping would send, without the content.

    One entry per part: ``{field, filename, contentType, sizeBytes}``. The content type is
    the one the part declares, else the one httpx would send (guessed from the filename,
    ``application/octet-stream`` when it cannot be guessed). The bytes are never included.
    """
    out: list[dict[str, Any]] = []
    for field, part in files.items():
        filename: Any = None
        content: Any = part
        content_type: Any = None
        if isinstance(part, tuple):
            filename = part[0] if len(part) > 0 else None
            content = part[1] if len(part) > 1 else None
            content_type = part[2] if len(part) > 2 else None
        if isinstance(content, bytes | bytearray):
            size: int | None = len(content)
        elif isinstance(content, str):
            size = len(content.encode("utf-8"))
        elif hasattr(content, "getbuffer"):
            size = content.getbuffer().nbytes
        else:
            size = None
        if content_type is None and isinstance(filename, str):
            content_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        out.append(
            {"field": field, "filename": filename, "contentType": content_type, "sizeBytes": size}
        )
    return out


def _key_fingerprint(key: str) -> str:
    """A keyed one-way fingerprint of an API key, for cache keys only (never logged)."""
    return _fingerprint.key_digest(key)


#: ``message`` of the synthetic dry-run preview (see ``UniFiClient._dry_run_response``).
DRY_RUN_MESSAGE = "DRY RUN - no upstream write was performed"


def is_dry_run_preview(body: Any) -> bool:
    """True when a decoded write response is the client's ``dry-run policy`` preview.

    A tool that verifies its write (read-before / write / read-after) must return the
    preview instead of verifying: no write was sent, so a read-after can only show the
    unchanged state and would misreport the write as rejected.
    """
    return (
        isinstance(body, dict)
        and body.get("dryRun") is True
        and body.get("message") == DRY_RUN_MESSAGE
        and isinstance(body.get("preview"), dict)
    )


def describe_shape(value: Any) -> str:
    """A description of a JSON value's shape for unexpected-response errors.

    An object lists every key it carries; the list is never truncated.
    """
    if isinstance(value, dict):
        return f"object with keys {sorted(str(k) for k in value)}"
    if isinstance(value, list):
        return f"array of {len(value)} item(s)"
    return type(value).__name__


def nullable_object_records(items: Any, where: str) -> list[Any]:
    """Validate a spec-nullable object array without dropping its null placeholders."""
    if not isinstance(items, list):
        object_records(items, where)  # raises the normal array-shape error
    object_records([item for item in items if item is not None], where)
    return items


def object_records(items: Any, where: str) -> list[dict[str, Any]]:
    """``items`` as a list of JSON objects, or raise an actionable shape error.

    The one check for record lists the registry and the aggregation tools consume (the
    Site Manager host and site lists, the per-console site list): a list holding a bare
    value or a null entry raises :class:`UniFiConnectionError` naming ``where`` (the
    request), the first offending item's index and shape, and how many items are not
    objects, instead of failing later with a Python attribute error.
    """
    if not isinstance(items, list):
        raise UniFiConnectionError(
            f"Unexpected response shape from {where}: expected an array of objects, got "
            f"{describe_shape(items)}"
        )
    bad = [i for i, item in enumerate(items) if not isinstance(item, dict)]
    if bad:
        first = bad[0]
        raise UniFiConnectionError(
            f"Unexpected response shape from {where}: expected an array of objects, but "
            f"{len(bad)} of {len(items)} item(s) are not objects (item {first} is "
            f"{describe_shape(items[first])})"
        )
    return items


def error_body_text(text: str, *, redact_secrets: bool) -> str:
    """The upstream error body for an exception message: complete, never truncated.

    Identifiers (console ids, UUIDs, ObjectIds) are not secrets and are kept so the
    error stays actionable. Credential-named fields are masked only when the operator
    opted in with ``UNIFI_REDACT_SECRETS`` — the same opt-in, same field list, as
    response bodies. The API key is a request header and never appears here.
    """
    if not redact_secrets:
        return text
    try:
        parsed = json.loads(text)
    except ValueError:
        # Not one JSON document (text around a body, a repr, k=v pairs): every
        # credential field in it is masked where it stands.
        return mask_error_text(text)
    # ensure_ascii=False: upstream text (a non-ASCII name or message) stays verbatim
    # instead of becoming \uXXXX escapes; only the credential fields are masked.
    return json.dumps(redact_credentials(parsed), separators=(",", ":"), ensure_ascii=False)


def _error_redaction(client: Any) -> bool:
    """``client``'s ``UNIFI_REDACT_SECRETS`` setting, else the enclosing tool call's."""
    settings = getattr(client, "_settings", None)
    enabled = getattr(settings, "redact_secrets", None)
    return write_redaction_enabled() if enabled is None else bool(enabled)


def masked_read(client: Any, path: str, body: Any) -> Any:
    """``body`` as a masked GET of ``path`` returns it (unchanged with redaction off).

    For a record read inside :func:`unmasked_read` that the caller also sees.
    """
    return mask_response_body("GET", path, body, redact_secrets=_error_redaction(client))


_ABSENT = object()


def _is_mask(value: Any) -> bool:
    return isinstance(value, str) and value == REDACTION_MASK


def _holds_mask(value: Any) -> bool:
    if _is_mask(value):
        return True
    if isinstance(value, dict):
        return any(_holds_mask(item) for item in value.values())
    if isinstance(value, list):
        return any(_holds_mask(item) for item in value)
    return False


#: Where a mask sits in a body: object keys (``str``) and list indices (``int``).
type _MaskPath = tuple[str | int, ...]

#: Written in a refusal's mask path in place of a key the stored record does not use.
_CALLER_KEY = "<key>"


def _path_text(path: _MaskPath, shown: frozenset[str] | None = None) -> str:
    """``path`` as ``peers[0].auth.private_key``, the form the write path reports.

    With ``shown`` (the key names of the stored record) a key is named only when it is in
    ``shown``. Every other key, at any depth, is written :data:`_CALLER_KEY`: text the
    caller put where a key belongs (a token, a passphrase) can read exactly like a field
    name, so no key the server does not already know is echoed. The list indices still
    say where the mask sits.
    """
    text = ""
    for part in path:
        if isinstance(part, int):
            text += f"[{part}]"
            continue
        name = part if shown is None or part in shown else _CALLER_KEY
        text += f".{name}" if text else name
    return text


def _key_names(value: Any) -> frozenset[str]:
    """Every object key in ``value``, at any depth."""
    names: set[str] = set()
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            names.update(str(key) for key in item)
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return frozenset(names)


def _mask_paths(value: Any, path: _MaskPath) -> list[_MaskPath]:
    """The paths of every mask leaf in ``value`` (key names and indices only, no values)."""
    if _is_mask(value):
        return [path]
    if isinstance(value, dict):
        return [p for k, v in value.items() for p in _mask_paths(v, (*path, str(k)))]
    if isinstance(value, list):
        return [p for i, v in enumerate(value) for p in _mask_paths(v, (*path, i))]
    return []


def _list_element_masks(value: Any, path: _MaskPath) -> list[_MaskPath]:
    """Every mask inside a list element of ``value`` (scalar or object element): used where
    something of another type is stored, so no element can be matched (a masked object
    field outside any list is dropped by the write path and reported)."""
    if isinstance(value, dict):
        return [p for k, v in value.items() for p in _list_element_masks(v, (*path, str(k)))]
    if isinstance(value, list):
        return [p for i, v in enumerate(value) for p in _mask_paths(v, (*path, i))]
    return []


def _unsendable_masks(value: Any, path: _MaskPath) -> list[_MaskPath]:
    """Masks the write path cannot drop: a mask that is itself a list element (the write
    path drops masked object fields at any depth, never list elements)."""
    if isinstance(value, dict):
        return [p for k, v in value.items() for p in _unsendable_masks(v, (*path, str(k)))]
    if isinstance(value, list):
        return [
            p
            for i, v in enumerate(value)
            for p in ([(*path, i)] if _is_mask(v) else _unsendable_masks(v, (*path, i)))
        ]
    return []


def _only_masks(value: Any) -> bool:
    """True for the mask, or a non-empty object or list whose every leaf is the mask."""
    if _is_mask(value):
        return True
    if isinstance(value, dict):
        return bool(value) and all(_only_masks(item) for item in value.values())
    if isinstance(value, list):
        return bool(value) and all(_only_masks(item) for item in value)
    return False


def _same_except_masks(asked: Any, stored: Any) -> bool:
    """True when ``asked`` without its masks equals ``stored`` at the same paths.

    Identity is the non-mask projection: a key whose value holds only masks takes no part,
    whether or not ``stored`` has it. Every other key must be in ``stored`` and equal (an
    empty object or list is a real value).
    """
    if _is_mask(asked):
        return True
    if isinstance(asked, (dict, list)) and not asked:
        return asked == stored  # an empty object or list is a real value
    if isinstance(asked, dict):
        return isinstance(stored, dict) and all(
            _only_masks(value) or (key in stored and _same_except_masks(value, stored[key]))
            for key, value in asked.items()
        )
    if isinstance(asked, list):
        return (
            isinstance(stored, list)
            and len(asked) == len(stored)
            and all(_same_except_masks(a, b) for a, b in zip(asked, stored, strict=True))
        )
    return asked == stored and isinstance(asked, bool) == isinstance(stored, bool)


def _field(element: Any, key: str) -> Any:
    """``element[key]``, or ``_ABSENT`` (a non-object element has no id and never matches)."""
    return element.get(key, _ABSENT) if isinstance(element, dict) else _ABSENT


def _stored_element(asked: Any, stored: list[Any]) -> Any:
    """The ONE stored element ``asked`` is, else ``_ABSENT``.

    By its ``id`` or ``_id`` when it carries one (not masked); otherwise the stored element
    whose fields equal all of ``asked``'s non-mask fields. Two candidates are no match.
    """
    if isinstance(asked, dict):
        for key in ("id", "_id"):
            if key in asked and not _is_mask(asked[key]):
                hits = [s for s in stored if _field(s, key) == asked[key]]
                return hits[0] if len(hits) == 1 else _ABSENT
    hits = [s for s in stored if _same_except_masks(asked, s)]
    return hits[0] if len(hits) == 1 else _ABSENT


def keep_stored_secrets(client: Any, body: Any, stored: Any, requested: Any) -> Any:
    """``body`` with the stored value wherever the caller passed the redaction mask.

    For the whole-record writes that read the stored record (inside :func:`unmasked_read`),
    lay the caller's change over it and send the record back. Under
    ``UNIFI_REDACT_SECRETS`` a caller that passes a redacted read back holds
    ``***REDACTED***`` where a secret is: every such leaf of ``requested`` (the caller's
    value as given) is sent as the value stored at the same place of the SAME record, and
    withdrawn from the call's ``_redactedFieldsNotSent`` report. A value is never invented
    or moved:

    * in an object, the same key. A masked object field with no stored value at that place
      (in an object, in a matched list element, or in an element of a list where nothing
      is stored: the list is absent, ``null`` or ``[]``) is left to the write path, which
      drops and reports it, as for any write: no stored secret is there to move or clear;
    * in a list, the same element: matched by its ``id``/``_id``, else by its non-mask
      projection (every key whose value is not only masks must be stored and equal; a key
      holding only masks takes no part). The match must be unique and one to one. Elements
      without a mask are sent as the caller gave them.

    The write is refused (``ValueError`` naming the mask paths, raised before the write is
    sent; the message holds no value, and a key in a path is named only when the stored
    record uses that key name: any other key the caller wrote is shown as ``<key>``,
    :func:`_path_text`) when a masked list element matches no single element
    of a stored list that holds elements (removed, reordered and edited, ambiguous, or
    claimed twice: it may be an edited existing element, whose secret a drop would clear),
    when a masked list element sits where something of another type is stored, or when a
    mask is itself a list element left unrestored, including where nothing is stored there
    and where the stored list itself holds the literal mask string: the write path drops
    masked object fields, never list elements, so a mask string never reaches the upstream.

    With redaction off a mask is a literal value and is sent as given.
    """
    if not _error_redaction(client):
        return body
    restored: list[str] = []
    unmatched: list[_MaskPath] = []

    def walk(asked: Any, kept: Any, sent: Any, path: _MaskPath) -> Any:
        if isinstance(asked, str) and asked == REDACTION_MASK:
            if kept is _ABSENT or (isinstance(kept, str) and kept == REDACTION_MASK):
                return sent
            restored.append(_path_text(path))
            return kept
        if isinstance(asked, dict) and isinstance(kept, dict):
            if sent is _ABSENT:
                sent = {}
            if not isinstance(sent, dict):
                return sent
            out = dict(sent)
            for key, value in asked.items():
                if key not in kept:
                    # Nothing stored, so no stored secret to move or clear: a masked object
                    # field (inside a list element too) is dropped by the write path and
                    # reported. A mask that is itself a list element cannot be dropped:
                    # the backstop below refuses it.
                    continue
                child = walk(value, kept[key], out.get(key, _ABSENT), (*path, str(key)))
                if child is not _ABSENT:
                    out[key] = child
            return out
        if isinstance(asked, dict):
            if kept is not None:  # stored value of another type: nothing to match
                unmatched.extend(_list_element_masks(asked, path))
            return sent  # null: nothing stored, as for an absent key
        if isinstance(asked, list):
            if kept is None or (isinstance(kept, list) and not kept):
                # Nothing is stored at this list (null or empty; an absent key is skipped
                # above): no stored secret can be moved or cleared, so each masked object
                # field is left to the write path (dropped and reported) and the write is
                # sent. A mask that is itself a list element is refused by the backstop.
                return sent
            out_list = list(sent) if isinstance(sent, list) else None
            masked = [(i, v) for i, v in enumerate(asked) if _holds_mask(v)]  # others: as given
            matches = {
                i: _stored_element(v, kept) if isinstance(kept, list) else _ABSENT
                for i, v in masked
            }
            # One-to-one: a stored element two passed-back elements claim is no match.
            claimed = [id(m) for m in matches.values() if m is not _ABSENT]
            for index, value in masked:
                element = (*path, index)
                match = matches[index]
                if (
                    match is _ABSENT
                    or claimed.count(id(match)) > 1
                    or out_list is None
                    or index >= len(out_list)
                ):
                    unmatched.extend(_mask_paths(value, element))
                    continue
                out_list[index] = walk(value, match, out_list[index], element)
            return out_list if out_list is not None else sent
        return sent

    result = walk(requested, stored, body, ())
    # Backstop: whatever the shapes, no mask may stay inside a list element of the body.
    unmatched.extend(p for p in _unsendable_masks(result, ()) if p not in unmatched)
    if unmatched:
        # The paths come last, after the whole sentence. A mask path ends in a credential
        # field's name, and "<name>: <text>" is a credential pair to the error-text mask
        # every tool error passes (redaction.mask_error_text), which would then withhold
        # the reason, the remedy and "No write was sent" from the caller. The mask string
        # itself is not quoted: where the caller passed it in a credential field it is a
        # value bound to the call, and the boundary would show it as "***".
        # The paths are built from the caller's own body, so a key is named only when the
        # stored record uses that name too (_path_text): a caller that put a secret where
        # a key belongs does not get it echoed into an error or a log line. The note that
        # explains the placeholder is added only when a key was withheld.
        known = _key_names(stored)
        paths = dict.fromkeys(_path_text(path, known) for path in unmatched)
        withheld = any(
            isinstance(part, str) and part not in known for path in unmatched for part in path
        )
        raise ValueError(
            "Write refused: the redaction mask passed back in a list element "
            "matches no single stored element (none is stored there, or something of another "
            "type is stored there, or the element is not identified by its id or _id, or else "
            "by all its non-mask fields), so the stored value cannot be kept and the mask must "
            "not be sent. Send the real value at each "
            "mask path, or pass the element back unchanged from the read. No write was sent. "
            + ("A key the stored record does not use is shown as <key>. " if withheld else "")
            + f"Mask paths: {upstream_error_value(', '.join(paths), client)}"
        )
    if restored:
        unnote_dropped_fields(restored)
    return result


def upstream_error_text(body: Any, client: Any = None) -> str:
    """Format upstream evidence for errors without changing evidence used for comparisons."""
    redact = _error_redaction(client)
    if isinstance(body, BaseException):
        # Exceptions can surround a JSON body with method/status context and retry
        # guidance. Redact those structured bodies without losing the surrounding
        # evidence or treating the whole message as a JSON string value.
        raw = str(body)
        if not redact:
            return raw
        return mask_error_text(raw)
    raw = body if isinstance(body, str) else json.dumps(body, ensure_ascii=False, default=str)
    return error_body_text(raw, redact_secrets=redact)


def upstream_error_value(value: Any, client: Any = None) -> Any:
    """One upstream field value for an error message, shown as before: a scalar or a
    plain string as is, so ``!r`` and plain formatting keep their shape; an object or
    array (or a string holding one) as :func:`upstream_error_text` renders it, with
    credential fields masked under ``UNIFI_REDACT_SECRETS``."""
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict | list):
            return upstream_error_text(value, client)
        # A plain string stays as is unless it carries a credential pair ("a / {...}",
        # k=v, a JSON-encoded object): that value alone is masked.
        return mask_error_text(value) if _error_redaction(client) else value
    if value is None or isinstance(value, bool | int | float):
        return value
    return upstream_error_text(value, client)


def _declares_json(resp: httpx.Response) -> bool:
    """True when the response Content-Type declares JSON (``application/json``, ``+json``)."""
    media = resp.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    return media == "application/json" or media.endswith("+json")


def decode_body(resp: httpx.Response) -> Any:
    """Decode an upstream response body with the server's single pass-through rule.

    - A 204 or an empty body returns ``None``.
    - A JSON body returns the parsed value (object, array or scalar), as received.
    - Any other body returns its text verbatim; no key is invented around it.

    Status handling is not done here: :meth:`UniFiClient.request` has already raised for
    transport failures and error statuses. GET, POST, PUT, PATCH, DELETE and the
    connector relay all decode through this function.
    """
    if resp.status_code == 204 or not resp.content:
        return None
    encoding = declared_text_codec(resp.headers.get("content-type"))
    if encoding is not None:
        try:
            text = bytes(resp.content).decode(encoding, errors="strict")
        except UnicodeError:
            text = None
        if text is not None:
            bom = "\ufeff" if text.startswith("\ufeff") else ""
            try:
                body = json.loads(text.removeprefix(bom) if bom else text)
            except ValueError:
                body = text
        else:
            body = resp.text
    else:
        try:
            body = resp.json()
        except ValueError:
            body = resp.text
    return body


def validate_id(value: str, name: str) -> None:
    """Validate an ID string is safe for use in an API URL path segment.

    Accepts alphanumeric characters, hyphens, and underscores only.
    Raises ValueError if the value is empty or contains characters that could
    enable path traversal or injection attacks.
    """
    if not isinstance(value, str):
        raise wrong_type_error(name, value)
    if not value:
        raise ValueError(f"{name!r} must not be empty")
    if not _ID_SAFE_RE.match(value):
        raise ValueError(
            f"Invalid {name!r} {upstream_error_value(value)!r}: expected alphanumeric, "
            "hyphens, and underscores only"
        )


_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def validate_selector(value: Any, name: str) -> None:
    """Validate a free-form selector argument (an id, MAC or exact name a tool looks up).

    The server's one argument check for selectors that are not path-safe ids: the value
    must be a non-empty string with no control character (a trailing newline included)
    and no leading or trailing whitespace. Raises ``ValueError`` naming the argument;
    makes no request, so a tool calls it before any resolution.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name!r} must not be empty")
    if _CONTROL_RE.search(value) or value != value.strip():
        raise ValueError(
            f"Invalid {name!r} {value!r}: contains a control character or surrounding "
            "whitespace (a trailing newline included)"
        )


def _has_dot_segment(value: str) -> bool:
    """True when ``value`` (or any percent-decoding of it) holds a ``.`` / ``..`` segment."""
    seen = value
    for _ in range(4):
        if any(part in (".", "..") for part in re.split(r"[/\\]", seen)):
            return True
        decoded = unquote(seen)
        if decoded == seen:
            return False
        seen = decoded
    return True


def path_segment(value: Any, name: str, *, max_length: int | None = None) -> str:
    """Validate a spec ``type: string`` path id and return it encoded as ONE path segment.

    For a path parameter whose published schema is a plain string (Protect ``cameraId``,
    ``alarmTriggerId`` -- "user defined string" -- and the other Protect ids, Site Manager
    ``sd-wan-configs/{id}``), the tool is no stricter than the spec: any non-empty string
    without a control character is accepted (spaces, ``.``, ``:``, ``@``, ``+``, non-ASCII
    included), up to ``max_length`` characters when the schema sets ``maxLength``. The
    value is percent-encoded with nothing left safe (``/``, ``?``, ``#`` and ``%`` included;
    ``.`` too inside a ``..`` run), so it always arrives as exactly one segment and can
    never rewrite the request path or query. The one refusal beyond the spec is path
    traversal: a value whose ``/``-separated part (after any percent-decoding) is ``.`` or
    ``..`` would name another resource if any hop decoded it, so it fails fast. Raises
    ``ValueError`` naming the argument; makes no request.
    """
    if not isinstance(value, str):
        raise wrong_type_error(name, value)
    if not value:
        raise ValueError(f"{name!r} must not be empty")
    if _CONTROL_RE.search(value):
        raise ValueError(f"Invalid {name!r} {value!r}: contains a control character")
    if max_length is not None and len(value) > max_length:
        raise ValueError(
            f"Invalid {name!r}: {len(value)} characters; the spec allows at most {max_length}"
        )
    if _has_dot_segment(value):
        raise ValueError(
            f"Invalid {name!r} {value!r}: a '.' or '..' segment is a path traversal, not an id"
        )
    encoded = quote(value, safe="")
    # A '..' run inside one segment is no traversal, but the client's path guard refuses
    # any literal '..'; its dots travel encoded (the same bytes to the upstream).
    return encoded.replace(".", "%2E") if ".." in encoded else encoded


def validate_host_id(value: str, name: str, *, client: Any = None) -> None:
    """Validate a host ID string is safe for use in an API URL path segment.

    Extends validate_id to also allow colons, which appear in UniFi composite
    hostId values of the form ``{MAC}:{numericId}`` (e.g. ``aabbccdd...0000:12345``).
    The colon character is safe in URL path segments — only disallowed in the
    scheme portion of a URL.
    Raises ValueError if the value is empty or contains characters that could
    enable path traversal or injection attacks.
    """
    if not isinstance(value, str):
        raise wrong_type_error(name, value)
    if not value:
        raise ValueError(f"{name!r} must not be empty")
    if _UNSAFE_PATH_RE.search(value):
        raise ValueError(
            f"Invalid {name!r} {upstream_error_value(value, client)!r}: contains unsafe characters"
        )
    if not _HOST_ID_SAFE_RE.match(value):
        raise ValueError(
            f"Invalid {name!r} {upstream_error_value(value, client)!r}: expected alphanumeric, "
            "hyphens, underscores, and colons"
        )


_SPEC_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z", re.IGNORECASE
)


def validate_spec_id(
    value: Any, name: str, *, uuid: bool = False, max_length: int | None = None
) -> None:
    """Validate an id that travels only in a request body or query string, per its spec.

    Path rules (:func:`validate_id`, :func:`validate_host_id`) exist to keep a URL path
    segment safe; an id that never reaches a path is held to its published schema
    instead: a non-empty string, a UUID when the schema says ``format: uuid``, and at
    most ``max_length`` characters when the schema sets ``maxLength``. A JSON body or an
    encoded query value carries any other character safely. The server-wide argument
    hygiene of :func:`validate_selector` still applies (no control character, no leading
    or trailing whitespace: a pasted id with a trailing newline fails fast). Raises
    ``ValueError`` naming the argument and the rule; makes no request.
    """
    if not isinstance(value, str) or not value:
        raise ValueError(
            f"{name!r} must be a non-empty string (got {upstream_error_value(value)!r})"
        )
    validate_selector(value, name)
    if uuid and not _SPEC_UUID_RE.match(value):
        raise ValueError(
            f"Invalid {name!r} {upstream_error_value(value)!r}: the spec requires a UUID "
            "(format: uuid), e.g. "
            "3fa85f64-5717-4562-b3fc-2c963f66afa6"
        )
    if max_length is not None and len(value) > max_length:
        raise ValueError(
            f"Invalid {name!r}: {len(value)} characters; the spec allows at most {max_length}"
        )


#: The longest wait a read sleeps on its own: the top of the fixed backoff (32 s plus up
#: to 32 s of jitter). A longer ``Retry-After`` is raised to the caller, not slept.
RETRY_AFTER_CEILING_SECONDS: Final = 64.0


#: The total a paced GET waits across its 429 retries, as the error text names it.
_PACED_TOTAL_WAIT: Final = f"{pacing.MAX_WAIT_TOTAL_SECONDS:g} s"


def _retry_after_note(resp: httpx.Response) -> str:
    """The upstream's ``Retry-After`` value as received, after the body, or ``""``."""
    value = resp.headers.get("retry-after")
    if not isinstance(value, str) or not value.strip():
        return ""
    return f"\nRetry-After: {value.strip()}"


def _attempts(count: int) -> str:
    """``"1 attempt"`` / ``"6 attempts"``."""
    return f"{count} attempt" + ("" if count == 1 else "s")


class PaginationAbortedError(Exception):
    """Raised when pagination is aborted due to stall detection or page cap.

    Attributes:
        path: The API path being paginated.
        page_count: Number of pages fetched before abort.
        reason: Human-readable reason for the abort.
        items: Records gathered across the pages fetched *before* the abort. A
            caller that prefers a partial-but-clearly-incomplete result over a
            hard failure can recover these instead of discarding them — the
            drain never silently truncates, but it also never throws the pages
            it already paid for on the floor.
    """

    def __init__(
        self,
        path: str,
        page_count: int,
        reason: str,
        *,
        items: list[dict[str, Any]] | None = None,
        total_count: int | None = None,
        envelope: dict[str, Any] | None = None,
        array_key: str | None = None,
    ) -> None:
        self.path = path
        self.page_count = page_count
        self.reason = reason
        self.items: list[dict[str, Any]] = items if items is not None else []
        # The upstream-reported total for an offset drain, or None when it sent none.
        self.total_count = total_count
        # The first page's envelope fields (see :func:`page_envelope`).
        self.envelope: dict[str, Any] = envelope or {}
        self.array_key = array_key
        super().__init__(f"Pagination aborted on {path!r} after {page_count} pages: {reason}")


#: Per-page paging controls of every drain protocol. They describe one page (where it
#: starts, how long it is, where the next one is), so a drained result does not carry them.
PAGING_CONTROL_KEYS = frozenset({"offset", "limit", "count", "nextToken", "links"})


def page_envelope(
    page: Any, records_key: str, *, extra: frozenset[str] = frozenset()
) -> dict[str, Any]:
    """The envelope fields of one upstream list page: every top-level key except the
    records array and the paging controls (:data:`PAGING_CONTROL_KEYS` plus ``extra``).

    A drain returns the FIRST page's envelope beside the records (``traceId``,
    ``httpStatusCode``, ``totalCount`` and any field the API adds), so no upstream
    top-level key is dropped by draining. A bare-array page has no envelope.
    """
    if not isinstance(page, dict):
        return {}
    skip = PAGING_CONTROL_KEYS | extra | {records_key}
    return {k: v for k, v in page.items() if k not in skip}


class DrainedItems(list[Any]):
    """A drained list carrying the upstream total, first-page envelope and array key.

    ``array_key`` is None for a bare list; an object with only ``data`` still
    carries its key even though its remaining envelope is empty.
    """

    def __init__(
        self,
        items: list[Any],
        total_count: int | None = None,
        envelope: dict[str, Any] | None = None,
        array_key: str | None = None,
    ) -> None:
        super().__init__(items)
        self.total_count = total_count
        self.envelope: dict[str, Any] = envelope or {}
        self.array_key = array_key


#: Backward-compatible name: a drained offset list.
OffsetItems = DrainedItems


async def gather_or_cancel(*aws: Awaitable[Any]) -> list[Any]:
    """Run ``aws`` concurrently and return their results in order, like
    :func:`asyncio.gather`, except that the FIRST failure cancels every sibling and
    waits for it to finish before the failure propagates.

    A plain ``asyncio.gather`` raises the first exception at once and leaves the other
    requests running (still holding connections and concurrency slots, their results
    discarded). Here no sibling outlives the call: every failure, including a child
    cancellation, cancels and drains the other tasks before re-raising the original
    exception (never an ``ExceptionGroup``). Cancelling the caller cancels every
    sibling too.
    """
    tasks = [asyncio.create_task(_awaited(aw)) for aw in aws]
    try:
        return list(await asyncio.gather(*tasks))
    except BaseException as failure:
        # TaskGroup treats a child's CancelledError as normal completion, so it can
        # wait forever for a blocked sibling. gather propagates it immediately;
        # drain all children before passing the original failure to the caller.
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if isinstance(failure, BaseExceptionGroup):
            raise _first_failure(failure) from None
        raise


async def _awaited(aw: Awaitable[Any]) -> Any:
    return await aw


def _first_failure(group: BaseExceptionGroup[BaseException]) -> BaseException:
    """The first leaf exception of a (possibly nested) task-group failure."""
    first = group.exceptions[0]
    return _first_failure(first) if isinstance(first, BaseExceptionGroup) else first


@dataclass(eq=False)
class _SendEvidence:
    client: UniFiClient
    task: asyncio.Task[Any] | None
    console: str | None
    version: int
    guard: _GuardCapacity
    read_seen: bool = False
    stage_version: int | None = None


class _GuardCapacity:
    """One deadline for validation, admission and the origin header write."""

    def __init__(self) -> None:
        self.expires = pacing.monotonic() + GUARD_CAPACITY_SECONDS
        self.scope = asyncio.timeout(GUARD_CAPACITY_SECONDS)

    def remaining(self) -> float:
        remaining = self.expires - pacing.monotonic()
        if remaining <= 0:
            raise self.refusal()
        return remaining

    @staticmethod
    def refusal() -> WriteNotSentError:
        return WriteNotSentError(
            "Console capacity deadline expired; no request sent", reason="capacity-deadline"
        )

    async def wait(self, delay: float) -> None:
        await pacing.sleep(min(delay, self.remaining()))
        self.remaining()


class _MutationHandoff:
    """Own the console sequence until the origin headers complete or fail."""

    def __init__(
        self,
        limiter: pacing.ConsoleLimiter,
        guard: _GuardCapacity,
        log_uncertain: Callable[[str], None],
    ) -> None:
        self.limiter = limiter
        self.guard = guard
        self.log_uncertain = log_uncertain
        self.held = False
        self.revalidating = False
        self.started = False
        self.pending = False
        self.uncertain = False
        self.proxy_setup = False

    async def acquire(self) -> None:
        await self.limiter.mutation_sequencer.acquire()
        self.held = True

    def release(self) -> None:
        if self.held:
            self.held = False
            self.limiter.mutation_sequencer.release()

    async def take_revalidation_turn(self) -> None:
        if not self.revalidating:
            await self.limiter.revalidation_sequencer.acquire()
            self.revalidating = True

    def end_revalidation_turn(self) -> None:
        if self.revalidating:
            self.revalidating = False
            self.limiter.revalidation_sequencer.release()

    def begin(self) -> None:
        if not self.pending:
            self.limiter.begin_mutation()
            self.pending = True

    def headers_complete(self) -> None:
        if self.held:
            self.begin()
            if not self.guard.scope.expired():
                self.guard.scope.reschedule(None)
            self.release()

    def settle(
        self, *, unsent: bool = False, uncertain: bool = False, reason: str = "no response"
    ) -> None:
        settled, self.pending = self.pending, False
        if settled:
            # Only a Stage L run reconciles. Elsewhere the new version forces a fresh read.
            self.limiter.settle_mutation(
                unsent=unsent,
                unreconciled=uncertain and _harness_hook.send_state_path() is not None,
            )
        if unsent:
            self.started = False
        self.uncertain |= uncertain
        if settled and uncertain:
            self.log_uncertain(reason)

    def observe_response(self, status: int) -> None:
        if self.pending:
            self.settle(uncertain=not _definite_mutation_response(status), reason=f"HTTP {status}")


_VALIDATING_SEND: ContextVar[_SendEvidence | None] = ContextVar(
    "unifi_validating_send", default=None
)


@dataclass(eq=False)
class _RequestPlan:
    """One request as the pre-flight checks admitted it, with the body it sends."""

    method: str
    path: str
    verb: str
    is_write: bool
    key: APIKeyConfig | None
    params: dict[str, Any] | None
    json: Any
    files: dict[str, Any] | None
    max_retries: int
    raise_on_error: bool
    send_json_null: bool
    accept: str | None
    raw_binary: bool

    @property
    def outcome_hint(self) -> str:
        """The advice for a write that may have been applied; empty for a read."""
        return unknown_outcome_hint(self.path) if self.is_write else ""


@dataclass(eq=False)
class _RequestState:
    """The connection, send budget and guards one planned request uses until it ends."""

    plan: _RequestPlan
    key: APIKeyConfig
    client: httpx.AsyncClient
    url: httpx.URL
    console: str | None
    bucket: str | None
    limiter: pacing.ConsoleLimiter | None
    send_limiter: pacing.ConsoleLimiter | None
    validating: _SendEvidence | None
    guard: _GuardCapacity | None
    handoff: _MutationHandoff | None
    before_send: Callable[[], Awaitable[None]] | None = None
    baseline_version: int | None = None


@dataclass(eq=False)
class _SendAttempt:
    """One admitted try of a request, from its slot to its bounded response."""

    state: _RequestState
    record: _SendRecord
    evidence: _SendEvidence | None
    shared_state: str | None
    writer_admitted: Callable[[], None]
    waited: float
    observation_id: str
    boundary: Any = None
    transport: httpx.AsyncBaseTransport | None = None
    response_received: bool = False
    response_fence: Any = None

    @property
    def mock_transport(self) -> bool:
        return type(self.transport) is httpx.MockTransport

    def reserve(self, *, admit_shared: Callable[[], None] | None = None) -> None:
        """Take a place in the send budget now, or refuse with the wait for one."""
        limiter = self.state.send_limiter
        if limiter is None:
            return
        wait, self.record.reservation = limiter.try_reserve(
            write=self.state.plan.is_write,
            lane=current_lane(),
            waited=self.waited,
            admit_shared=admit_shared,
        )
        if wait:
            raise _SendAdmissionChanged(
                "Console send budget unavailable; no request sent", wait=wait
            )

    def require_fresh_slot(self) -> None:
        """Refuse the handoff once the deadline, the reservation or the evidence is stale."""
        state = self.state
        if state.guard is not None:
            state.guard.remaining()
        reservation = self.record.reservation
        if (
            state.send_limiter is not None
            and reservation is not None
            and not reservation.still_admitted()
        ):
            raise _SendAdmissionChanged(
                "Send admission changed before handoff; no request sent",
                wait=state.send_limiter.readmission_wait(write=state.plan.is_write),
            )
        _check_evidence(state.handoff, self.evidence)

    def start_handoff(self) -> None:
        self.require_fresh_slot()
        if self.shared_state is None:
            self.writer_admitted()

    def admit_shared(
        self, shared: dict[str, Any], moment: float, mutation: tuple[str, str, str] | None
    ) -> None:
        """Charge the shared Stage L authority and this process's budget as one step."""
        authority = _harness_hook.stagel()
        counted = self.state.bucket not in authority._STAGEL_UNCOUNTED_BUCKETS
        recent: list[float] = []
        if counted:
            recent, wait = authority._stagel_logical_window(shared, moment)
            if wait:
                raise _SendAdmissionChanged(
                    "Stage L logical send budget unavailable; no request sent", wait=wait
                )

        def charge() -> None:
            if counted:
                shared["sends"] = [*recent, moment]
            authority._stagel_publish_event(self.shared_state, shared, mutation=mutation)

        if self.state.send_limiter is None:
            charge()
        else:
            self.reserve(admit_shared=charge if counted else None)
        self.writer_admitted()


def _check_evidence(handoff: _MutationHandoff | None, evidence: _SendEvidence | None) -> None:
    """Refuse a guarded write whose validation another mutation overlaps or superseded."""
    if handoff is None or evidence is None:
        return
    version, pending, unreconciled = handoff.limiter.mutation_evidence(own_mutation=handoff.pending)
    _require_mutation_reconciliation(unreconciled)
    if pending:
        raise _MutationPending
    if evidence.version != version:
        raise _WriteEvidenceChanged("Write evidence was superseded; no request sent")


_TCP_KEEPALIVE_IDLE: Final = 30
_TCP_KEEPALIVE_INTERVAL: Final = 10
_TCP_KEEPALIVE_COUNT: Final = 3


def _tcp_keepalive_socket_options() -> tuple[tuple[int, int, int], ...]:
    """OS-level TCP keepalive socket options for detecting silent half-open peers."""
    options: list[tuple[int, int, int]] = [(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)]
    idle_opt = getattr(socket, "TCP_KEEPIDLE", None)
    if idle_opt is None:
        idle_opt = getattr(socket, "TCP_KEEPALIVE", None)
    if idle_opt is not None:
        options.append((socket.IPPROTO_TCP, idle_opt, _TCP_KEEPALIVE_IDLE))
    interval_opt = getattr(socket, "TCP_KEEPINTVL", None)
    if interval_opt is not None:
        options.append((socket.IPPROTO_TCP, interval_opt, _TCP_KEEPALIVE_INTERVAL))
    count_opt = getattr(socket, "TCP_KEEPCNT", None)
    if count_opt is not None:
        options.append((socket.IPPROTO_TCP, count_opt, _TCP_KEEPALIVE_COUNT))
    return tuple(options)


class _KeepaliveTransportMixin:
    """Attach OS TCP keepalives to default and env-proxy httpx transports."""

    def _init_transport(
        self,
        verify: Any = True,
        cert: Any = None,
        trust_env: bool = True,
        http1: bool = True,
        http2: bool = False,
        limits: httpx.Limits | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> httpx.AsyncBaseTransport:
        if transport is not None:
            return transport
        kwargs: dict[str, Any] = {
            "verify": verify,
            "cert": cert,
            "trust_env": trust_env,
            "http1": http1,
            "http2": http2,
            "socket_options": _tcp_keepalive_socket_options(),
        }
        if limits is not None:
            kwargs["limits"] = limits
        return httpx.AsyncHTTPTransport(**kwargs)

    def _init_proxy_transport(
        self,
        proxy: httpx.Proxy,
        verify: Any = True,
        cert: Any = None,
        trust_env: bool = True,
        http1: bool = True,
        http2: bool = False,
        limits: httpx.Limits | None = None,
    ) -> httpx.AsyncBaseTransport:
        kwargs: dict[str, Any] = {
            "verify": verify,
            "cert": cert,
            "trust_env": trust_env,
            "http1": http1,
            "http2": http2,
            "proxy": proxy,
            "socket_options": _tcp_keepalive_socket_options(),
        }
        if limits is not None:
            kwargs["limits"] = limits
        return httpx.AsyncHTTPTransport(**kwargs)


_STOCK_ASYNC_CLIENT: Final = httpx.AsyncClient


class _KeepaliveAsyncClient(_KeepaliveTransportMixin, httpx.AsyncClient):
    pass


@lru_cache(maxsize=1)
def _keepalive_observed_client(observed: Any) -> type[httpx.AsyncClient]:
    class _KeepaliveObservedClient(_KeepaliveTransportMixin, observed):
        pass

    return _KeepaliveObservedClient


def upstream_client_type() -> type[httpx.AsyncClient]:
    """``httpx.AsyncClient``, or the observed client while the handoff observer is on."""
    if _harness_hook.observing_handoff():
        return cast(type[httpx.AsyncClient], _harness_hook.handoff_observer().ObservedClient)
    return httpx.AsyncClient


def _keepalive_client_type() -> type[httpx.AsyncClient]:
    base = upstream_client_type()
    if base is _STOCK_ASYNC_CLIENT:
        return _KeepaliveAsyncClient
    if (
        _harness_hook.observing_handoff()
        and base is _harness_hook.handoff_observer().STOCK_OBSERVED_CLIENT
    ):
        return _keepalive_observed_client(base)
    return base


class UniFiClient:
    """Async HTTP client wrapping httpx with backoff, pagination, and multi-key support."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        # Keyed by (label, key fingerprint), never by label alone: two configs that share
        # a label must not share a connection pool that carries the first key's header.
        self._clients: dict[tuple[str, str], httpx.AsyncClient] = {}
        # Header mode (UNIFI_KEY_MODE=header): per-request keys live in a bounded
        # identity cache (label + full key digest, at most 256 identities, pinned while
        # a call runs, LRU close-once eviction); environment keys keep _clients.
        self._credential_cache = CredentialCache()
        self.console_keys = ConsoleKeys()
        self._semaphore = asyncio.Semaphore(settings.max_concurrency)
        # Fan-out tasks (``gather``) are bounded by their OWN semaphore. Sharing the
        # request semaphore deadlocked as soon as the number of fan-out tasks reached
        # max_concurrency: every slot was held by an outer task waiting on an inner
        # request that needed a slot.
        self._fanout_semaphore = asyncio.Semaphore(settings.max_concurrency)
        # Opt-in audit, default off -> byte-identical path. Dry-run is the write policy,
        # read per request (switches.dry_run_active).
        self._audit_sink: AuditStream | None = configure_audit_stream(settings)
        # Log records (httpcore traces quote an illegal header value) are scrubbed of
        # this client's keys while it is alive.
        track_settings_holder(self)
        # Direct typed-tool and library callers do not import server.py; install the
        # process-wide guard only after this client registers its configured secrets.
        install_log_scrubber()

    async def _get_client(self, key_config: APIKeyConfig) -> httpx.AsyncClient:
        if header_mode_enabled():
            client: httpx.AsyncClient = self._credential_cache.client(
                key_config, "site_manager", self._new_http_client
            )
            return client
        cache_key = (key_config.label, _key_fingerprint(key_config.key))
        if cache_key not in self._clients:
            self._clients[cache_key] = self._new_http_client(key_config)
        return self._clients[cache_key]

    def _new_http_client(self, key_config: APIKeyConfig) -> httpx.AsyncClient:
        try:
            headers = httpx.Headers({"X-API-KEY": key_config.key, "Accept": "application/json"})
        except UnicodeEncodeError:
            # Settings validation rejects a non-ASCII key at startup; a key built in
            # code can still reach here. The codec message quotes the offending
            # character, so it is dropped and the key is named by label only.
            raise ValueError(
                f"API key {key_config.label!r} contains a non-ASCII character, which "
                "an HTTP header cannot carry. Set its value in UNIFI_API_KEYS (or "
                "UNIFI_API_KEY for the single 'default' key) to the exact key with "
                "nothing added; the value is not shown here"
            ) from None
        return _keepalive_client_type()(
            base_url=self._settings.api_base_url,
            headers=headers,
            timeout=None,  # noqa: S113 -- await completion or lifecycle cancellation
            # Never follow a redirect: a 3xx is raised (see request), so a write is
            # never re-sent to another location and the API key never leaves the
            # configured origin.
            follow_redirects=False,
        )

    @property
    def paginate_max_pages(self) -> int | None:
        """The opt-in UNIFI_PAGINATE_MAX_PAGES drain backstop (None = no page limit)."""
        return self._settings.paginate_max_pages

    def _scrub(self, text: str, key: APIKeyConfig | None = None) -> str:
        """Mask configured secrets always and call credentials under the opt-in."""
        extra: tuple[str, ...] = (key.key,) if key is not None else ()
        if self._settings.redact_secrets:
            extra += call_secret_values()
        return scrub(text, configured_secrets(self._settings, extra=extra, include_call=False))

    def _scrubbed_response(
        self, resp: httpx.Response, key: APIKeyConfig, *, extra: tuple[str, ...] = ()
    ) -> httpx.Response:
        """Scrub configured server secrets from every response, regardless of status.

        Registered error credential values are supplied through extra. Successful
        upstream credential fields use the opt-in route wrapper. The server's own
        configured secrets must never leave in a body or header, including an echo.
        JSON string values are scrubbed without changing scalar types or syntax.
        Binary bodies are scrubbed as bytes without decoding or re-encoding.
        A response containing no configured secret is returned unchanged.
        """
        # Call-bound secrets are present only when the caller explicitly applies the
        # opt-in redaction policy; configured server secrets are always included.
        secrets = configured_secrets(self._settings, extra=(key.key, *extra), include_call=False)
        raw_headers = resp.headers.raw
        dirty_body = contains_secret(resp.content, secrets)
        dirty_headers = any(contains_secret(value, secrets) for _, value in raw_headers)
        if not dirty_body and not dirty_headers:
            return resp
        body = resp.content
        if dirty_body:
            content_type = resp.headers.get("content-type", "").split(";", 1)[0].lower()
            if (
                not content_type
                or content_type == "application/json"
                or content_type.endswith("+json")
                or content_type.startswith("text/")
            ):
                # Strict decoding preserves a relay's binary/text classification:
                # Response.text would silently replace invalid encoded bytes.
                encoding = declared_text_codec(resp.headers.get("content-type"))
                if encoding is None:
                    body = scrub_bytes(body, secrets)
                else:
                    try:
                        text = body.decode(encoding, errors="strict")
                        bom = "\ufeff" if text.startswith("\ufeff") else ""
                        parsed = json.loads(text.removeprefix(bom) if bom else text)
                    except (ValueError, UnicodeError, LookupError):
                        body = scrub_bytes(body, secrets)
                    else:
                        clean = scrub_json_strings(parsed, secrets)
                        if clean != parsed:
                            body = (bom + json.dumps(clean, separators=(",", ":"))).encode(encoding)
            else:
                body = scrub_bytes(body, secrets)
        clean_headers = [
            (
                name,
                _scrub_content_type(value, secrets)
                if name.lower() == b"content-type"
                else scrub_bytes(value, secrets),
            )
            for name, value in raw_headers
        ]
        if body == resp.content and clean_headers == raw_headers:
            return resp
        headers = [
            (name, value)
            for name, value in clean_headers
            if name.lower() not in (b"content-length", b"content-encoding")
        ]
        return readable_response(
            httpx.Response(resp.status_code, headers=headers, content=body, request=resp.request)
        )

    def _response_trace(
        self,
        method: str,
        path: str,
        *,
        boundary=None,
        boundary_preentered: bool = False,
        native_transport: bool = False,
        on_send=None,
        validate_slot=None,
        handoff: _MutationHandoff | None = None,
    ) -> dict[str, Any]:
        """Hide registered header credentials before httpcore formats DEBUG traces."""
        if (
            on_send is None
            and not _harness_hook.send_state_path()
            and not any(entry.response_headers for entry in matching(method, path))
        ):
            return {}

        connecting_proxy = False

        async def trace(event: str, info: dict[str, Any]) -> None:
            nonlocal boundary_preentered, connecting_proxy
            if event.endswith("send_request_headers.started"):
                # httpcore forwards the origin extensions to its HTTPS proxy
                # CONNECT. A tunnel's headers are not the operation's headers.
                request = info.get("request")
                connecting_proxy = getattr(request, "method", None) in (b"CONNECT", "CONNECT")
                if handoff is not None:
                    handoff.proxy_setup = connecting_proxy
                if not connecting_proxy:
                    if validate_slot is not None:
                        validate_slot()
                    if boundary is not None and not boundary_preentered:
                        await boundary.trace(event, info)
                    boundary_preentered = False
                    if handoff is not None:
                        if not handoff.held or handoff.started:
                            raise UniFiConnectionError(
                                "Mutation attempted a second header handoff", request_sent=True
                            )
                        handoff.started = True
                        handoff.begin()
                return
            if connecting_proxy:
                return
            if event.endswith("send_request_headers.complete"):
                try:
                    if on_send is not None:
                        on_send()
                    if boundary is not None:
                        await boundary.trace(event, info)
                finally:
                    if handoff is not None:
                        handoff.headers_complete()
                return
            if event.endswith("send_request_headers.failed"):
                error = info.get("exception")
                # httpcore maps h11's header construction error before the trace.
                # Either native HTTP/1.1 error occurs before the stream write.
                unsent = (
                    native_transport
                    and event.startswith("http11.")
                    and isinstance(error, (h11.LocalProtocolError, httpcore.LocalProtocolError))
                    and not (on_send is not None and on_send.counted)
                )
                try:
                    if boundary is not None:
                        try:
                            if unsent:
                                boundary.finish_send(unsent=True)
                            elif not boundary._send_recorded:
                                await boundary.trace(event, info)
                        except _SendStoppedError:
                            if not isinstance(error, asyncio.CancelledError):
                                raise
                finally:
                    if handoff is not None and handoff.started and handoff.held:
                        if unsent:
                            handoff.settle(unsent=True)
                        else:
                            handoff.uncertain = True
                        handoff.release()
                return
            if boundary is not None:
                await boundary.trace(event, info)
            if not event.endswith("receive_response_headers.complete"):
                return
            result = info.get("return_value")
            if not isinstance(result, tuple) or len(result) not in (2, 4):
                return
            status = result[1] if len(result) == 4 else result[0]
            if handoff is not None and type(status) is int:
                handoff.observe_response(status)
            headers = result[-1]
            values = response_secrets(
                method,
                path,
                b"",
                [(name.decode("latin-1"), value.decode("latin-1")) for name, value in headers],
            )
            if values:
                # Trace invokes this callback before logging info. Replace its display
                # value only; the transport's original response headers stay untouched.
                info["return_value"] = (
                    *result[:-1],
                    [(name, scrub_bytes(value, values)) for name, value in headers],
                )

        return {"trace": trace}

    def _route_response(
        self,
        resp: httpx.Response,
        key: APIKeyConfig,
        method: str,
        path: str,
        *,
        failed: bool = False,
        raw_binary: bool = False,
    ) -> httpx.Response:
        """Scrub registered error credentials before formatting; opt-in mask successes.

        ``raw_binary``: a binary caller's non-JSON 2xx body is never parsed or re-encoded as
        text; on a ``response_body`` route the whole body is masked as bytes.

        ``failed``: a 2xx the caller classified as an upstream error (and raises). It is
        scrubbed like any error, never replaced by the success mask, so the error keeps
        its body for the message.
        """
        if failed or not 200 <= resp.status_code < 300:
            extra: tuple[str, ...] = ()
            if self._settings.redact_secrets:
                extra = response_secrets(
                    method,
                    path,
                    resp.content,
                    resp.headers.multi_items(),
                    status_code=resp.status_code,
                )
            # Server-configured values are scrubbed at every status even when this route
            # has no registered caller credential.
            return self._scrubbed_response(resp, key, extra=extra)
        if not self._settings.redact_secrets or (method == "GET" and _UNMASKED_READ.get()):
            return resp
        codec = declared_text_codec(resp.headers.get("content-type")) or "utf-8"
        if masks_whole_body(method, path) and (
            (raw_binary and not _declares_json(resp)) or not _is_utf8_text(resp.content)
        ):
            # The whole body is the credential (e.g. openvpn-client-config). httpx's json()
            # auto-detects UTF-16/32 from raw bytes, so a body that is not UTF-8 text could
            # parse as JSON and be masked only at its listed keys, then leave as base64.
            # Bytes the server does not read as UTF-8 text are masked whole instead.
            return _with_content(resp, REDACTION_MASK.encode(codec))
        try:
            body = resp.json()
        except (ValueError, UnicodeError):
            # Not JSON: a response_body route (e.g. openvpn-client-config) is a text
            # credential body; mask it as text instead of returning it unmasked.
            text_masked = mask_response_body(method, path, resp.text, redact_secrets=True)
            if text_masked == resp.text:
                return resp
            return _with_content(resp, str(text_masked).encode(codec))
        masked = mask_response_body(method, path, body, redact_secrets=True)
        if masked == body:
            return resp
        # Re-encode in the declared charset: the Content-Type header is kept, so a
        # UTF-16 (or Latin-1) body must stay decodable as what it declares.
        return _with_content(resp, json.dumps(masked, separators=(",", ":")).encode(codec))

    @asynccontextmanager
    async def _paced_slot(
        self, limiter: pacing.ConsoleLimiter | None, *, write: bool, send: _SendRecord
    ) -> AsyncIterator[None]:
        """Hold a global concurrency slot, reserving before entry when given a limiter.

        The console's budget is reserved BEFORE a slot is taken, so a wait for one
        console's budget (up to a minute) never holds a slot that Site Manager routes and
        every other console need. The reservation holds its place until the request's
        headers leave: ``send`` commits it at that boundary, so the send is stamped and
        counted from the moment it leaves (a slow slot or connection wait cannot push more
        than the cap into one 60 s window). The caller releases ``send`` when the attempt
        ends, so a request cancelled or failing before it left is not counted. A
        reservation that a 429 since then no longer admits (the hold or the lowered cap)
        gives the slot back, is admitted again outside it and queues again.
        """
        if limiter is None:
            async with self._semaphore:
                yield
            return

        waited = 0.0
        while True:
            reservation = await limiter.reserve(write=write, lane=current_lane(), waited=waited)
            send.reservation = reservation
            async with self._semaphore:
                if reservation.still_admitted():
                    yield
                    return
            send.release()
            waited = limiter.readmission_wait(write=write)
            await pacing.sleep(waited)

    def _key_configs(self) -> list[APIKeyConfig]:
        """The keys a call may use: the request's keys in header mode (none outside a
        request, so no header means no upstream call), else the configured keys."""
        request = request_key_configs()
        return self._settings.get_key_configs() if request is None else request

    def get_key_by_label(self, label: str) -> APIKeyConfig:
        """Look up an API key config by its label."""
        for cfg in self._key_configs():
            if cfg.label == label:
                return cfg
        problem = unknown_key_label_problem(label, self.list_key_labels())
        raise ValueError(problem or f"No API key with label {label!r}")

    def list_key_labels(self) -> list[str]:
        """Return the labels of all configured API keys."""
        return [cfg.label for cfg in self._key_configs()]

    def _default_key(self) -> APIKeyConfig:
        configs = self._key_configs()
        if not configs:
            if header_mode_enabled():
                raise ValueError(
                    "No API key on this request: header mode takes keys only from the "
                    "X-UniFi-Api-Key header of the call."
                )
            raise ValueError("No API key configured. Set UNIFI_API_KEY or UNIFI_API_KEYS.")
        return configs[0]

    def mutation_version(self, path: str, lease: ExitStack) -> int:
        """The write version of ``path``'s console, whose limiter ``lease`` keeps registered."""
        console = pacing.console_id(path)
        if console is None:
            raise ValueError("Send validation requires a connector write")
        limiter = pacing.limiter_for(console, self._settings.connector_max_rpm, lease=lease)
        return limiter.mutation_version

    async def request(
        self,
        method: str,
        path: str,
        *,
        key: APIKeyConfig | None = None,
        params: dict[str, Any] | None = None,
        json: Any = None,
        files: dict[str, Any] | None = None,
        max_retries: int | None = None,
        raise_on_error: bool = True,
        strip_additive: bool = True,
        always_write: bool = False,
        send_json_null: bool = False,
        accept: str | None = None,
        before_send: Callable[[], Awaitable[None]] | None = None,
        baseline_version: int | None = None,
        raw_binary: bool = False,
    ) -> httpx.Response:
        """Send one request, trying the console's other keys when a key is refused.

        A connector request that the upstream answers HTTP 403 is sent again on the next
        configured key that sees the console (:mod:`.console_keys`), on the same path. Each
        attempt is a complete request: the read-only, write-policy and area guards, dry-run
        and the audit run for every key, and a refusal by one of them always propagates. So
        does every other upstream answer or failure, so a write is re-sent only after the
        upstream refused it. When every key is refused the first refusal is reported, naming
        the others.

        ``before_send`` validates a connector write just before it is sent. With
        ``baseline_version`` (:meth:`mutation_version` read before the caller's own read) it
        runs only when that read may be stale: another write to the console is pending or
        settled since, the write waited for send budget, or a Stage L run is active. A
        write refused on one key counts as settled, so the next key validates again.
        """
        attempt = partial(
            self._request_on_key,
            method,
            path,
            params=params,
            json=json,
            files=files,
            max_retries=max_retries,
            raise_on_error=raise_on_error,
            strip_additive=strip_additive,
            always_write=always_write,
            send_json_null=send_json_null,
            accept=accept,
            before_send=before_send,
            baseline_version=baseline_version,
            raw_binary=raw_binary,
        )
        write = is_write_request(method, path, json) or (
            always_write and method.strip().upper() != "GET"
        )
        scope = None if key is None else scope_of(path, write=write)
        if key is None or scope is None:
            return await attempt(key=key)
        configs = self._key_configs()
        refusals: list[tuple[str, UniFiHTTPError | httpx.Response]] = []
        for candidate in self.console_keys.candidates(scope, key, configs):
            try:
                resp = await attempt(key=candidate)
            except UniFiHTTPError as exc:
                if exc.status == 401:
                    self.console_keys.forget_working(scope, configs)
                if exc.status != 403:
                    raise
                refusals.append((candidate.label, exc))
                continue
            if resp.status_code == 403:
                refusals.append((candidate.label, resp))
                continue
            if resp.status_code == 401:
                self.console_keys.forget_working(scope, configs)
            elif refusals and resp.is_success:
                self.console_keys.remember_working(scope, candidate, configs)
            return resp
        first = refusals[0][1]
        others = "".join(
            f"; API key {label!r} was refused too: "
            + (str(refusal) if isinstance(refusal, UniFiHTTPError) else "HTTP 403")
            for label, refusal in refusals[1:]
        )
        if isinstance(first, UniFiHTTPError):
            if not others:
                raise first
            raise UniFiHTTPError(f"{first}{others}", status=403) from first
        if others:
            _add_auth_hint(first, others)
        return first

    async def _request_on_key(
        self, method: str, path: str, *, json: Any, params: dict[str, Any] | None, **options: Any
    ) -> httpx.Response:
        """Bind request credentials for error and log scrubbing across the whole call.

        The registered request values (:data:`route_secrets.ROUTE_SECRETS`) join the
        enclosing tool call's secret scope before anything can echo them, so every log and
        audit line of the call is scrubbed of them, and every error under
        ``UNIFI_REDACT_SECRETS``, whichever tool (typed or the generic relay) sent the
        request; a standalone request gets its own scope.
        """
        with (
            request_secret_scope(),
            write_redaction_scope(self._settings.redact_secrets),
            ExitStack() as pacing_lease,
        ):
            route_secrets.bind_request(method, path, json, params)
            return await self._request(
                method, path, pacing_lease=pacing_lease, json=json, params=params, **options
            )

    async def _request(
        self,
        method: str,
        path: str,
        *,
        pacing_lease: ExitStack,
        key: APIKeyConfig | None = None,
        params: dict[str, Any] | None = None,
        json: Any = None,
        files: dict[str, Any] | None = None,
        max_retries: int | None = None,
        raise_on_error: bool = True,
        strip_additive: bool = True,
        always_write: bool = False,
        send_json_null: bool = False,
        accept: str | None = None,
        before_send: Callable[[], Awaitable[None]] | None = None,
        baseline_version: int | None = None,
        raw_binary: bool = False,
    ) -> httpx.Response:
        """Make an HTTP request; a read via GET retries HTTP 429 with backoff + jitter.

        The retry rule is one rule for the whole server, set here: a read via ``GET`` retries HTTP
        429 (Too Many Requests) up to 5 times (6 attempts). On a Site Manager route the wait is
        the upstream ``Retry-After`` (up to 64 s) or exponential backoff with jitter. On a Fabric
        connector route (``/v1/connector/consoles/{id}/...``) the wait is the ``Retry-After``
        exactly, or one 60 s window when none was sent, within 120 s per call, and a request
        is never re-sent before the time the connector asked for (see ``pacing``); a
        state-changing GET and every other method (``POST``, ``PUT``, ``PATCH``,
        ``DELETE``, the read-POST queries included) is sent ONCE and a 429 is raised with its body.
        A 429 does not prove the request was not acted on, so an automatic retry could
        apply a write, an action or a physical actuation twice; the caller decides
        whether to retry. Network errors (timeouts, connection failures) raise
        immediately without retry.

        Args:
            method: HTTP method (GET, POST, PATCH, DELETE, etc.)
            path: API path (without base URL; e.g., "/v1/sites")
            key: API key config to use; defaults to the configured key
            params: Query string parameters
            json: JSON request body
            files: Form files for multipart uploads
            accept: Per-request response media types; None keeps the JSON default.
            max_retries: Retries for a read via GET (``None``, the default: 5). Every other
                request (writes, state-changing GETs and every other method) is sent once
                whatever value is passed.
            raise_on_error: When True (default) a non-429 4xx/5xx response is raised as
                UniFiConnectionError (the behaviour every typed tool relies on). When
                False the response is returned regardless of status so the caller can
                inspect status/body itself — used by the guarded connector relay, whose
                invalid-ID probes must read a 4xx as reachability evidence, not a failure.
                The 429 retry/backoff loop is unaffected by this flag.
            strip_additive: When True (default) a write body loses the additive
                ``_``-prefixed top-level keys this server adds to read results (see
                :func:`strip_additive_keys`), so a get -> update round trip never sends
                them upstream. The raw connector relay passes False: it forwards the
                caller's body exactly as given.
            always_write: When True a non-GET is a write whatever its path, for read-only
                mode, dry-run and the audit log. The raw connector relay passes True: its
                caller picks the path, so an allowlisted read-POST route must not
                let a relayed POST skip dry-run or the audit. The typed tools pass False and
                keep the documented read-POST routes (``stat/session``) as reads.

        Returns:
            httpx.Response with HTTP status 2xx (or, with ``raise_on_error=False``, any
            non-429 status, a 3xx included). Every status has its body and every header
            value (``Location`` included) scrubbed of configured secrets.

        Raises:
            UniFiConnectionError: Network error (timeout, connection, DNS), an HTTP
                redirect (3xx: never followed, raised with its status and Location), or
                an HTTP error with body (400, 401, 403, 404, 500, etc.). Non-retryable.
                Every message is scrubbed of configured secrets.
            RateLimitError: HTTP 429 (a non-GET at once; a GET after its retries).
            ValueError: Invalid/unsafe API path (path traversal attempt).

        Retry Strategy (GET, 429 only):
            - Attempt 1: immediate
            - Attempt 2: wait 1 + jitter(0-1) seconds
            - Attempt 3: wait 2 + jitter(0-2) seconds
            - Attempt 4: wait 4 + jitter(0-4) seconds
            - Attempt 5: wait 8 + jitter(0-8) seconds
            - Attempt 6: wait 16 + jitter(0-16) seconds
            - Attempt 7: wait 32 + jitter(0-32) seconds (if max_retries > 5)
            - Capped at 32 seconds base delay

            Jitter is random uniform(0, base_delay) to spread load.
        """
        plan = self._preflight(
            method,
            path,
            key=key,
            params=params,
            json=json,
            files=files,
            max_retries=max_retries,
            raise_on_error=raise_on_error,
            strip_additive=strip_additive,
            always_write=always_write,
            send_json_null=send_json_null,
            accept=accept,
            raw_binary=raw_binary,
        )
        if isinstance(plan, httpx.Response):
            return plan
        state = await self._open_request(plan, pacing_lease, before_send, baseline_version)
        slept = 0.0
        # no-timeouts: retry transient=429 attempts=max_retries+1 operation=self._dispatch; docs/RETRY.md#fabric-connector-limits-http-408-429-502; # noqa: E501
        for attempt in range(plan.max_retries + 1):
            resp = await self._dispatch(state)
            if resp.status_code != 429:
                return self._finish_response(state, resp)
            wait = self._rate_limit_wait(state, resp, attempt=attempt, slept=slept)
            slept += wait
            await asyncio.sleep(wait)

        raise RateLimitError("Unreachable")  # pragma: no cover

    # Stage 1: pre-flight. Classify the request, apply every refusal, settle the body.

    def _preflight(
        self,
        method: str,
        path: str,
        *,
        key: APIKeyConfig | None,
        params: dict[str, Any] | None,
        json: Any,
        files: dict[str, Any] | None,
        max_retries: int | None,
        raise_on_error: bool,
        strip_additive: bool,
        always_write: bool,
        send_json_null: bool,
        accept: str | None,
        raw_binary: bool,
    ) -> _RequestPlan | httpx.Response:
        """The admitted request, or the labeled preview of a write that must not be sent."""
        policy_path, is_write = self._classify_request(
            method, path, key=key, json=json, always_write=always_write
        )
        self._refuse_disallowed_write(
            method, path, policy_path, key=key, json=json, is_write=is_write
        )
        verb = method.strip().upper()
        if verb != "GET" or is_write:
            # Only reads via GET may retry, whatever the caller passes: a write, an action
            # GET route or a read-POST is sent once (a 429 does not prove it was not applied).
            max_retries = 0
        elif max_retries is None:
            max_retries = 5
        if is_write and json is not None:
            json = self._writable_body(method, path, json, key=key, strip_additive=strip_additive)
        from .confirm_compat import preview_reason, previews
        from .request_policy import request_dry_run_active

        if is_write and (
            previews(preview_mode(path=decoded_path(policy_path))) or request_dry_run_active()
        ):
            # Opt-in dry-run, or a write awaiting confirmation: no upstream write is sent;
            # return a labeled preview. It names the key the write would use when one is
            # configured; a preview needs no key.
            configs = self._key_configs()
            preview_key = key or (configs[0] if configs else None)
            self._audit_write(
                method, path, "dry_run", None, reason=preview_reason(), key=preview_key, body=json
            )
            return self._dry_run_response(method, path, json, params, files, key=preview_key)
        return _RequestPlan(
            method=method,
            path=path,
            verb=verb,
            is_write=is_write,
            key=key,
            params=params,
            json=json,
            files=files,
            max_retries=max_retries,
            raise_on_error=raise_on_error,
            send_json_null=send_json_null,
            accept=accept,
            raw_binary=raw_binary,
        )

    def _classify_request(
        self, method: str, path: str, *, key: APIKeyConfig | None, json: Any, always_write: bool
    ) -> tuple[str, bool]:
        """``(the path the write policy judges, is a write)``; an unsafe path is refused."""
        is_write = is_write_request(method, path, json) or (
            always_write and method.strip().upper() != "GET"
        )
        reason = unsafe_path_reason(path)
        if reason is not None:
            message = f"Unsafe API path {path!r}: {reason}"
            if is_write:
                # The audited reason is a closed code: the record's ``path`` field holds
                # the cut path, and the raised message is the caller's own input.
                self._audit_write(
                    method, path, "refused", None, reason=UNSAFE_PATH, key=key, body=json
                )
            raise ValueError(message)
        verb = method.strip().upper()
        # HTTPX appends relative request paths to the configured base path.
        # Resolve policy without opening a credentialed client, including for previews.
        policy_path = path
        if verb in ("GET", "POST"):
            target = httpx.URL(path)
            if target.is_relative_url:
                base = httpx.URL(self._settings.api_base_url)
                base_path = base.raw_path
                if not base_path.endswith(b"/"):
                    base_path += b"/"
                target = base.copy_with(raw_path=base_path + target.raw_path.lstrip(b"/"))
            wire_path = target.raw_path.decode("ascii")
            # Keep the exact raw caller-path check for read-POSTs as well.
            policy_path = wire_path if verb == "GET" else path
            wire_write = is_write_request(verb, wire_path, json)
            is_write = wire_write if verb == "GET" else is_write or wire_write
        return policy_path, is_write

    def _refuse_disallowed_write(
        self,
        method: str,
        path: str,
        policy_path: str,
        *,
        key: APIKeyConfig | None,
        json: Any,
        is_write: bool,
    ) -> None:
        """Apply read-only mode, then the area and tool write opt-outs; audit a refusal."""
        # Global read-only switch (UNIFI_WRITE_POLICY=deny, opt-in/default-off): refuse every
        # mutating upstream call before it is sent. This is the single central
        # chokepoint — every write tool routes its POST/PUT/PATCH/DELETE through here,
        # so the guard covers them all. The allowlisted read-POST routes
        # (read_post_routes.READ_POST_ROUTES, raw and exact) and Classic read commands
        # (read_post_routes.READ_COMMANDS, exact route and body) are reads under the same
        # read_only.is_write_request classifier used below for dry-run and audit. No-op
        # when read-only is off, so the default dispatch path stays byte-identical.
        #
        # Precedence: read-only WINS over dry-run. guard_request runs first and raises
        # before the dry-run block below, so a read-only server makes no upstream call
        # AND never returns a dry-run preview for a write — the two opt-in modes decide
        # off the same write classification, so their coverage can never diverge.
        # A refused write is still a write attempt: it is audited as outcome=refused.
        try:
            guard_request(method, policy_path, always_write=is_write, body=json)
        except ReadOnlyModeError:
            self._audit_write(
                method, path, "refused", None, reason=READ_ONLY_ENV, key=key, body=json
            )
            raise
        # Per-area write opt-outs (family:network=deny, family:protect=deny,
        # family:mobility=deny, family:carrier=deny,
        # family:innerspace=deny; all default on)
        # bind every write request to the area's routes here, the same chokepoint, so no
        # typed tool, shared helper or relay path can send one. Same precedence as
        # read-only mode: the opt-out wins over dry-run (no preview for a refused area).
        # The tool middleware refuses the area's write tools earlier, before any request.
        try:
            guard_area_write(method, policy_path, always_write=is_write, body=json)
            # The calling tool's own write mode (family:<id>=deny for every family, and
            # tool:<name>=deny), so no deny exception is weaker at the chokepoint.
            guard_tool_write(method, policy_path, always_write=is_write, body=json)
        except AreaOptOutError as exc:
            self._audit_write(method, path, "refused", None, reason=exc.env, key=key, body=json)
            raise

    def _writable_body(
        self, method: str, path: str, json: Any, *, key: APIKeyConfig | None, strip_additive: bool
    ) -> Any:
        """The write body to send: no additive keys, no redaction masks."""
        if strip_additive:
            json = strip_additive_keys(json)
        # A field holding exactly the redaction mask (a UNIFI_REDACT_SECRETS read fed
        # back into a write) is left out so the upstream keeps its stored secret; the
        # dropped paths are reported on the tool result. Applies to the raw relay too.
        # A non-empty body of nothing but masked values would be sent as {}: refused.
        try:
            require_unmasked_fields(json, f"{method.strip().upper()} body")
        except ValueError:
            self._audit_write(method, path, "refused", None, reason=MASKED_BODY, key=key, body=json)
            raise
        return drop_and_note_masked_fields(json)

    # Stage 2: admission. Budget, guarded-write evidence and the send-authority fence.

    async def _open_request(
        self,
        plan: _RequestPlan,
        pacing_lease: ExitStack,
        before_send: Callable[[], Awaitable[None]] | None = None,
        baseline_version: int | None = None,
    ) -> _RequestState:
        """Bind the plan to its key, connection, console budget and guards; sends nothing."""
        path = plan.path
        key = plan.key or self._default_key()
        client = await self._get_client(key)
        # A Fabric connector route draws on its console's send budget (100 per minute per
        # console on the connector; this client sends at most UNIFI_CONNECTOR_MAX_RPM).
        url = client._merge_url(path)
        console = pacing.console_id(url.raw_path.decode("ascii")) or pacing.console_id(path)
        if before_send is not None and (not plan.is_write or console is None):
            raise ValueError("Send validation requires a connector write")
        validating = _VALIDATING_SEND.get()
        if console is not None:
            console = pacing.normalize_console_id(console)
        if validating is not None and (
            validating.client is not self
            or validating.task is not asyncio.current_task()
            or validating.console != console
            or plan.is_write
        ):
            raise ValueError("Send validation requires a read on the same console and task")
        limiter = (
            pacing.limiter_for(console, self._settings.connector_max_rpm, lease=pacing_lease)
            if console is not None
            else None
        )
        # Site Manager backoff follows the key even when the caller changes its label.
        bucket = (
            pacing.CONNECTOR
            if console is not None
            else (pacing.bucket_for(url.raw_path.decode("ascii")) or pacing.bucket_for(path))
        )
        send_limiter = limiter
        if limiter is None:
            digest = full_key_digest(key.key) if header_mode_enabled() else None
            send_limiter = pacing.process_limiter(bucket, key_digest=digest, lease=pacing_lease)
        if _harness_hook.send_state_path() is not None or _harness_hook.observing_handoff():
            # Both evidence runs stop on the first 429.
            plan.max_retries = 0
        guard = validating.guard if validating is not None else None
        handoff = None
        if plan.is_write and limiter is not None:
            guard = _GuardCapacity()
            handoff = _MutationHandoff(
                limiter, guard, partial(self._log_uncertain, key, url, plan.verb)
            )
        return _RequestState(
            plan=plan,
            key=key,
            client=client,
            url=url,
            console=console,
            bucket=bucket,
            limiter=limiter,
            send_limiter=send_limiter,
            validating=validating,
            guard=guard,
            handoff=handoff,
            before_send=before_send,
            baseline_version=baseline_version,
        )

    def _log_uncertain(self, key: APIKeyConfig, url: httpx.URL, verb: str, reason: str) -> None:
        # With neither a handler nor the audit stream, logging would still print to stderr.
        if self.audit_enabled or _logger.hasHandlers():
            raw_path = url.raw_path.decode("ascii")
            secrets = configured_secrets(self._settings, extra=(key.key,))
            # decoded_path drops the query, so look for a secret spanning it first.
            safe_path = _safe_path(raw_path, secrets)
            if safe_path != "***":
                safe_path = _safe_path(decoded_path(raw_path), secrets)
            _logger.warning(
                "write outcome unknown ref=%s console=%s method=%s path=%s reason=%s; "
                "read the resource back before sending it again",
                audit_ref(),
                pacing.console_id(safe_path) or "***",
                verb,
                safe_path,
                reason,
            )

    async def _wait_for_settlement(self, handoff: _MutationHandoff, console: str | None) -> None:
        """Wait until no mutation of the console is pending, here or on a shared authority."""
        shared_state = _harness_hook.send_state_path()
        wait_for_progress = handoff.guard.wait
        while True:
            _, pending, unreconciled = handoff.limiter.mutation_evidence()
            _require_mutation_reconciliation(unreconciled)
            if not pending:
                if shared_state is None or console is None:
                    return
                authority = _harness_hook.stagel()
                with authority._stagel_state(shared_state, blocking=False) as shared:
                    if shared is not None:
                        if "stopped" in shared:
                            raise authority.StageLStoppedError(shared["stopped"])
                        _, pending, unreconciled = authority._stagel_mutation_evidence(
                            shared_state, shared, authority._mutation_console_identity(console)
                        )
                        _require_mutation_reconciliation(unreconciled)
                        if not pending:
                            return
            await wait_for_progress(pacing.PENDING_POLL_SECONDS)

    async def _gather_evidence(
        self, state: _RequestState, handoff: _MutationHandoff, *, baseline: bool
    ) -> _SendEvidence | None:
        """What proves a guarded write still applies: the caller's own read, or a new one."""
        if state.before_send is None:
            return None
        evidence = _SendEvidence(
            self,
            asyncio.current_task(),
            state.console,
            cast(int, state.baseline_version) if baseline else handoff.limiter.mutation_version,
            handoff.guard,
        )
        if baseline:
            # The caller's own read is the evidence until something supersedes it.
            return evidence
        if _harness_hook.send_state_path() is not None:
            _harness_hook.stagel()  # refuse a missing harness before the caller validates
        token = _VALIDATING_SEND.set(evidence)
        try:
            await state.before_send()
        except (_WriteEvidenceChanged, WriteNotSentError, _SendStoppedError):
            raise
        except Exception as exc:
            raise WriteNotSentError(str(exc)) from exc
        finally:
            _VALIDATING_SEND.reset(token)
        if not evidence.read_seen:
            raise WriteNotSentError("Guarded validation produced no successful console read")
        return evidence

    async def _admit_and_send(
        self,
        state: _RequestState,
        record: _SendRecord,
        evidence: _SendEvidence | None = None,
        writer_admitted: Callable[[], None] = lambda: None,
    ) -> httpx.Response:
        """Wait for send budget holding no slot, then send; re-queue when admission changed."""
        guard, send_limiter, is_write = state.guard, state.send_limiter, state.plan.is_write
        shared_state = _harness_hook.send_state_path()
        if shared_state == "":
            raise ValueError("UNIFI_STAGEL_SEND_STATE must name a state file")
        authority: Any = _harness_hook.stagel() if shared_state is not None else None
        wait_for_capacity = guard.wait if guard is not None else pacing.sleep

        def budget_wait() -> float:
            return send_limiter.admission_wait(write=is_write) if send_limiter is not None else 0.0

        waited = 0.0
        while True:
            if guard is not None:
                guard.remaining()
            _check_evidence(state.handoff, evidence)
            try:
                if authority is not None:
                    waited += (
                        await authority.acquire_stagel_send_slot(
                            shared_state,
                            probe=budget_wait,
                            _sleep=wait_for_capacity,
                            counted=state.bucket not in authority._STAGEL_UNCOUNTED_BUCKETS,
                        )
                        or 0.0
                    )
                elif guard is not None and (wait := budget_wait()):
                    raise _SendAdmissionChanged(
                        "Console send budget unavailable; no request sent", wait=wait
                    )
                return await self._send_once(
                    _SendAttempt(
                        state=state,
                        record=record,
                        evidence=evidence,
                        shared_state=shared_state,
                        writer_admitted=writer_admitted,
                        waited=waited,
                        observation_id=f"{os.getpid()}-{time.monotonic_ns()}",
                    )
                )
            except _SendAdmissionChanged as exc:
                if record.reservation is not None:
                    waited = 0.0  # this reservation already accounted for the earlier waits
                record.release()
                if exc.authority_retry:
                    # A real OS-lock wait: never the virtualizable pacing sleeper.
                    waited += await authority._stagel_authority_retry(
                        shared_state, None, wait_for_capacity
                    )
                    continue
                await wait_for_capacity(exc.wait)
                waited += exc.wait
                if evidence is not None and not evidence.read_seen:
                    raise _WriteEvidenceChanged(
                        "Write waited for send budget; no request sent"
                    ) from None

    async def _send_guarded(
        self, state: _RequestState, handoff: _MutationHandoff, record: _SendRecord
    ) -> httpx.Response:
        """Send one console write in its turn, validating again whenever its evidence ages."""
        conditional = (
            state.before_send is not None
            and state.baseline_version is not None
            and _harness_hook.send_state_path() is None
        )
        async with handoff.guard.scope:
            settlement_pending = False
            # Contested conditional writes take turns, so only the deadline bounds them.
            for validation_attempt in (
                itertools.count() if conditional else range(_GUARDED_VALIDATION_ATTEMPTS)
            ):
                try:
                    if conditional and validation_attempt:
                        await handoff.take_revalidation_turn()
                        settlement_pending = True
                    if settlement_pending:
                        await self._wait_for_settlement(handoff, state.console)
                        settlement_pending = False
                    evidence = await self._gather_evidence(
                        state, handoff, baseline=conditional and not validation_attempt
                    )
                    with handoff.limiter.waiting_writer(write=True) as admitted:
                        await handoff.acquire()
                        return await self._admit_and_send(state, record, evidence, admitted)
                except (_MutationPending, _WriteEvidenceChanged) as exc:
                    record.release()
                    settlement_pending = isinstance(exc, _MutationPending)
                    if not conditional and validation_attempt + 1 == _GUARDED_VALIDATION_ATTEMPTS:
                        detail = (
                            "an earlier mutation is still pending"
                            if settlement_pending
                            else str(exc)
                        )
                        raise WriteNotSentError(
                            f"Guarded validation exhausted after "
                            f"{_GUARDED_VALIDATION_ATTEMPTS} attempts: {detail}",
                            reason="evidence-superseded",
                        ) from exc
                except (_SendStoppedError, OSError, ValueError) as exc:
                    if (
                        _harness_hook.send_state_path() is not None
                        and not handoff.started
                        and not record.counted
                        and not isinstance(exc, WriteNotSentError)
                    ):
                        raise WriteNotSentError(str(exc)) from exc
                    raise
                finally:
                    handoff.release()

        raise AssertionError("Unreachable")  # pragma: no cover

    # Stage 3: one attempt. Send, read a bounded body, settle, normalize the failure.

    async def _send_once(self, attempt: _SendAttempt) -> httpx.Response:
        """Send one admitted attempt in a concurrency slot and settle every guard it holds."""
        state, record = attempt.state, attempt.record
        plan, guard, handoff = state.plan, state.guard, state.handoff
        async with self._paced_slot(
            state.send_limiter if attempt.shared_state is None and guard is None else None,
            write=plan.is_write,
            send=record,
        ):
            if guard is not None:
                guard.remaining()
                if attempt.shared_state is None:
                    attempt.reserve()
            self._open_boundary(attempt)
            try:
                resp = await self._exchange(attempt)
            except asyncio.CancelledError:
                boundary = attempt.boundary
                if handoff is not None and handoff.started:
                    if boundary is not None and boundary._state is not None:
                        try:
                            boundary.finish_send(failed=True)
                        except _SendStoppedError:
                            pass  # preserve cancellation and the durable stop
                raise
            except (
                _SendAdmissionChanged,
                _WriteEvidenceChanged,
                _MutationPending,
                WriteNotSentError,
            ):
                # Admission is evaluated before the origin start callback returns.
                # Once it has returned, a refusal can no longer imply zero bytes.
                if not record.counted and (handoff is None or not handoff.started):
                    raise
                phase = "after" if record.counted else "during"
                raise UniFiConnectionError(
                    self._scrub(
                        f"Send guard failed {phase} header handoff: {plan.verb} {plan.path}"
                        + plan.outcome_hint,
                        state.key,
                    ),
                    request_sent=True,
                ) from None
            except httpx.HTTPError as exc:
                if handoff is not None and not handoff.proxy_setup:
                    if _request_left(exc):
                        # Fallback for custom transports without a completed trace.
                        if not record.counted and not handoff.uncertain:
                            handoff.begin()
                            handoff.settle(uncertain=True)
                    elif not record.counted and not handoff.uncertain:
                        handoff.settle(unsent=True)
                raise
            finally:
                await self._settle_attempt(attempt)
            if attempt.boundary is not None:
                await self._record_boundary_response(attempt, resp.status_code)
            return resp

    def _open_boundary(self, attempt: _SendAttempt) -> None:
        """Pick the attempt's transport and, in a Stage L run, open its send boundary."""
        state = attempt.state
        if attempt.shared_state or state.handoff is not None:
            attempt.transport = state.client._transport_for_url(state.url)
        if not attempt.shared_state:
            return
        if type(attempt.transport) not in (httpx.AsyncHTTPTransport, httpx.MockTransport):
            raise ValueError("Stage L requires a guarded native or mock transport")
        prior = attempt.evidence if attempt.evidence is not None else state.validating
        attempt.boundary = _harness_hook.stagel()._StageLSendBoundary(
            attempt.shared_state,
            attempt.observation_id,
            state.plan.verb,
            state.url.raw_path.decode("ascii"),
            reserved=True,
            mutation=state.plan.is_write,
            expected_mutation_version=prior.stage_version if prior else None,
            guarded=attempt.evidence is not None,
            console=state.console,
            retry_admission=True,
            admit=attempt.admit_shared,
            bucket=state.bucket,
        )

    def _build_request(self, attempt: _SendAttempt) -> httpx.Request:
        """The HTTP request, carrying the trace that marks its physical handoff."""
        plan, guard = attempt.state.plan, attempt.state.guard
        preentered = attempt.mock_transport
        return attempt.state.client.build_request(
            plan.method,
            plan.path,
            params=plan.params,
            json=plan.json,
            files=plan.files,
            content=b"null" if plan.send_json_null and plan.json is None else None,
            headers={
                **({"Content-Type": "application/json"} if plan.send_json_null else {}),
                **({"Accept": plan.accept} if plan.accept is not None else {}),
            }
            or None,
            extensions=self._response_trace(
                plan.verb,
                plan.path,
                boundary=attempt.boundary,
                boundary_preentered=preentered,
                native_transport=type(attempt.transport) is httpx.AsyncHTTPTransport,
                on_send=attempt.record,
                validate_slot=(
                    attempt.start_handoff
                    if guard is not None and not (attempt.boundary and preentered)
                    else None
                ),
                handoff=attempt.state.handoff,
            ),
        )

    async def _exchange(self, attempt: _SendAttempt) -> httpx.Response:
        """Hand the request to the transport and read its bounded response."""
        state, boundary = attempt.state, attempt.boundary
        handoff, validating = state.handoff, state.validating
        if state.guard is not None:
            attempt.require_fresh_slot()
        if boundary is not None and attempt.mock_transport:
            # MockTransport can omit httpcore traces. Admit before
            # entering it and count the handoff on trace or response.
            boundary.enter(blocking=False)
        if handoff is not None and attempt.mock_transport:
            handoff.begin()
        # the request log marks a POST the classifier judged a read
        # (READ_POST_MARK), so a read command is told from a write by its body.
        with read_post_scope(state.plan.verb == "POST" and not state.plan.is_write):
            sent = await state.client.send(self._build_request(attempt), stream=True)
        try:
            attempt.record()
            attempt.writer_admitted()
            try:
                if boundary is not None and attempt.mock_transport:
                    if not boundary.response_observed:
                        attempt.response_fence = self._response_fence(attempt)
                    boundary.confirm_send()
            finally:
                if handoff is not None:
                    handoff.headers_complete()
                    handoff.observe_response(sent.status_code)
            attempt.response_received = True
            resp = await _read_bounded_response(sent)
        finally:
            await sent.aclose()
        if validating is not None and resp.is_success:
            validating.read_seen = True
            if boundary is not None:
                validating.stage_version = boundary.mutation_version
        return resp

    async def _settle_attempt(self, attempt: _SendAttempt) -> None:
        """Close the attempt's boundary and settle its mutation, however the attempt ended."""
        boundary, handoff = attempt.boundary, attempt.state.handoff
        try:
            if (
                boundary is not None
                and boundary._state is not None
                and handoff is not None
                and not handoff.started
                and not handoff.uncertain
            ):
                boundary.finish_send(unsent=True)
        finally:
            if boundary is not None:
                boundary.close()
            if handoff is not None and handoff.pending:
                may_have_sent = handoff.started or attempt.record.counted
                handoff.settle(unsent=not may_have_sent, uncertain=may_have_sent)
        if boundary is not None and boundary._mutation_pending and not attempt.response_received:
            await _harness_hook.stagel()._stagel_durable_call(boundary.abandon_mutation)

    @staticmethod
    def _response_fence(attempt: _SendAttempt) -> Any:
        boundary = attempt.boundary
        return _harness_hook.stagel()._stagel_response_fence(
            attempt.shared_state, boundary.run_id, lock_identity=boundary.lock_identity
        )

    async def _record_boundary_response(self, attempt: _SendAttempt, status: int) -> None:
        """Record a Stage L response durably; a transport that hid its send stops the run."""
        authority, boundary = _harness_hook.stagel(), attempt.boundary
        if not boundary.seen_send:
            await authority.trip_stagel_event_async(attempt.shared_state, "binding-failure")
            raise ValueError("Stage L transport omitted its guarded send trace")
        if attempt.response_fence is None and not boundary.response_observed:
            attempt.response_fence = self._response_fence(attempt)
        await authority._stagel_durable_call(
            boundary.record_response, status, now=time.monotonic(), fence=attempt.response_fence
        )

    async def _send_recorded(self, state: _RequestState) -> httpx.Response:
        """One attempt with its failure audited, scrubbed and raised as this client's error."""
        plan, key, guard, handoff = state.plan, state.key, state.guard, state.handoff
        method, path, verb = plan.method, plan.path, plan.verb
        record = _SendRecord()
        try:
            try:
                if handoff is None:
                    return await self._admit_and_send(state, record)
                return await self._send_guarded(state, handoff, record)
            except TimeoutError:
                if handoff is None or guard is None or not guard.scope.expired():
                    raise
                if handoff.started:
                    self._audit_write(method, path, "error", None, key=key, body=plan.json)
                    raise UniFiConnectionError(
                        self._scrub(
                            f"Console header handoff expired: {verb} {path}" + plan.outcome_hint,
                            key,
                        ),
                        request_sent=True,
                    ) from None
                raise guard.refusal() from None
        except WriteNotSentError:
            self._audit_write(method, path, "refused", None, key=key, body=plan.json)
            raise
        except _ResponseTooLarge as exc:
            if plan.is_write:
                self._audit_write(method, path, "error", exc.status_code, key=key, body=plan.json)
            raise UniFiConnectionError(
                self._scrub(
                    f"Response from {verb} {path} {exc.detail}" + plan.outcome_hint,
                    key,
                ),
                request_sent=True,
                status=exc.status_code,
            ) from None
        except httpx.HTTPError as exc:
            # Every transport failure (timeout, connect/TLS/DNS, protocol, read/write,
            # proxy, ...) is wrapped with method, path and the cause, and every write
            # attempt is audited. ``from None`` keeps the chained httpx exception (whose
            # request carries the API key header) out of every rendered traceback.
            # The cause text is scrubbed: httpx quotes an illegal header value (an API
            # key with a newline, NUL or trailing space) in its message.
            if plan.is_write:
                self._audit_write(method, path, "error", None, key=key, body=plan.json)
            # A failure before the request left (connect, pool, local protocol) never
            # reached the controller; anything later may have (never auto-retried).
            left = record.counted or (
                _request_left(exc) and (handoff is None or not handoff.proxy_setup)
            )
            request_sent = left or (handoff is not None and handoff.uncertain)
            if left:
                record()
            raise UniFiConnectionError(
                self._scrub(
                    f"{_transport_label(exc)}: {verb} {path} ({_transport_cause(exc)})"
                    + (
                        f" [decoded path: {decoded_path(path)}]"
                        if decoded_path(path) != path
                        else ""
                    )
                    + (plan.outcome_hint if request_sent else ""),
                    key,
                ),
                request_sent=request_sent,
            ) from None
        finally:
            # A request that never left (cancelled, failed before it was sent) gives
            # its console place back; a committed send is unaffected.
            record.release()
            if handoff is not None:
                handoff.end_revalidation_turn()

    def _bind_response(self, state: _RequestState, resp: httpx.Response) -> httpx.Response:
        """The response as text can be read from it, its registered secrets bound."""
        plan = state.plan
        # Before anything reads the body, so binding, classification and
        # scrubbing see text. A binary caller keeps a success body's exact bytes.
        if not (plan.raw_binary and resp.is_success):
            try:
                resp = _inflate_undeclared_gzip(resp)
            except _UndeclaredGzipTooLarge:
                if plan.is_write:
                    self._audit_write(
                        plan.method,
                        plan.path,
                        "error",
                        resp.status_code,
                        key=state.key,
                        body=plan.json,
                    )
                raise UniFiConnectionError(
                    self._scrub(
                        f"Undeclared gzip response from {plan.verb} {plan.path} inflates past "
                        f"{MAX_UNDECLARED_GZIP_BYTES} bytes" + plan.outcome_hint,
                        state.key,
                    ),
                    request_sent=True,
                    status=resp.status_code,
                ) from None
        # A registered secret route's response secrets (a share link in a body or a
        # redirect Location) are bound into the call scope before any error, log or
        # relay result is built, from the response as received.
        # route_secrets decodes the body with its declared charset (non-UTF-8 JSON too).
        route_secrets.bind_response(
            plan.method,
            plan.path,
            resp.content,
            resp.headers.multi_items(),
            status_code=resp.status_code,
        )
        return resp

    # Stage 4: orchestration. Outcome classification and the HTTP 429 rule.

    async def _dispatch(self, state: _RequestState) -> httpx.Response:
        """One answer for the retry loop; a validation GET waits out its own 429s here."""
        validating = state.validating
        while True:
            resp = self._bind_response(state, await self._send_recorded(state))
            if (
                resp.status_code != 429
                or validating is None
                or state.plan.verb != "GET"
                or _harness_hook.send_state_path() is not None
                or (wait := parse_retry_after(resp.headers.get("retry-after"))) is None
            ):
                return resp
            if state.send_limiter is not None:
                state.send_limiter.note_429()
            # Explicit retry times on validation GETs wait within the guard deadline.
            await asyncio.sleep(min(wait, validating.guard.remaining()))
            validating.guard.remaining()

    @staticmethod
    def _upstream_error(plan: _RequestPlan, resp: httpx.Response) -> tuple[str, str] | None:
        """``(audit outcome, reason)`` of an upstream error carried by an HTTP 2xx."""
        # A binary caller's non-JSON 2xx is file bytes: never decoded or classified.
        if not resp.is_success or (plan.raw_binary and not _declares_json(resp)):
            return None
        # A Classic route reports its outcome in meta.rc: HTTP 2xx with any rc
        # but "ok" is an upstream error (the one rule: :func:`classic_rc_error`).
        if is_classic_route(plan.path):
            reason = classic_rc_error(plan.path, resp.status_code, decode_body(resp))
            if reason is not None:
                return "classic_rc_error", reason
        # A Network v2 route reports a refusal as a bare ``{"error": {...}}`` body
        # with HTTP 2xx: also an upstream error (:func:`v2_error_envelope`).
        if is_v2_route(plan.path):
            reason = v2_error_envelope(plan.path, resp.status_code, decode_body(resp))
            if reason is not None:
                return "upstream_error_body", reason
        return None

    def _finish_response(self, state: _RequestState, resp: httpx.Response) -> httpx.Response:
        """Audit, then raise or return, any answer but a 429; nothing leaves unscrubbed."""
        plan, key = state.plan, state.key
        # The outcome is classified from the response as received, BEFORE the opt-in
        # success masking below: a whole-body credential mask (a support file in a
        # non-UTF-8 charset) must not turn an upstream error inside a 2xx into a success.
        upstream_error = self._upstream_error(plan, resp)
        # Registry-driven credentials must be scrubbed before any exception/log. An
        # error about to be raised gets the error treatment (scrubbed, then the error
        # redaction on its message), not the success mask; a reply returned raw keeps
        # the success mask and carries the classification beside it.
        resp = self._route_response(
            resp,
            key,
            plan.verb,
            plan.path,
            failed=upstream_error is not None and plan.raise_on_error,
            raw_binary=plan.raw_binary,
        )
        if plan.is_write:
            self._audit_write(
                plan.method,
                plan.path,
                upstream_error[0] if upstream_error else _outcome_label(resp.status_code),
                resp.status_code,
                key=key,
                body=plan.json,
                upstream_error=resp.text if not resp.is_success else None,
            )
        if plan.raise_on_error:
            self._raise_upstream_failure(state, resp, upstream_error)
        # Always scrub configured server secrets. Bound route/call values are
        # scrubbed only when the operator opted in to redaction, at every status,
        # except from the 2xx read-before of a read-merge-write (unmasked_read):
        # its stored secrets are written back, never shown.
        internal = plan.verb == "GET" and resp.is_success and _UNMASKED_READ.get()
        response = self._scrubbed_response(
            resp,
            key,
            extra=call_secret_values() if self._settings.redact_secrets and not internal else (),
        )
        hint = self._response_hint(resp, key, plan.path, plan.is_write)
        if hint:
            response.extensions["unifi_auth_hint"] = self._scrub(hint.lstrip("; "), key)
        if upstream_error is not None:
            # raise_on_error=False: the body may be masked, so the outcome rides
            # beside it (the relay's error marker reads it from here).
            outcome, reason = upstream_error
            response.extensions[UPSTREAM_ERROR_EXTENSION] = (outcome, self._scrub(reason, key))
        return response

    def _raise_upstream_failure(
        self, state: _RequestState, resp: httpx.Response, upstream_error: tuple[str, str] | None
    ) -> None:
        """Raise a redirect, an HTTP error or an error inside a 2xx; return on success."""
        plan, key = state.plan, state.key
        verb, path = plan.verb, plan.path
        if upstream_error is None and not (resp.is_redirect or resp.is_error):
            return
        body = error_body_text(resp.text, redact_secrets=bool(self._settings.redact_secrets))
        if resp.is_redirect:
            # A 3xx is never success and is never followed (a write must not be
            # re-sent to another location, and the key must not leave the origin).
            # The Location is upstream text like the body: under
            # UNIFI_REDACT_SECRETS a credential pair in its query (a token the
            # server has no value for, so the scrub below cannot know it) is
            # masked here, alone, so the rest of the message stays readable.
            location = upstream_error_value(
                resp.headers.get("location") or "(no Location header)", self
            )
            raise UniFiHTTPError(
                self._scrub(
                    f"HTTP {resp.status_code} redirect from {verb} {path} to "
                    f"{location}: redirects are not followed, so the request did not "
                    "complete"
                    + (" (the write was not re-sent)" if plan.is_write else "")
                    + ". Check UNIFI_API_BASE_URL (the API origin, e.g. "
                    "https://api.ui.com) and the request path" + (f": {body}" if body else ""),
                    key,
                ),
                status=resp.status_code,
            )
        if resp.is_error:
            # Raise UniFiConnectionError (not httpx.HTTPStatusError) so that
            # the request object — which contains the X-API-KEY header —
            # is never embedded in the exception and cannot leak into logs.
            # The body is scrubbed: an upstream may echo the key header back.
            hint = self._response_hint(resp, key, path, plan.is_write)
            raise UniFiHTTPError(
                self._scrub(
                    f"HTTP {resp.status_code} from {verb} {path}: {body}" + hint,
                    key,
                ),
                status=resp.status_code,
            )
        outcome, reason = cast(tuple[str, str], upstream_error)
        if outcome == "classic_rc_error":
            raise ClassicApiError(
                self._scrub(f"Classic API error from {verb} {path}: {reason}: {body}", key)
            )
        raise UpstreamErrorBodyError(
            self._scrub(f"Upstream error body from {verb} {path}: {reason}: {body}", key)
        )

    def _rate_limit_wait(
        self, state: _RequestState, resp: httpx.Response, *, attempt: int, slept: float
    ) -> float:
        """Seconds to wait before a 429 is retried; raises when it must not be."""
        plan, key, limiter = state.plan, state.key, state.limiter
        verb, path = plan.verb, plan.path
        resp = self._route_response(resp, key, verb, path, raw_binary=plan.raw_binary)
        if state.send_limiter is not None:
            state.send_limiter.note_429()

        def refusal(lead: str, reason: str = "") -> RateLimitError:
            body = error_body_text(resp.text, redact_secrets=bool(self._settings.redact_secrets))
            return RateLimitError(
                self._scrub(
                    f"{lead} on {verb} {path}: HTTP 429: {body}"
                    + connector_rate_hint(path)
                    + reason
                    + _retry_after_note(resp),
                    key,
                )
            )

        if attempt == plan.max_retries:
            if plan.is_write:
                self._audit_write(plan.method, path, "rate_limited", 429, key=key, body=plan.json)
            raise refusal(f"Rate limited after {_attempts(plan.max_retries + 1)}")

        # The upstream's own wait (Retry-After: seconds or an HTTP date) replaces the
        # fixed backoff when it sent a usable one, up to this client's own backoff
        # ceiling; a longer ask is surfaced to the caller instead of slept.
        wait = parse_retry_after(resp.headers.get("retry-after"))
        if limiter is not None:
            # Retry-After exactly, or one window with no Retry-After (see
            # ConsoleLimiter.read_retry_wait). None: stop without re-sending.
            paced = limiter.read_retry_wait(wait, waited_total=slept, attempt=attempt)
            if paced is not None:
                return paced
            raise refusal(
                "Rate limited",
                f"\nThe Retry-After exceeds the {_PACED_TOTAL_WAIT} this client waits in "
                "total; retry after it."
                if wait is not None
                else f"\nThe console stayed throttled past the {_PACED_TOTAL_WAIT} this "
                "client waits in total; retry later.",
            )
        if wait is None:
            base_delay = min(2**attempt, 32)
            return base_delay + _secure_random.uniform(0, base_delay)
        if wait > RETRY_AFTER_CEILING_SECONDS:
            raise refusal(
                "Rate limited",
                f"\nThe wait exceeds the {RETRY_AFTER_CEILING_SECONDS:g} s this "
                "client sleeps; retry after it.",
            )
        return wait

    def _response_hint(
        self, resp: httpx.Response, key: APIKeyConfig, path: str, is_write: bool
    ) -> str:
        """Everything this server appends after an upstream status, never in place of its body.

        For a write with an uncertain outcome (a gateway status or HTTP 408) the outcome
        clause comes first; then the status's own advice (:func:`route_hint`), then key
        advice (401/403).
        """
        status = resp.status_code
        hint = unknown_outcome_hint(path) if is_write and status in UNKNOWN_OUTCOME_STATUSES else ""
        hint += route_hint(status, path, resp.text) if status in (404, 408, 502) else ""
        if status == 403 and "errors.ucore.access" in resp.text:
            return hint  # InnerSpace's proxy refusal: the key is no cause, so no key hint
        return hint + self._authentication_hint(status, key)

    def _authentication_hint(self, status: int, key: APIKeyConfig) -> str:
        """Append key-specific advice without rewriting an upstream response body."""
        if status not in (401, 403):
            return ""
        if header_mode_enabled():
            source = f"the X-UniFi-Api-Key header labelled {key.label!r}"
        else:
            source = (
                f"the UNIFI_API_KEYS entry labelled {key.label!r}"
                if self._settings.api_keys
                else "UNIFI_API_KEY"
            )
        action = (
            "check that the key is valid and has not expired or been revoked"
            if status == 401
            else "check the key's permissions, API scopes, and allowed sites"
        )
        # Worded with no ``<field>: value`` shape: the error mask (UNIFI_REDACT_SECRETS)
        # reads ``UNIFI_API_KEY:`` as a credential pair and would mask the hint.
        return (
            f"\nHint: the key came from {source}, so {action}. Create or check keys at "
            "https://unifi.ui.com (Site Manager > API Keys); "
            "see README#1-join-your-fabric-and-create-an-api-key."
        )

    def _audit_write(
        self,
        method: str,
        path: str,
        outcome: str,
        status: int | None,
        *,
        key: APIKeyConfig | None = None,
        reason: str | None = None,
        body: Any = None,
        upstream_error: str | None = None,
    ) -> None:
        """Record a write attempt to the opt-in audit stream (no-op when unconfigured).

        Records method, resolved path, outcome and status (and, for a refused attempt,
        the gate as ``reason``). The request ``body`` is written only at
        ``UNIFI_AUDIT_LEVEL=debug``, credential fields masked and secrets scrubbed.
        ``upstream_error`` never reaches the record: while the stream writes records (not
        at ``UNIFI_AUDIT_LEVEL=off``) it goes to the server log, tagged with the record's
        ``ref``, with configured secrets and the call's bound values scrubbed and credential
        fields masked whatever ``UNIFI_REDACT_SECRETS`` says (the log is the server's own
        output, not a response), then cut to its first 2,048 characters. Scrubbing and
        masking see the whole text before the cut, so a value straddling it leaves no prefix.
        """
        if self._audit_sink is not None:
            if upstream_error and self._audit_sink.enabled:
                secrets = configured_secrets(self._settings)  # call-bound values included
                _logger.warning(
                    "upstream write error ref=%s status=%s: %s",
                    audit_ref(),
                    status,
                    mask_error_text(scrub(upstream_error, secrets))[:_UPSTREAM_ERROR_LOG_MAX],
                )
            self._audit_sink.record(
                method=self._scrub(method.upper()),
                path=self._scrub(decoded_path(path)),
                outcome=outcome,
                status=status,
                reason=self._scrub(reason) if reason is not None else None,
                body=body,
                key_fingerprint=key_fingerprint(key.key) if key and header_mode_enabled() else None,
            )

    def audit_refusal(
        self,
        *,
        reason: str,
        tool: str | None = None,
        method: str | None = None,
        path: str | None = None,
    ) -> None:
        """Audit a write attempt refused before any upstream call (``outcome=refused``).

        ``reason`` names the gate (``UNIFI_WRITE_POLICY=deny``, an area opt-out variable,
        ``empty_update`` ...). A refusal made before the tool body runs passes the
        ``tool`` name and no ``method`` / ``path``. No-op when the audit log is off.
        """
        if self._audit_sink is not None:
            self._audit_sink.record(
                method=self._scrub(method.strip().upper()) if method else None,
                path=self._scrub(path) if path is not None else None,
                outcome="refused",
                status=None,
                tool=self._scrub(tool) if tool is not None else None,
                reason=self._scrub(reason),
            )

    @property
    def audit_enabled(self) -> bool:
        """True when the opt-in audit stream writes records (a sink, level not off)."""
        return self._audit_sink is not None and self._audit_sink.enabled

    @property
    def audit_stream(self) -> AuditStream | None:
        """The configured audit stream (``None`` when no sink is configured)."""
        return self._audit_sink

    @property
    def dry_run(self) -> bool:
        """True when the write policy previews this call's writes (``UNIFI_WRITE_POLICY=
        dry-run``, ``confirm`` before confirmation, or such an exception for the calling
        tool), or the call being served runs under a request ``dry-run`` write mode
        (:mod:`unifi_fabric.request_policy`): writes return a preview, never sent.

        A verifying write tool consults it so its no-op short-circuit never stands in for
        the preview: under dry-run the write is always "sent" (to the preview), so the
        result is ``status: "dry_run"`` with the preview whether or not the change was
        already applied.
        """
        from .request_policy import request_dry_run_active

        return dry_run_active() or request_dry_run_active()

    def _dry_run_response(
        self,
        method: str,
        path: str,
        json: Any,
        params: dict[str, Any] | None = None,
        files: dict[str, Any] | None = None,
        *,
        key: APIKeyConfig | None = None,
    ) -> httpx.Response:
        """Synthetic 200 response for a suppressed write under dry-run.

        The body is a clearly-labeled preview (method, resolved path, query parameters,
        body) so a caller cannot mistake it for an executed result. ``params`` is the
        query string the write would have carried (``null`` when it has none): for many
        writes it selects the target or changes the effect (a bulk-delete ``filter``,
        ``force`` on a network delete, the zone ids of a policy ordering), so a preview
        without it would not show what would have been sent. No upstream request is sent.

        The preview shows the caller's own input, with configured server secrets always
        scrubbed. Credential-named fields (every
        documented credential field name, e.g. ``password``, ``passphrase``,
        ``x_passphrase``, ``psk``, ``x_private_key``, ``secret``, ``token``, plus string
        values under the suffix and ``x_`` rules; see ``redaction.CREDENTIAL_FIELDS``,
        ``CREDENTIAL_SUFFIXES`` and ``X_FIELD_CREDENTIAL_ENDINGS``) are masked with
        ``REDACTION_MASK`` only when the operator opted in with ``UNIFI_REDACT_SECRETS``:
        the same opt-in and the same rules as response bodies and upstream error bodies
        (:func:`error_body_text`). A registered secret route's fields
        (:data:`route_secrets.ROUTE_SECRETS`, e.g. the Matter ``setup_code``) follow the
        same opt-in, for the typed tool and the generic relay alike.
        """
        redact = bool(self._settings.redact_secrets)
        # A registered secret route's secret fields (a Matter setup code, a share link)
        # are masked only under the operator's redaction opt-in (route_secrets).
        json = route_secrets.mask_request_body(method, path, json, redact_secrets=redact)
        query = dict(params) if params is not None else None
        detail: dict[str, Any] = {
            "method": method.upper(),
            "path": route_secrets.mask_request_path(method, path, redact_secrets=redact),
            "params": redact_credentials(query) if redact and query is not None else query,
            "body": (
                mask_request_body(method, path, redact_credentials(json), redact_secrets=True)
                if redact
                else json
            ),
        }
        if key is not None and key.label:
            detail["keyLabel"] = key.label
        preview = {
            "status": "dry_run",
            "dryRun": True,
            "sent": False,
            "message": DRY_RUN_MESSAGE,
            "preview": detail,
        }
        if files is not None:
            # A multipart upload: what would be sent, never the content itself.
            detail["multipart"] = multipart_summary(files)
        base = self._settings.api_base_url.rstrip("/")
        req = httpx.Request(method, base + path)
        secrets = configured_secrets(
            self._settings, extra=(key.key,) if key is not None else (), include_call=False
        )
        return httpx.Response(200, json=scrub_json_strings(preview, secrets), request=req)

    async def get(
        self,
        path: str,
        *,
        key: APIKeyConfig | None = None,
        params: dict[str, Any] | None = None,
    ) -> Any:
        """GET request; returns the upstream body as decoded by :func:`decode_body`."""
        resp = await self.request("GET", path, key=key, params=params)
        return decode_body(resp)

    async def get_binary(
        self,
        path: str,
        *,
        key: APIKeyConfig | None = None,
        params: dict[str, Any] | None = None,
    ) -> tuple[bytes, str | None]:
        """GET request, return ``(raw bytes, Content-Type)`` for binary responses.

        The upstream ``Content-Type`` header is surfaced so a caller can report the true
        media type of an image/asset instead of guessing from a file extension. When
        the upstream sends no Content-Type, ``None`` is returned; no type is invented.

        The complete body is returned; no size limit is applied.
        """
        resp = await self.request("GET", path, key=key, params=params, raw_binary=True)
        return resp.content, resp.headers.get("content-type")

    async def post(
        self,
        path: str,
        *,
        key: APIKeyConfig | None = None,
        json: Any = None,
        params: dict[str, Any] | None = None,
        always_write: bool = False,
        before_send: Callable[[], Awaitable[None]] | None = None,
        baseline_version: int | None = None,
    ) -> Any:
        """POST request; returns the upstream body as decoded by :func:`decode_body`.

        Sent once: a 429 is raised, never auto-retried (the retry rule in :meth:`request`).
        ``always_write`` keeps the POST a write for dry-run, read-only mode and the audit log
        even when its path is on the read-POST allowlist (see :meth:`request`).
        """
        resp = await self.request(
            "POST",
            path,
            key=key,
            json=json,
            params=params,
            always_write=always_write,
            before_send=before_send,
            baseline_version=baseline_version,
        )
        return decode_body(resp)

    async def post_multipart(
        self,
        path: str,
        *,
        key: APIKeyConfig | None = None,
        files: dict[str, Any],
        params: dict[str, Any] | None = None,
    ) -> Any:
        """POST multipart/form-data request; returns the body as decoded by :func:`decode_body`."""
        resp = await self.request("POST", path, key=key, files=files, params=params)
        return decode_body(resp)

    async def put(
        self,
        path: str,
        *,
        key: APIKeyConfig | None = None,
        json: Any = None,
        params: dict[str, Any] | None = None,
        before_send: Callable[[], Awaitable[None]] | None = None,
        baseline_version: int | None = None,
    ) -> Any:
        """PUT request; returns the upstream body as decoded by :func:`decode_body`."""
        resp = await self.request(
            "PUT",
            path,
            key=key,
            json=json,
            params=params,
            before_send=before_send,
            baseline_version=baseline_version,
        )
        return decode_body(resp)

    async def patch(
        self,
        path: str,
        *,
        key: APIKeyConfig | None = None,
        json: Any = None,
        params: dict[str, Any] | None = None,
        before_send: Callable[[], Awaitable[None]] | None = None,
        baseline_version: int | None = None,
    ) -> Any:
        """PATCH request (sent once); returns the body as decoded by :func:`decode_body`."""
        resp = await self.request(
            "PATCH",
            path,
            key=key,
            json=json,
            params=params,
            before_send=before_send,
            baseline_version=baseline_version,
        )
        return decode_body(resp)

    async def delete(
        self,
        path: str,
        *,
        key: APIKeyConfig | None = None,
        json: Any = None,
        params: dict[str, Any] | None = None,
    ) -> Any:
        """DELETE request (sent once); returns the upstream body as received.

        Decoded by :func:`decode_body`: JSON parsed, a non-JSON body as its verbatim
        text (no key is invented around it), and an empty or 204 body as ``None``.
        """
        resp = await self.request("DELETE", path, key=key, json=json, params=params)
        return decode_body(resp)

    async def paginate(
        self,
        path: str,
        *,
        key: APIKeyConfig | None = None,
        params: dict[str, Any] | None = None,
        page_size: int | None = 200,
    ) -> DrainedItems:
        """Auto-paginate a list endpoint using nextToken cursor.

        The returned list carries the first page's envelope (``envelope``; see
        :func:`page_envelope`).

        ``page_size=None`` sends no ``pageSize`` (for a list whose published spec
        defines no query parameters, such as Site Manager ``/v1/sd-wan-configs``); a
        ``nextToken`` in a response is still followed.

        Two-layer runaway-loop defense:
        1. Stall detection (primary): if the same nextToken is returned twice in a
           row, the API is looping — raises PaginationAbortedError immediately.
        2. Absolute page cap (backstop): if UNIFI_PAGINATE_MAX_PAGES is set and the
           page count reaches it, raises PaginationAbortedError.
        """
        from .shared_shapes._collection_completeness import cursor_page_boundary

        strict_cursor = path in {"/v1/hosts", "/v1/sites"}
        identity_fn = site_record_identity if path == "/v1/sites" else record_identity
        all_items: list[dict[str, Any]] = []
        gathered_identities: set[tuple[str, str | int] | None] = set()
        history = PageHistory(identity_fn=identity_fn)
        req_params = dict(params or {})
        # Site Manager /v1 list endpoints take ``pageSize`` (published spec v1.0.0).
        if page_size is not None:
            req_params.setdefault("pageSize", page_size)
        max_pages = self._settings.paginate_max_pages
        prev_token: str | None = None
        prev_items: list[Any] | None = None
        # Every cursor already requested: a nextToken pointing back to any of them is a
        # cycle (A -> B -> A), not only the consecutive repeat (A -> A).
        seen_tokens: set[str] = set()
        page_count = 0
        envelope: dict[str, Any] | None = None
        array_key: str | None = None
        total_count: int | None = None
        first_oversized = False

        while True:
            data = await self.get(path, key=key, params=req_params)
            page_count += 1
            if envelope is None:
                envelope = page_envelope(data, "data")
                array_key = "data" if isinstance(data, dict) else None

            if isinstance(data, list):  # a bare array is a complete, unpaged list
                all_items.extend(data)
                break
            raw_items = data.get("data") if isinstance(data, dict) else None
            if not isinstance(raw_items, list):
                raise UniFiConnectionError(
                    f"Unexpected response shape from GET {path}: expected an object with a "
                    f"'data' array, got {describe_shape(data)}"
                )
            items = raw_items
            next_token = read_page_token(data, "nextToken", path)

            if next_token and next_token in seen_tokens:
                # Stalled or cycling cursor: keep this page only if it is not a repeat of
                # the last, then stop with what was gathered.
                if items != prev_items:
                    all_items.extend(
                        unique_page_rows(
                            items, all_items, gathered_identities, identity_fn=identity_fn
                        )
                    )
                reason = (
                    "stall detected — nextToken repeated"
                    if next_token == prev_token
                    else "cursor cycle detected — nextToken was already requested"
                )
                raise PaginationAbortedError(
                    path,
                    page_count,
                    reason,
                    items=all_items,
                    envelope=envelope,
                    array_key=array_key,
                    total_count=total_count,
                )
            if strict_cursor:
                page_total(data, path)
            sent_size = req_params.get("pageSize")
            stop = page_stop(
                items,
                data,
                family="cursor",
                history=history,
                seen=gathered_identities,
                page=page_count,
                position=page_count,
                sent=sent_size,
                total=total_count,
                supplied=len(all_items),
                kept=len(all_items),
                first_oversized=first_oversized,
                identity_fn=identity_fn,
            )
            if stop is not None:
                if stop.reason is None and not strict_cursor:
                    break
                raise PaginationAbortedError(
                    path,
                    page_count,
                    stop.reason or "cursor page repeated without terminal proof",
                    items=all_items,
                    envelope=envelope,
                    array_key=array_key,
                    total_count=total_count,
                )
            fresh = unique_page_rows(items, all_items, gathered_identities, identity_fn=identity_fn)
            if strict_cursor:
                total_count, boundary_error = cursor_page_boundary(
                    data,
                    total_count,
                    len(all_items) + len(fresh),
                    len(items),
                    has_next=next_token is not None,
                )
                if boundary_error is not None:
                    if total_count is not None:
                        all_items.extend(fresh)
                    raise PaginationAbortedError(
                        path,
                        page_count,
                        boundary_error,
                        items=all_items,
                        envelope=envelope,
                        array_key=array_key,
                        total_count=total_count,
                    )
            if page_count == 1:
                first_oversized = (
                    isinstance(sent_size, int)
                    and not isinstance(sent_size, bool)
                    and len(items) > sent_size
                )
            if items:
                history.add(items, page_count)
            all_items.extend(fresh)
            if not next_token:
                break

            if max_pages is not None and page_count >= max_pages:
                raise PaginationAbortedError(
                    path,
                    page_count,
                    f"page cap of {max_pages} reached",
                    items=all_items,
                    envelope=envelope,
                    array_key=array_key,
                    total_count=total_count,
                )

            prev_token = next_token
            prev_items = items
            seen_tokens.add(next_token)
            req_params["nextToken"] = next_token

        return DrainedItems(all_items, total_count, envelope, array_key)

    async def paginate_offset(
        self,
        path: str,
        *,
        key: APIKeyConfig | None = None,
        params: dict[str, Any] | None = None,
        page_size: int = 200,
    ) -> DrainedItems:
        """Drain an offset-paginated list; the returned list carries ``total_count``
        (the upstream ``totalCount``, or ``None`` when the API reports none) and the first
        page's ``envelope``.

        The UniFi Network *Integration* proxy endpoints (per-site clients, devices,
        firewall policies, switching resources, DPI catalogues, …) respond with
        ``{data, offset, limit, count, totalCount}``. Termination, in priority order:

        1. ``totalCount`` reported: keep requesting until that many items are gathered,
           advancing ``offset`` by the number of items actually returned (a server that
           clamps ``limit`` below the requested page size still drains completely). An
           empty page before the total is reached raises PaginationAbortedError
           (carrying what was gathered) — never a silent short result.
        2. ``UNIFI_PAGINATE_MAX_PAGES`` (opt-in) backstops everything else.

        A page is final only on affirmative evidence: the declared total is reached, an echoed
        limit or size (`limit`, `meta.limit`, `links` pageSize) is larger than the rows returned,
        the page is empty, or the continuation (`nextToken`, `meta.hasMore`/`nextCursor`,
        `links.next`, `total_page_count`) is absent or terminal. The response shape is never
        evidence: an object envelope with neither a total nor a size echo is drained until an
        empty page exactly like a bare array; a page larger than the sent size is not terminal,
        and a repeated page is an abort unless the repeated page exceeded the sent size and
        nothing shows more records exist (no declared total above the records gathered and no
        continuation that is present and non-terminal), in which case the endpoint is unpaged
        and the drain is complete; otherwise the repeat stays an abort that keeps the records
        gathered once, the upstream total verbatim, and a reason naming the evidence.
        """
        # A local import: tools._pagination imports this module.
        from .shared_shapes._collection_completeness import (
            connected_page_boundary,
            connected_page_envelope,
            distinct_site_ids_error,
            is_connected_client_path,
            is_network_integration_path,
            is_proxy_sites_path,
            offset_page_boundary,
            require_distinct_connected_ids,
        )
        from .shared_shapes._keys import require_unreserved_connected_drain_metadata
        from .shared_shapes._pagination import validate_pagination

        connected_clients = is_connected_client_path(path)
        proxy_sites = is_proxy_sites_path(path)
        integration_offset = is_network_integration_path(path)
        connected_ids: set[str] = set()
        site_ids: set[str] = set()

        # validate_pagination reads None as "not given"; here both values are always used,
        # so a None is checked under its printed form and refused like any non-integer.
        start_offset = (params or {}).get("offset", 0)
        validate_pagination(
            page_size="None" if page_size is None else page_size,
            offset="None" if start_offset is None else start_offset,
        )
        all_items: list[dict[str, Any]] = []
        gathered_identities: set[tuple[str, str | int] | None] = set()
        base = dict(params or {})
        max_pages = self._settings.paginate_max_pages
        offset = base.get("offset", 0)
        # ``totalCount`` is the size of the WHOLE collection: a drain that starts at a
        # nonzero offset is complete once it reaches the end, i.e. after
        # ``totalCount - start`` items, not ``totalCount``.
        start = max(offset, 0)
        limit = page_size
        page_count = 0
        envelope: dict[str, Any] | None = None
        array_key: str | None = None
        history = PageHistory()
        first_oversized = False
        total_count: int | None = None
        more: bool | None = None

        while True:
            req_params = dict(base)
            req_params["offset"] = offset
            req_params["limit"] = limit
            data = await self.get(path, key=key, params=req_params)
            if connected_clients:
                require_unreserved_connected_drain_metadata(data)
            page_count += 1
            if envelope is None:
                envelope = (
                    connected_page_envelope(data)
                    if connected_clients
                    else page_envelope(data, "data")
                )
                array_key = "data" if isinstance(data, dict) else None

            if isinstance(data, list):
                items = data
            else:
                raw_items = data.get("data") if isinstance(data, dict) else None
                if not isinstance(raw_items, list):
                    raise UniFiConnectionError(
                        f"Unexpected response shape from GET {path}: expected an object "
                        f"with a 'data' array, got {describe_shape(data)}"
                    )
                items = raw_items
            # Network reports totalCount; Mobility reports total.
            if connected_clients:
                try:
                    total_count, more = connected_page_boundary(
                        data, total_count, offset, len(items), expected_rows=more is True
                    )
                    require_distinct_connected_ids(items, connected_ids)
                except ValueError as error:
                    raise PaginationAbortedError(
                        path,
                        page_count,
                        str(error),
                        items=all_items,
                        envelope=envelope,
                        array_key=array_key,
                        total_count=total_count,
                    ) from error
            elif integration_offset:
                if proxy_sites:  # a non-object row is a shape error, not a short total
                    object_records(items, f"GET {path}")
                if isinstance(data, dict):
                    page_total(data, path)
                boundary_total, more, boundary_error = offset_page_boundary(
                    data,
                    total_count,
                    offset,
                    len(items),
                    expected_rows=more is True,
                    label="site page" if proxy_sites else "integration page",
                    stable_total=proxy_sites,
                )
                if boundary_error is None and proxy_sites:
                    boundary_error = distinct_site_ids_error(items, site_ids)
                if boundary_error is not None:
                    if not proxy_sites:
                        all_items.extend(unique_page_rows(items, all_items, gathered_identities))
                    raise PaginationAbortedError(
                        path,
                        page_count,
                        boundary_error,
                        items=all_items,
                        envelope=envelope,
                        array_key=array_key,
                        total_count=total_count,
                    )
                total_count = boundary_total
            elif isinstance(data, dict):
                raw_total = page_total(data, path)
                if raw_total is None and data.get("total_element_count") is not None:
                    raw_total = data["total_element_count"]
                    if (
                        not isinstance(raw_total, int)
                        or isinstance(raw_total, bool)
                        or raw_total < 0
                    ):
                        raise wrong_type_error(
                            f"total_element_count of GET {path}",
                            raw_total,
                            "a non-negative integer or null",
                        )
                if raw_total is not None:
                    total_count = raw_total
            stop = page_stop(
                items,
                data,
                family="offset",
                history=history,
                seen=gathered_identities,
                page=page_count,
                position=offset,
                sent=req_params["limit"],
                total=total_count,
                supplied=start + len(all_items),
                kept=len(all_items),
                first_oversized=first_oversized,
            )
            if stop is not None:
                if stop.reason is None and not connected_clients and not proxy_sites:
                    break
                raise PaginationAbortedError(
                    path,
                    page_count,
                    stop.reason
                    or (
                        "connected-client page repeated without terminal proof"
                        if connected_clients
                        else "site page repeated without terminal proof"
                    ),
                    items=all_items,
                    envelope=envelope,
                    array_key=array_key,
                    total_count=total_count,
                )
            if page_count == 1:
                first_oversized = len(items) > req_params["limit"]
            if items:
                history.add(items, offset)
            all_items.extend(unique_page_rows(items, all_items, gathered_identities))

            if total_count is not None:
                if start + len(all_items) >= total_count:
                    break
                if not items:
                    raise PaginationAbortedError(
                        path,
                        page_count,
                        f"upstream reported totalCount {upstream_error_value(total_count)} but "
                        f"returned no more items after {len(all_items)}"
                        + (f" (starting at offset {start})" if start else ""),
                        items=all_items,
                        envelope=envelope,
                        array_key=array_key,
                        total_count=total_count,
                    )
            elif (
                more is False
                or more is None
                and (
                    not items
                    or (
                        isinstance(data, dict)
                        and isinstance(data.get("limit"), int)
                        and not isinstance(data["limit"], bool)
                        and data["limit"] > 0
                        and len(items) < data["limit"]
                    )
                )
            ):
                # An envelope can prove a short terminal page.
                # Feeds without a total or size echo require an empty page;
                # returning more or fewer rows than requested is not terminal evidence.
                break

            if max_pages is not None and page_count >= max_pages:
                raise PaginationAbortedError(
                    path,
                    page_count,
                    f"page cap of {max_pages} reached",
                    items=all_items,
                    envelope=envelope,
                    array_key=array_key,
                    total_count=total_count,
                )

            offset += len(items)

        return DrainedItems(all_items, total_count, envelope, array_key)

    async def paginate_links(
        self,
        path: str,
        array_field: str,
        *,
        key: APIKeyConfig | None = None,
        params: dict[str, Any] | None = None,
        page_size: int = 200,
    ) -> DrainedItems:
        """Auto-paginate a ``links.next`` / page-number list endpoint (the returned list
        carries the first page's envelope).

        The private Protect *recognition* endpoints (face/vehicle groups and their
        detections) are neither cursor- nor offset-paginated. They return a
        ``{<array_field>: [...], "links": {"prev": ..., "next": ...}}`` envelope where
        ``links.next`` is a relative URL carrying ``&page=N`` (or ``null`` on the last
        page). This is a third pagination family, so this is its dedicated drainer:
        the page counter is advanced locally and pages are fetched until ``links.next``
        is null. An empty page with a continuation link is still followed.

        Termination is defensive, in priority order:
        1. ``links.next`` is null — the last page;
        2. ``UNIFI_PAGINATE_MAX_PAGES`` backstops a server that never signals an end —
           reaching it raises PaginationAbortedError (carrying the pages already
           gathered) rather than looping forever or truncating silently.

        Bare-list responses are tolerated: with no ``links`` envelope there is no next
        page, so a single fetch is returned.
        """
        all_items: list[dict[str, Any]] = []
        base = dict(params or {})
        base["pageSize"] = page_size
        max_pages = self._settings.paginate_max_pages
        page = 1
        page_count = 0
        envelope: dict[str, Any] | None = None
        array_key: str | None = None
        history = PageHistory()

        while True:
            req_params = dict(base)
            req_params["page"] = page
            data = await self.get(path, key=key, params=req_params)
            page_count += 1
            if envelope is None:
                envelope = page_envelope(data, array_field)
                array_key = array_field if isinstance(data, dict) else None

            if isinstance(data, list):
                items = data
                has_next = False
            else:
                raw_items = data.get(array_field) if isinstance(data, dict) else None
                if not isinstance(raw_items, list):
                    raise UniFiConnectionError(
                        f"Unexpected response shape from GET {path}: expected an object "
                        f"with a {array_field!r} array, got {describe_shape(data)}"
                    )
                items = raw_items
                has_next = page_has_next_link(data, path)
                # A next link can echo a console clamp; subsequent page numbers
                # must retain that physical size to preserve their record boundary.
                effective = data.get("limit")
                if has_next:
                    sizes = parse_qs(urlsplit(data["links"]["next"]).query).get("pageSize", [])
                    if sizes and sizes[0].isdigit():
                        effective = int(sizes[0])
                if isinstance(effective, int) and not isinstance(effective, bool) and effective > 0:
                    base["pageSize"] = effective
                elif page_count == 1 and items and has_next:
                    base["pageSize"] = len(items)
            if history.repeated(items):
                # A server that ignores ``page`` repeats it, though live fields (a client
                # count, a timestamp) can differ between answers: compare by record
                # identity, as the offset and window drains do, and stop instead of looping.
                raise PaginationAbortedError(
                    path,
                    page_count,
                    "the server returned the same page again (page not honoured)",
                    items=all_items,
                    envelope=envelope,
                    array_key=array_key,
                )
            if items:
                history.add(items, page)
            all_items.extend(items)

            if not has_next:
                break

            if max_pages is not None and page_count >= max_pages:
                raise PaginationAbortedError(
                    path,
                    page_count,
                    f"page cap of {max_pages} reached",
                    items=all_items,
                    envelope=envelope,
                    array_key=array_key,
                )

            page += 1

        return DrainedItems(all_items, None, envelope, array_key)

    async def gather(
        self,
        coros: list[Any],
    ) -> list[Any]:
        """Run coroutines concurrently, at most ``max_concurrency`` at a time.

        The fan-out bound uses a semaphore separate from the per-request one, so the
        HTTP requests made inside the coroutines never wait on a slot held by their
        own outer task (and the request count stays bounded by the request semaphore).
        Do not call ``gather`` from inside a coroutine passed to ``gather``.
        """

        async def _bounded(coro: Any) -> Any:
            try:
                async with self._fanout_semaphore:
                    return await coro
            finally:
                # Cancelled while queued for a slot: close the never-started coroutine
                # (no "coroutine was never awaited" warning).
                if asyncio.iscoroutine(coro) and inspect.getcoroutinestate(coro) == "CORO_CREATED":
                    coro.close()

        # The first failure cancels (and awaits) every sibling: none outlives the call.
        return await gather_or_cancel(*[_bounded(c) for c in coros])

    async def close(self) -> None:
        """Close all HTTP clients (and stop a remote audit sink's worker)."""
        try:
            if self._audit_sink is not None:
                await asyncio.to_thread(close_audit_stream, self._audit_sink)
        finally:
            for client in self._clients.values():
                await client.aclose()
            self._clients.clear()
            await self._credential_cache.aclose()
