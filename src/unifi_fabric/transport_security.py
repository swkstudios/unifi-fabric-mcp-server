"""HTTP transport hardening: startup warnings, Origin checks and token verification.

Everything here applies to the HTTP transports (``streamable-http``, ``sse``) only:

- :func:`startup_warnings` lists the risky-but-allowed postures the server starts with
  (no auth on a non-loopback bind, mTLS ``optional`` without auth, a short bearer token).
  Each warning names the variables and a fix; none refuses.
- :class:`OriginGuardMiddleware` rejects a browser request whose ``Origin`` is not
  allowed (DNS-rebinding and cross-site defence); FastMCP's own guard checks ``Host``.
- :class:`ConstantTimeTokenVerifier` checks ``MCP_BEARER_TOKEN`` with
  :func:`hmac.compare_digest`.
- :class:`StrictJWTVerifier` verifies JWTs directly against the configured JWKS via
  ``joserfc`` and ``httpx2`` with RFC 7517 key filtering, single-pass claims and time
  checks (mandatory ``exp``, strict ``exp <= now`` and ``exp <= nbf``, 60 s leeway for
  ``nbf`` / ``iat``), and a 1 MiB capped, non-redirecting download;
  :class:`ClaimRejectionMiddleware` makes the 401 name the rejected claim.
- :class:`WriteScopeMiddleware` enforces the opt-in ``MCP_OAUTH_WRITE_SCOPE`` on write
  tools.
"""

from __future__ import annotations

import asyncio
import base64
import hmac
import ipaddress
import json
import logging
import math
import time
from collections.abc import AsyncIterator, Callable, Sequence
from contextvars import ContextVar
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit

import fastmcp
import httpx2
from fastmcp.exceptions import NotFoundError, ToolError
from fastmcp.server.auth import (
    AccessToken,
    RemoteAuthProvider,
    StaticTokenVerifier,
    TokenVerifier,
)
from fastmcp.server.http import HostOriginGuardMiddleware
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from joserfc import jwk, jwt
from joserfc.errors import JoseError
from joserfc.jws import JWSRegistry
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.authentication import AuthenticationBackend
from starlette.datastructures import Headers
from starlette.middleware import Middleware as ASGIMiddleware
from starlette.middleware.cors import CORSMiddleware
from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .config import OAUTH_ALGORITHMS

if TYPE_CHECKING:
    from .config import MCPTransportSettings

_logger = logging.getLogger(__name__)

#: Transports with a network surface (``http`` is FastMCP's alias of streamable-http).
HTTP_TRANSPORTS = ("streamable-http", "http", "sse")
#: A bearer token shorter than this draws a startup warning.
MIN_BEARER_TOKEN_LENGTH = 32
#: The command every token warning and doc suggests.
TOKEN_COMMAND = "openssl rand -hex 32"  # noqa: S105 -- a shell command, not a secret
#: Clock-skew allowance for the ``nbf`` and ``iat`` claims, in seconds.
JWT_LEEWAY_SECONDS = 60
#: The largest JWKS document the verifier downloads.
JWKS_MAX_BYTES = 1024 * 1024
#: The variables the Origin refusal names.
ORIGINS_ENV = "MCP_ALLOWED_ORIGINS"
PROTECTION_ENV = "MCP_HOST_ORIGIN_PROTECTION"
WRITE_SCOPE_ENV = "MCP_OAUTH_WRITE_SCOPE"
#: A Content-Length with more significant digits than this is never passed to ``int()``.
MAX_LENGTH_DIGITS = 18


def length_digits(value: str | bytes) -> str | None:
    """A Content-Length value's significant ASCII digits (``"0"`` for zero), or None when
    it is not a plain run of ASCII digits.

    Callers compare the digit count before calling ``int()``: ``int()`` raises ValueError
    past :func:`sys.get_int_max_str_digits` (4300 digits by default), and
    :meth:`str.isdigit` alone also accepts non-ASCII digits such as ``"\u00b2"`` that
    ``int()`` rejects.
    """
    text = value.decode("latin-1") if isinstance(value, bytes) else value
    if not text or not (text.isascii() and text.isdigit()):
        return None
    return text.lstrip("0") or "0"


def is_loopback_host(host: str) -> bool:
    """True for ``localhost`` (and ``*.localhost``) and loopback IP literals."""
    name = host.strip().lower()
    if name.startswith("[") and name.endswith("]"):
        name = name[1:-1]
    if name == "localhost" or name.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


# --- Startup warnings ---------------------------------------------------------------


def startup_warnings(
    s: MCPTransportSettings,
    transport: str,
    host: str,
    port: int,
    *,
    key_mode: str | None = None,
) -> list[str]:
    """The startup WARNING lines for ``s`` (empty for a safe posture). Never a value of a
    secret; every line names the variables involved and a fix."""
    if transport not in HTTP_TRANSPORTS:
        return []
    from .header_credentials import is_header_mode

    header_mode = key_mode == "header" if key_mode is not None else is_header_mode()
    out: list[str] = []
    if s.auth_mode == "none" and not is_loopback_host(host):
        out.append(
            f"WARNING: the {transport} transport listens on FASTMCP_HOST={host} (not loopback) "
            "with MCP_AUTH_MODE=none: anyone who can reach port "
            f"{port} can call every tool, writes included, with the configured UniFi API key. "
            "Fix: set MCP_AUTH_MODE=bearer and MCP_BEARER_TOKEN to a random secret "
            f"(`{TOKEN_COMMAND}`), or MCP_AUTH_MODE=oauth; or bind FASTMCP_HOST=127.0.0.1. "
            "See docs/AUTH-TLS.md."
        )
    if (
        header_mode
        and s.auth_mode == "none"
        and s.tls_mode == "none"
        and not is_loopback_host(host)
    ):
        out.append(
            f"WARNING: UNIFI_KEY_MODE=header is active on {transport} with FASTMCP_HOST={host} "
            "(not loopback), MCP_AUTH_MODE=none and MCP_TLS_MODE=none: caller UniFi API keys "
            "travel in plaintext X-UniFi-Api-Key headers without transport authentication. "
            "Fix: enable TLS (MCP_TLS_MODE=https or a TLS-terminating proxy) and set "
            "MCP_AUTH_MODE=bearer or oauth; or bind FASTMCP_HOST=127.0.0.1. See docs/AUTH-TLS.md."
        )
    if s.tls_mode == "mtls" and s.tls_cert_reqs == "optional" and s.auth_mode == "none":
        out.append(
            "WARNING: MCP_TLS_MODE=mtls with MCP_TLS_CERT_REQS=optional and MCP_AUTH_MODE=none "
            "admits a client that presents no certificate, unauthenticated. Fix: set "
            "MCP_TLS_CERT_REQS=required (or unset it), or set MCP_AUTH_MODE=bearer or oauth. "
            "See docs/AUTH-TLS.md."
        )
    if s.tls_mode == "mtls" and not (
        s.tls_allowed_cns or s.tls_allowed_sans or s.tls_allowed_fingerprints
    ):
        out.append(
            "WARNING: MCP_TLS_MODE=mtls has no client identity allowlist configured: any "
            "certificate signed by MCP_TLS_CA_CERTS is admitted. Fix: set "
            "MCP_TLS_ALLOWED_CNS, MCP_TLS_ALLOWED_SANS, or MCP_TLS_ALLOWED_FINGERPRINTS. "
            "See docs/TLS.md."
        )
    if s.auth_mode == "bearer":
        for env_name, token_value in (
            ("MCP_BEARER_TOKEN", s.bearer_token),
            ("MCP_BEARER_TOKEN_SECONDARY", s.bearer_token_secondary),
        ):
            if token_value and len(token_value) < MIN_BEARER_TOKEN_LENGTH:
                out.append(
                    f"WARNING: {env_name} is shorter than {MIN_BEARER_TOKEN_LENGTH} characters, "
                    f"so it can be guessed. Fix: generate one with `{TOKEN_COMMAND}`, set it as "
                    f"{env_name} and in your clients' Authorization header. See docs/AUTH-TLS.md."
                )
    return out


# --- Origin validation --------------------------------------------------------------


def normalize_origin(origin: str) -> str | None:
    """``scheme://host:port`` (lower case, explicit port) for a valid http(s) origin, or
    None for anything else (``null``, a path, credentials, another scheme)."""
    try:
        parts = urlsplit(origin.strip())
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        return None
    if parts.username is not None or parts.password is not None:
        return None
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    shown = f"[{host}]" if ":" in host else host
    return f"{scheme}://{shown}:{port}"


def origin_allowed(origin: str, allowed: Sequence[str]) -> bool:
    """True when ``origin`` is a loopback http(s) origin or one of ``allowed``
    (already normalized)."""
    normalized = normalize_origin(origin)
    if normalized is None:
        return False
    if is_loopback_host(urlsplit(normalized).hostname or ""):
        return True
    return normalized in allowed


def allowed_origins(s: MCPTransportSettings) -> tuple[str, ...]:
    """The configured origins: ``MCP_OAUTH_BASE_URL``'s origin plus ``MCP_ALLOWED_ORIGINS``
    (loopback origins are always allowed and are not listed)."""
    out: list[str] = []
    for value in [s.oauth_base_url, *s.allowed_origins]:
        if not value:
            continue
        parts = urlsplit(value)
        normalized = normalize_origin(f"{parts.scheme}://{parts.netloc}")
        if normalized is not None and normalized not in out:
            out.append(normalized)
    return tuple(out)


_ORIGIN_REFUSAL = (
    "Forbidden: this request's Origin header is not allowed, so it was refused before "
    "reaching the MCP server (protection against DNS rebinding and cross-site requests). "
    "Allowed: loopback origins, the origin of MCP_OAUTH_BASE_URL, and "
    f"{ORIGINS_ENV}. To allow a browser client, add its origin to {ORIGINS_ENV} "
    "(comma-separated, e.g. https://app.example.com); to turn the check off, set "
    f"{PROTECTION_ENV}=off.\n"
).encode()


#: Browser CORS policy for MCP endpoints (excluding RFC 9728 well-known discovery).
MCP_CORS_ALLOW_METHODS: tuple[str, ...] = ("GET", "POST", "DELETE", "OPTIONS")
MCP_CORS_ALLOW_HEADERS: tuple[str, ...] = (
    "Authorization",
    "Content-Type",
    "Accept",
    "MCP-Protocol-Version",
    "Mcp-Session-Id",
    "Last-Event-ID",
    "X-UniFi-Api-Key",
    "X-UniFi-Write-Policy",
    "X-UniFi-Family-Allow",
    "X-UniFi-Exclude",
)
MCP_CORS_EXPOSE_HEADERS: tuple[str, ...] = ("Mcp-Session-Id", "WWW-Authenticate")


def _is_well_known_protected_resource(path: str) -> bool:
    """True for RFC 9728 protected-resource metadata paths without parent traversal."""
    if path == "/.well-known/oauth-protected-resource":
        return True
    if not path.startswith("/.well-known/oauth-protected-resource/"):
        return False
    return ".." not in path.split("/")


class OriginGuardMiddleware:
    """Refuse (403) an HTTP request whose ``Origin`` is not allowed.

    No ``Origin`` header passes (non-browser clients send none). ``Origin: null`` and
    any malformed or unlisted origin are refused, and the body names the variables.
    ``GET``, ``HEAD`` and ``OPTIONS`` requests to RFC 9728
    ``/.well-known/oauth-protected-resource`` routes are exempted so browser OAuth
    clients can perform discovery from any origin.
    """

    def __init__(self, app: ASGIApp, allowed: Sequence[str] = ()) -> None:
        self.app = app
        self.allowed = tuple(allowed)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            method = str(scope.get("method", "")).upper()
            path = str(scope.get("path", ""))
            if not (
                method in ("GET", "HEAD", "OPTIONS") and _is_well_known_protected_resource(path)
            ):
                origins = Headers(scope=scope).getlist("origin")
                if origins and not all(origin_allowed(o, self.allowed) for o in origins):
                    await send(
                        {
                            "type": "http.response.start",
                            "status": 403,
                            "headers": [
                                (b"content-type", b"text/plain; charset=utf-8"),
                                (b"content-length", str(len(_ORIGIN_REFUSAL)).encode()),
                            ],
                        }
                    )
                    await send({"type": "http.response.body", "body": _ORIGIN_REFUSAL})
                    return
        await self.app(scope, receive, send)


class MCPCORSMiddleware(CORSMiddleware):
    """Browser CORS middleware aligned with :func:`origin_allowed`.

    Passes RFC 9728 ``/.well-known/oauth-protected-resource*`` routes straight through
    to the MCP SDK's own ``allow_origins="*"`` handler so discovery never emits
    duplicate CORS headers or rejects unlisted browser origins.
    """

    def __init__(self, app: ASGIApp, allowed: Sequence[str] = ()) -> None:
        self._allowed_origins = tuple(allowed)
        super().__init__(
            app,
            allow_origins=(),
            allow_methods=MCP_CORS_ALLOW_METHODS,
            allow_headers=MCP_CORS_ALLOW_HEADERS,
            allow_credentials=False,
            expose_headers=MCP_CORS_EXPOSE_HEADERS,
        )

    def is_allowed_origin(self, origin: str) -> bool:
        return origin_allowed(origin, self._allowed_origins)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        if _is_well_known_protected_resource(str(scope.get("path", ""))):
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        origins = headers.getlist("origin")
        if len(origins) > 1:
            if scope.get("method") == "OPTIONS" and "access-control-request-method" in headers:
                response = PlainTextResponse("Disallowed CORS origin", status_code=400)
                await response(scope, receive, send)
                return
            await self.app(scope, receive, send)
            return
        await super().__call__(scope, receive, send)


class HostRefusalHintMiddleware:
    """Delegate every Host decision to FastMCP, adding a hint only to its local 421.

    A downstream response, including a 421, passes through unchanged.
    """

    def __init__(self, app: ASGIApp, /, **options: Any) -> None:
        self.app = app
        self.options = options

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        reached_app = False
        local_refusal = False
        hint = b". Add the server's public host to MCP_ALLOWED_HOSTS."

        async def downstream(scope: Scope, receive: Receive, send: Send) -> None:
            nonlocal reached_app
            reached_app = True
            await self.app(scope, receive, send)

        async def with_hint(message: Message) -> None:
            nonlocal local_refusal
            if message["type"] == "http.response.start":
                local_refusal = not reached_app and message["status"] == 421
                if local_refusal:
                    message = dict(message)
                    message["headers"] = _lengthened(message.get("headers", []), len(hint))
            elif (
                message["type"] == "http.response.body"
                and local_refusal
                and not message.get("more_body", False)
            ):
                message = {**message, "body": message.get("body", b"") + hint}
            await send(message)

        await HostOriginGuardMiddleware(downstream, **self.options)(scope, receive, with_hint)


def _lengthened(headers: Sequence[tuple[bytes, bytes]], extra: int) -> list[tuple[bytes, bytes]]:
    """``headers`` with Content-Length grown by ``extra``. A Content-Length that is not
    plain ASCII digits, or is too long to be a real length, is dropped rather than parsed,
    and the ASGI server then frames the body itself."""
    out: list[tuple[bytes, bytes]] = []
    for key, value in headers:
        if key.lower() == b"content-length":
            digits = length_digits(value)
            if digits is None or len(digits) > MAX_LENGTH_DIGITS:
                continue
            value = str(int(digits) + extra).encode()
        out.append((key, value))
    return out


def install_host_refusal_hint(app: Starlette) -> None:
    """Wrap the upstream guard in place; keep its ordering, options and policy."""
    app.user_middleware = [
        ASGIMiddleware(HostRefusalHintMiddleware, *entry.args, **entry.kwargs)
        if entry.cls is HostOriginGuardMiddleware
        else entry
        for entry in app.user_middleware
    ]


def http_app_options(s: MCPTransportSettings, options: dict[str, Any]) -> dict[str, Any]:
    """FastMCP ``http_app`` options with this server's Host policy applied.

    Unauthenticated loopback servers keep FastMCP's automatic Host defence.
    Authenticated servers (bearer, OAuth, or native mTLS with the client certificate
    required, which includes an unset ``MCP_TLS_CERT_REQS``) accept proxy Host values
    unless an explicit allowlist or strict mode was requested: a browser cannot supply
    the required token or client certificate. Optional mTLS with ``auth_mode=none``
    stays guarded.
    Origin validation remains in :class:`OriginGuardMiddleware`, including for
    authenticated requests. With ``MCP_HOST_ORIGIN_PROTECTION=off`` both are off.
    """
    out = dict(options)
    if not s.host_origin_protection:
        out["host_origin_protection"] = False
        return out
    if (
        out.get("host_origin_protection") is True
        or fastmcp.settings.http_host_origin_protection is True
    ):
        out["host_origin_protection"] = True
    else:
        out["host_origin_protection"] = "auto"
    configured_hosts = out.get("allowed_hosts")
    if configured_hosts is None:
        configured_hosts = fastmcp.settings.http_allowed_hosts
    hosts = [*(configured_hosts or []), *s.allowed_hosts]
    # Unset MCP_TLS_CERT_REQS under mTLS is enforced as CERT_REQUIRED (server.py).
    required_mtls = s.tls_mode == "mtls" and s.tls_cert_reqs in {None, "required"}
    authenticated = s.auth_mode in {"bearer", "oauth"} or required_mtls
    authenticated_auto = authenticated and out["host_origin_protection"] == "auto"
    out["allowed_hosts"] = (
        hosts if hosts or configured_hosts is not None else (["*"] if authenticated_auto else None)
    )
    out["allowed_origins"] = ["*"]
    return out


# --- Bearer token ---------------------------------------------------------------------


class _SingleHeaderBearerAuthBackend(AuthenticationBackend):
    """Wrap MCP's ``BearerAuthBackend`` so multiple ``Authorization`` headers never authenticate."""

    def __init__(self, token_verifier: ConstantTimeTokenVerifier) -> None:
        from mcp.server.auth.middleware.bearer_auth import BearerAuthBackend

        self._inner = BearerAuthBackend(token_verifier)

    async def authenticate(self, conn: Any) -> Any:
        if len(conn.headers.getlist("authorization")) != 1:
            return None
        return await self._inner.authenticate(conn)


class _StaticBearerAuthMiddleware:
    """Return RFC 6750 static-bearer 401 responses without OAuth re-registration text.

    Runs after ``AuthenticationMiddleware`` and ``AuthContextMiddleware`` and before
    route handlers, leaving ``/health`` and ``/.well-known/*`` accessible.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser

        path = str(scope.get("path", ""))
        if (
            isinstance(scope.get("user"), AuthenticatedUser)
            or path == "/health"
            or path.startswith("/.well-known/")
        ):
            await self.app(scope, receive, send)
            return

        auth_headers = Headers(scope=scope).getlist("authorization")
        if not auth_headers or (
            len(auth_headers) == 1 and not auth_headers[0].lower().startswith("bearer ")
        ):
            description = "Authentication required. Provide an Authorization: Bearer header."
            body = json.dumps({"error": "invalid_token", "error_description": description}).encode()
            www_authenticate = "Bearer"
        elif len(auth_headers) > 1:
            description = "Multiple Authorization headers are not allowed."
            body = json.dumps({"error": "invalid_token", "error_description": description}).encode()
            www_authenticate = f'Bearer error="invalid_token", error_description="{description}"'
        else:
            description = "The bearer token is invalid."
            body = json.dumps({"error": "invalid_token", "error_description": description}).encode()
            www_authenticate = f'Bearer error="invalid_token", error_description="{description}"'

        await send(
            {
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                    (b"www-authenticate", www_authenticate.encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


class ConstantTimeTokenVerifier(StaticTokenVerifier):
    """The ``MCP_BEARER_TOKEN`` (and optional ``MCP_BEARER_TOKEN_SECONDARY``) check,
    compared in constant time (:func:`hmac.compare_digest`) rather than by FastMCP's
    dictionary lookup."""

    def __init__(self, tokens: str | Sequence[str]) -> None:
        raw = [tokens] if isinstance(tokens, str) else list(tokens)
        unique: list[str] = []
        for token in raw:
            if token and token not in unique:
                unique.append(token)
        super().__init__(tokens={token: {"client_id": "mcp", "scopes": []} for token in unique})
        self._expected = tuple(token.encode("utf-8", "surrogatepass") for token in unique)

    def get_middleware(self) -> list:
        from mcp.server.auth.middleware.auth_context import AuthContextMiddleware
        from starlette.middleware.authentication import AuthenticationMiddleware

        return [
            ASGIMiddleware(
                AuthenticationMiddleware,
                backend=_SingleHeaderBearerAuthBackend(self),
            ),
            ASGIMiddleware(AuthContextMiddleware),
            ASGIMiddleware(_StaticBearerAuthMiddleware),
        ]

    async def verify_token(self, token: str) -> AccessToken | None:
        offered = token.encode("utf-8", "surrogatepass")
        if not offered or not self._expected:
            return None
        matched = False
        for candidate in self._expected:
            matched |= hmac.compare_digest(offered, candidate)
        if not matched:
            return None
        # Supply a stable static subject claim so FastMCP >=4.2.11 session ownership
        # identifies the shared bearer principal across primary/secondary rotation
        # instead of binding sessions to the raw token SHA-256.
        return AccessToken(
            token=token, client_id="mcp", scopes=[], expires_at=None, claims={"sub": "mcp"}
        )


# --- JWT claims and the JWKS download ---------------------------------------------------

#: Why the current request's JWT was rejected by :class:`StrictJWTVerifier` (None if not).
_claim_rejection: ContextVar[str | None] = ContextVar("unifi_fabric_claim_rejection", default=None)


class _OversizedInt(str):
    """A JSON integer literal longer than Python's int-conversion digit limit
    (:func:`sys.get_int_max_str_digits`, 4300 by default), kept as its text."""


def _parse_json_int(text: str) -> int | _OversizedInt:
    """``json.loads(parse_int=...)``: an integer past the digit limit makes ``int()`` raise
    ValueError, which would fail the whole payload and lose which claim was at fault."""
    try:
        return int(text)
    except ValueError:
        return _OversizedInt(text)


def _numeric_date(claims: dict[str, Any], name: str) -> float | None | str:
    value = claims.get(name)
    if value is None:
        return None
    problem = f"claim '{name}' must be a finite NumericDate (seconds since the epoch)"
    if isinstance(value, _OversizedInt):
        return f"{problem}; it is an integer of {len(value.lstrip('-'))} digits"
    if isinstance(value, bool) or not isinstance(value, int | float):
        return problem
    try:
        number = float(value)
    except (OverflowError, ValueError):
        return problem
    return number if math.isfinite(number) else problem


def jwt_time_claim_problem(claims: dict[str, Any], now: float) -> str | None:
    """What is wrong with a verified token's time claims, naming the claim, or None.

    ``exp`` is required and strictly enforced (``exp <= now`` is rejected per RFC 7519
    §4.1.4); ``nbf`` and ``iat`` may not lie in the future beyond
    :data:`JWT_LEEWAY_SECONDS`, and an impossible validity window (``exp <= nbf``) is
    rejected.
    """
    exp = _numeric_date(claims, "exp")
    if exp is None:
        return "claim 'exp' is required (a token without an expiry never expires)"
    if isinstance(exp, str):
        return exp
    if exp <= now:
        return "claim 'exp' is in the past (the token has expired)"
    nbf = _numeric_date(claims, "nbf")
    if isinstance(nbf, str):
        return nbf
    if nbf is not None:
        if nbf > now + JWT_LEEWAY_SECONDS:
            return (
                f"claim 'nbf' is more than {JWT_LEEWAY_SECONDS} s in the future "
                "(the token is not valid yet; check the clocks of this server and the identity "
                "provider)"
            )
        if exp <= nbf:
            return "claim 'exp' must be greater than claim 'nbf' (impossible validity window)"
    iat = _numeric_date(claims, "iat")
    if isinstance(iat, str):
        return iat
    if iat is not None and iat > now + JWT_LEEWAY_SECONDS:
        return (
            f"claim 'iat' is more than {JWT_LEEWAY_SECONDS} s in the future "
            "(the token is issued in the future; check the clocks of this server and the identity "
            "provider)"
        )
    return None


class _CappedStream(httpx2.AsyncByteStream):
    """A decoded response body that fails before buffering more than the cap."""

    def __init__(self, inner: httpx2.Response) -> None:
        self._inner = inner

    async def __aiter__(self) -> AsyncIterator[bytes]:
        total = 0
        async for chunk in self._inner.aiter_bytes():
            total += len(chunk)
            if total > JWKS_MAX_BYTES:
                raise httpx2.ReadError(
                    f"JWKS response from MCP_OAUTH_JWKS_URI exceeds {JWKS_MAX_BYTES} bytes"
                )
            yield chunk

    async def aclose(self) -> None:
        await self._inner.aclose()


class _CappedTransport(httpx2.AsyncBaseTransport):
    """Wraps the default transport so no JWKS body larger than the cap is read."""

    def __init__(self, inner: httpx2.AsyncBaseTransport | None = None) -> None:
        self._inner = inner if inner is not None else httpx2.AsyncHTTPTransport()

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        response = await self._inner.handle_async_request(request)
        digits = length_digits(response.headers.get("content-length", ""))
        # Content-Length describes wire bytes, not decoded bytes. Only an
        # unencoded response can be rejected from that declaration alone. The digit
        # count is compared first, so a 5000-digit declaration never reaches int().
        if (
            not response.headers.get("content-encoding")
            and digits is not None
            and (len(digits) > len(str(JWKS_MAX_BYTES)) or int(digits) > JWKS_MAX_BYTES)
        ):
            await response.aclose()
            shown = (
                f"{digits} bytes"
                if len(digits) <= MAX_LENGTH_DIGITS
                else f"a {len(digits)}-digit length"
            )
            raise httpx2.ReadError(
                f"JWKS response from MCP_OAUTH_JWKS_URI declares {shown}, over the "
                f"{JWKS_MAX_BYTES}-byte cap"
            )
        # Decode in the original response's streaming iterator, then cap each decoded
        # chunk BEFORE the client's aread()/JSON parser buffers it. httpx2's decoders
        # yield bounded output chunks even for highly compressed input. Remove encoding
        # and wire length so the outer response does not decode this body a second time.
        headers = response.headers.copy()
        headers.pop("content-encoding", None)
        headers.pop("content-length", None)
        return httpx2.Response(
            status_code=response.status_code,
            headers=headers,
            stream=_CappedStream(response),
            extensions=response.extensions,
        )

    async def aclose(self) -> None:
        await self._inner.aclose()


def capped_jwks_client(inner: httpx2.AsyncBaseTransport | None = None) -> httpx2.AsyncClient:
    """Await JWKS completion or cancellation while preserving the 1 MiB byte cap.

    ``inner`` replaces the network transport (tests). Redirects are disabled
    (``follow_redirects=False``), and no elapsed-time deadline is set: a download that
    never answers is left waiting, while :class:`StrictJWTVerifier` bounds both open
    downloads (:data:`JWKS_MAX_PENDING_DOWNLOADS`) and waiting callers
    (:data:`JWKS_MAX_WAITERS`).
    """
    return httpx2.AsyncClient(
        timeout=None,  # noqa: S113 -- retain byte safety, not an elapsed-time cap
        follow_redirects=False,
        transport=_CappedTransport(inner),
    )


#: How many JWKS downloads may be waiting on the identity provider at once. A download
#: has no elapsed-time deadline, so one that is accepted and never answered stays open; a
#: later refresh (at most one per ``jwks_refresh_interval``, and only when a caller needs
#: one) starts another download beside it rather than waiting behind it. Past this many,
#: starting a new download closes the oldest, so a long stall holds a fixed number of
#: connections. The first download to finish answers every waiting caller and closes the
#: rest.
JWKS_MAX_PENDING_DOWNLOADS = 4

#: Maximum callers allowed to wait concurrently on an in-flight JWKS refresh round.
#: Additional callers fail fast (401) while the identity provider is stalled so a hang
#: cannot exhaust tasks or file descriptors.
JWKS_MAX_WAITERS = 64

#: Known non-access-token JWT ``typ`` values (normalized lowercase without an optional
#: ``application/`` prefix) rejected by default per RFC 9068 / RFC 8417 / OIDC Back-Channel.
_REJECTED_TOKEN_TYPES = frozenset({"secevent+jwt", "logout+jwt", "id_token", "id+jwt"})


class _JWKSRound:
    """The callers waiting for the next JWKS download to finish, and its outcome."""

    __slots__ = ("document", "error", "settled", "waiters")

    def __init__(self) -> None:
        self.settled = asyncio.Event()
        self.document: dict[str, Any] | None = None
        self.error: Exception | None = None
        self.waiters: int = 0


#: What parsing an untrusted token can raise on hostile input: a missing segment
#: (IndexError); malformed base64 or JSON, including invalid UTF-8 and non-ASCII base64
#: text (ValueError, which covers binascii.Error and UnicodeError); and nesting deeper than
#: the interpreter's recursion limit (RecursionError: json's scanner raises it for 10000
#: nested ``[``). Each is the standard 401 invalid-token answer, never a 500. MemoryError
#: is deliberately not caught: the token is bounded by the HTTP server's header-size
#: limit, and an out-of-memory process is not a verdict about a token.
UNTRUSTED_TOKEN_ERRORS: tuple[type[Exception], ...] = (IndexError, ValueError, RecursionError)


def _key_type_for_algorithm(algorithm: str) -> Literal["RSA", "EC", "OKP"]:
    if algorithm.startswith(("RS", "PS")):
        return "RSA"
    if algorithm.startswith("ES"):
        return "EC"
    if algorithm in {"EdDSA", "Ed25519", "Ed448"}:
        return "OKP"
    raise ValueError(f"Unsupported asymmetric JWT algorithm: {algorithm!r}")


def _decode_jwt_segment(segment: str, *, parse_int: Callable[[str], Any] | None = None) -> Any:
    raw_ascii = segment.encode("ascii")
    decoded = base64.urlsafe_b64decode(raw_ascii + b"=" * (-len(raw_ascii) % 4))
    text = decoded.decode("utf-8")
    return json.loads(text, parse_int=parse_int) if parse_int is not None else json.loads(text)


def _parse_scope_claim(raw: object) -> list[str] | None:
    """Parse a ``scope`` or ``scp`` claim value; return None if malformed."""
    if raw is None:
        return []
    if isinstance(raw, str):
        return raw.split()
    if isinstance(raw, list):
        if not all(isinstance(item, str) for item in raw):
            return None
        out: list[str] = []
        for item in raw:
            out.extend(item.split())
        return out
    return None


def _extract_scopes(claims: dict[str, Any]) -> list[str] | None:
    """Extract OAuth scopes from ``scope`` with fallback to ``scp``.

    When ``scope`` is absent, None, empty/whitespace-only, or an empty list, fall through
    to ``scp`` (Entra ID / Okta / Cognito). Returns None if a present scope claim carries
    non-string values so callers reject the token safely instead of raising 500.
    """
    if "scope" in claims and claims["scope"] is not None:
        parsed = _parse_scope_claim(claims["scope"])
        if parsed is None:
            return None
        if parsed:
            return parsed
    if "scp" in claims and claims["scp"] is not None:
        return _parse_scope_claim(claims["scp"])
    return []


def _normalize_required_scopes(scopes: str | Sequence[str] | None) -> list[str] | None:
    if scopes is None:
        return None
    if isinstance(scopes, str):
        return scopes.split()
    return [str(s) for s in scopes if str(s)]


def _header_problem(header: Any, *, algorithm: str, require_at_jwt_typ: bool) -> str | None:
    """Validate the untrusted JWT protected header before key lookup/signature verify."""
    if not isinstance(header, dict):
        return "JWT header must be a JSON object"
    if header.get("alg") != algorithm:
        return f"JWT alg {header.get('alg')!r} does not match configured {algorithm!r}"
    if "crit" in header:
        return "JWT carries unsupported critical header extension(s)"
    if header.get("b64") is False:
        return "JWT unencoded payload (b64=false) is not allowed"
    typ = header.get("typ")
    if typ is not None:
        if not isinstance(typ, str):
            return "JWT typ header must be a string"
        norm_typ = typ.strip().lower()
        if norm_typ.startswith("application/"):
            norm_typ = norm_typ[len("application/") :]
        if norm_typ in _REJECTED_TOKEN_TYPES:
            return f"JWT typ {typ!r} is not an access token"
        if require_at_jwt_typ and norm_typ != "at+jwt":
            return f"JWT typ {typ!r} does not match required RFC 9068 at+jwt"
    elif require_at_jwt_typ:
        return "JWT typ header is required (at+jwt)"
    kid = header.get("kid")
    if kid is not None and not isinstance(kid, str):
        return "JWT kid header must be a string"
    return None


class StrictJWTVerifier(TokenVerifier):
    """Self-contained OAuth 2.0 JWT verifier built on public :class:`TokenVerifier`,
    ``joserfc``, and ``httpx2``.

    Enforces:

    - Pinned asymmetric algorithm (no symmetric ``HS*`` or ``none``).
    - Exclusively operator-configured JWKS key resolution (embedded ``jku``/``x5u``/``jwk``
      headers are ignored) with RFC 7517 filtering (``kty``, ``use="sig"``,
      ``key_ops`` containing ``"verify"``, and ``alg`` matching the configured algorithm).
    - Rejection of unknown ``crit`` headers and known non-access-token ``typ`` values
      (``secevent+jwt``, ``logout+jwt``, ``id_token``, ``id+jwt``), with optional strict
      RFC 9068 ``at+jwt`` enforcement.
    - Single-pass signature and claims verification (``iss``, ``aud``, ``scope``/``scp``,
      required ``exp``, strict ``exp <= now``, ``exp <= nbf``, and consistent 60 s leeway
      for ``nbf`` and ``iat``).
    - Bounded single-flight JWKS refresh (:data:`JWKS_MAX_PENDING_DOWNLOADS` and
      :data:`JWKS_MAX_WAITERS`) over a 1 MiB capped, non-redirecting client.
    """

    def __init__(
        self,
        *,
        jwks_uri: str,
        issuer: str | list[str] | None = None,
        audience: str | list[str] | None = None,
        algorithm: str = "RS256",
        required_scopes: str | Sequence[str] | None = None,
        base_url: AnyHttpUrl | str | None = None,
        http_client: httpx2.AsyncClient | None = None,
        jwks_refresh_interval: float = 30.0,
        jwks_cache_ttl: float = 3600.0,
        jwks_max_waiters: int = JWKS_MAX_WAITERS,
        require_at_jwt_typ: bool = False,
        mtls_enabled: bool = False,
        require_mtls_binding: bool = False,
    ) -> None:
        if not jwks_uri or not isinstance(jwks_uri, str):
            raise ValueError("jwks_uri must be a non-empty URL string")
        algo = algorithm or "RS256"
        if algo not in OAUTH_ALGORITHMS:
            raise ValueError(
                f"Unsupported algorithm: {algo!r}. Expected one of {', '.join(OAUTH_ALGORITHMS)}."
            )
        if not math.isfinite(jwks_refresh_interval) or jwks_refresh_interval < 0:
            raise ValueError("jwks_refresh_interval must be finite and non-negative")
        if not math.isfinite(jwks_cache_ttl) or jwks_cache_ttl < 0:
            raise ValueError("jwks_cache_ttl must be finite and non-negative")
        if not isinstance(jwks_max_waiters, int) or jwks_max_waiters < 1:
            raise ValueError("jwks_max_waiters must be a positive integer")

        super().__init__(
            base_url=base_url,
            required_scopes=_normalize_required_scopes(required_scopes),
        )
        self.jwks_uri = jwks_uri
        self.issuer = issuer
        self.audience = audience
        self.algorithm = algo
        self.require_at_jwt_typ = require_at_jwt_typ
        self.mtls_enabled = mtls_enabled
        self.require_mtls_binding = require_mtls_binding
        self._http_client = http_client if http_client is not None else capped_jwks_client()
        self._jwks_refresh_interval = jwks_refresh_interval
        self._jwks_cache_ttl = jwks_cache_ttl
        self._jwks_max_waiters = jwks_max_waiters
        self._jwks_cache_by_kid: dict[str, Any] = {}
        self._jwks_cache_all: list[Any] = []
        self._jwks_cache_time: float | None = None
        self._jwks_last_refresh_attempt: float | None = None
        self._jwks_round = _JWKSRound()
        self._jwks_downloads: list[asyncio.Task[None]] = []

    @property
    def http_client(self) -> httpx2.AsyncClient:
        """The capped, non-redirecting ``httpx2.AsyncClient`` used for JWKS fetches."""
        return self._http_client

    async def aclose(self) -> None:
        """Cancel any in-flight JWKS downloads and close the verifier's HTTP client."""
        pending = list(self._jwks_downloads)
        self._jwks_downloads.clear()
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        await self._http_client.aclose()

    def _validate_issuer(self, iss: Any) -> bool:
        if not self.issuer:
            return True
        if not isinstance(iss, str):
            return False
        if isinstance(self.issuer, list):
            return iss in self.issuer
        return iss == self.issuer

    def _validate_audience(self, aud: Any) -> bool:
        if not self.audience:
            return True
        expected = self.audience if isinstance(self.audience, list) else [self.audience]
        if isinstance(aud, str):
            return aud in expected
        if isinstance(aud, list):
            return any(isinstance(item, str) and item in expected for item in aud)
        return False

    def _parse_jwks(self, document: dict[str, Any]) -> tuple[dict[str, Any], list[Any]]:
        raw_keys = document.get("keys")
        if not isinstance(raw_keys, list):
            raise ValueError("JWKS document must contain a 'keys' list")
        expected_kty = _key_type_for_algorithm(self.algorithm)
        keys_by_kid: dict[str, Any] = {}
        keys_all: list[Any] = []
        for entry in raw_keys:
            if not isinstance(entry, dict):
                _logger.debug("Skipping non-object JWKS entry")
                continue
            if entry.get("kty") != expected_kty:
                continue
            use = entry.get("use")
            if use is not None and use != "sig":
                _logger.debug("Skipping JWKS key with use=%r (expected 'sig')", use)
                continue
            key_ops = entry.get("key_ops")
            if key_ops is not None:
                if not isinstance(key_ops, list) or "verify" not in key_ops:
                    _logger.debug("Skipping JWKS key without 'verify' in key_ops")
                    continue
            key_alg = entry.get("alg")
            if key_alg is not None and key_alg != self.algorithm:
                _logger.debug(
                    "Skipping JWKS key with alg=%r (expected %r)", key_alg, self.algorithm
                )
                continue
            try:
                imported = jwk.import_key(entry, expected_kty)
            except (JoseError, TypeError, KeyError, ValueError) as exc:
                _logger.debug("Skipping unusable JWKS key: %s", exc)
                continue
            keys_all.append(imported)
            kid = entry.get("kid")
            if isinstance(kid, str) and kid:
                keys_by_kid[kid] = imported
        return keys_by_kid, keys_all

    async def _fetch_jwks(self) -> dict[str, Any]:
        """Fetch and decode the raw JWKS JSON document from ``self.jwks_uri``."""
        response = await self._http_client.get(self.jwks_uri)
        if response.status_code != 200:
            from .client import upstream_error_value

            raise ValueError(
                f"JWKS endpoint returned HTTP {upstream_error_value(response.status_code)}"
            )
        document = response.json()
        if not isinstance(document, dict):
            raise ValueError("JWKS document must be a JSON object")
        return document

    def _start_jwks_download(self) -> None:
        if len(self._jwks_downloads) >= JWKS_MAX_PENDING_DOWNLOADS:
            self._jwks_downloads.pop(0).cancel()
        task = asyncio.create_task(self._download_jwks(), name="unifi-fabric-jwks-download")
        self._jwks_downloads.append(task)
        # A task cancelled before it starts never runs its body, so it cannot remove
        # itself. Whoever cancels a download here takes it out of the list at once; this
        # covers a cancellation from outside (shutdown).
        task.add_done_callback(self._forget_jwks_download)

    def _forget_jwks_download(self, task: asyncio.Task[None]) -> None:
        if task in self._jwks_downloads:
            self._jwks_downloads.remove(task)

    async def _download_jwks(self) -> None:
        """One download; its outcome answers every caller waiting on the current round.

        Cancelled (to make room for a newer download, or at shutdown), it settles
        nothing: its callers keep waiting for the next download to finish.
        """
        me = asyncio.current_task()
        outcome = _JWKSRound()
        cancelled = False
        try:
            try:
                document = await self._fetch_jwks()
                keys_by_kid, keys_all = self._parse_jwks(document)
            except asyncio.CancelledError:
                cancelled = True
                raise
            except Exception as exc:
                outcome.error = exc
            else:
                # Take the siblings out of the in-flight list before cancelling them: one
                # not yet started never runs its finally, and left in the list it would
                # make a caller refused inside the refresh interval wait for a download
                # that is not running.
                siblings = [other for other in self._jwks_downloads if other is not me]
                self._jwks_downloads[:] = [task for task in self._jwks_downloads if task is me]
                for other in siblings:
                    other.cancel()
                self._jwks_cache_by_kid = keys_by_kid
                self._jwks_cache_all = keys_all
                self._jwks_cache_time = time.monotonic()
                outcome.document = document
        finally:
            if me in self._jwks_downloads:
                self._jwks_downloads.remove(me)
            if not cancelled:
                waiting, self._jwks_round = self._jwks_round, _JWKSRound()
                waiting.document, waiting.error = outcome.document, outcome.error
                waiting.settled.set()

    def _lookup_cached_key(self, kid: str | None) -> Any | None:
        if self._jwks_cache_time is None:
            return None
        age = time.monotonic() - self._jwks_cache_time
        if age >= self._jwks_cache_ttl:
            return None
        if kid is not None:
            return self._jwks_cache_by_kid.get(kid)
        return self._jwks_cache_all[0] if len(self._jwks_cache_all) == 1 else None

    def _select_key_from_cache(self, kid: str | None) -> Any:
        if kid is not None:
            if kid in self._jwks_cache_by_kid:
                return self._jwks_cache_by_kid[kid]
            raise ValueError(f"Key ID {kid!r} not found in JWKS")
        if len(self._jwks_cache_all) == 1:
            return self._jwks_cache_all[0]
        if len(self._jwks_cache_all) > 1:
            raise ValueError("Multiple keys in JWKS but no key ID (kid) in token")
        raise ValueError("No usable keys found in JWKS")

    async def _get_jwks_key(self, kid: str | None) -> Any:
        cached = self._lookup_cached_key(kid)
        if cached is not None:
            return cached

        now = time.monotonic()
        can_refresh = (
            self._jwks_last_refresh_attempt is None
            or now - self._jwks_last_refresh_attempt >= self._jwks_refresh_interval
        )
        if not can_refresh and not self._jwks_downloads:
            raise ValueError("No matching fresh JWKS key; refresh available shortly")

        if can_refresh:
            self._jwks_last_refresh_attempt = now
            self._start_jwks_download()

        waiting = self._jwks_round
        if waiting.waiters >= self._jwks_max_waiters:
            _logger.warning(
                "JWKS refresh saturated (%d waiting callers); failing fast", waiting.waiters
            )
            raise ValueError("JWKS refresh queue saturated")

        waiting.waiters += 1
        try:
            await waiting.settled.wait()
        finally:
            waiting.waiters -= 1

        if waiting.error is not None:
            raise waiting.error
        return self._select_key_from_cache(kid)

    def _decode_signed_jwt(self, token: str, key: Any) -> dict[str, Any]:
        decoded = jwt.decode(
            token,
            key,
            algorithms=[self.algorithm],
            registry=JWSRegistry(algorithms=[self.algorithm], strict_check_header=False),
        )
        if not isinstance(decoded.claims, dict):
            raise ValueError("JWT payload must be a JSON object")
        return decoded.claims

    async def verify_token(self, token: str) -> AccessToken | None:
        _claim_rejection.set(None)
        if not isinstance(token, str) or not token:
            return None
        parts = token.split(".")
        if len(parts) != 3:
            _logger.debug("Bearer token rejected: expected 3 compact JWS segments")
            return None

        # Decode untrusted header and payload safely. Preflight payload ONLY checks
        # numeric syntax/range so oversized or non-finite NumericDates yield a
        # claim-specific 401 before joserfc's JSON parser rejects them; it never admits.
        try:
            header = _decode_jwt_segment(parts[0])
            raw_claims = _decode_jwt_segment(parts[1], parse_int=_parse_json_int)
        except (RecursionError, IndexError):
            _logger.warning("Bearer token rejected: a token segment could not be parsed")
            return None
        except ValueError:
            _logger.debug("Bearer token rejected: a token segment could not be parsed")
            return None

        if isinstance(raw_claims, dict):
            for name in ("exp", "nbf", "iat"):
                value = _numeric_date(raw_claims, name)
                if isinstance(value, str):
                    _claim_rejection.set(value)
                    return None

        header_err = _header_problem(
            header,
            algorithm=self.algorithm,
            require_at_jwt_typ=self.require_at_jwt_typ,
        )
        if header_err is not None:
            _logger.debug("Bearer token rejected: %s", header_err)
            return None

        kid = header.get("kid")
        try:
            key = await self._get_jwks_key(kid)
        except (ValueError, JoseError, httpx2.HTTPError) as exc:
            _logger.debug("Bearer token rejected during JWKS lookup: %s", exc)
            return None

        try:
            claims = self._decode_signed_jwt(token, key)
        except (RecursionError, IndexError):
            _logger.warning("Bearer token rejected: a token segment could not be parsed")
            return None
        except (JoseError, ValueError, TypeError):
            _logger.debug("Bearer token rejected: JWT signature or payload invalid")
            return None

        raw_client_id = (
            claims.get("client_id") or claims.get("azp") or claims.get("sub") or "unknown"
        )
        client_id = str(raw_client_id)

        if not self._validate_issuer(claims.get("iss")):
            _logger.warning("Bearer token rejected for client %s: issuer mismatch", client_id)
            return None

        if not self._validate_audience(claims.get("aud")):
            _logger.warning("Bearer token rejected for client %s: audience mismatch", client_id)
            return None

        scopes = _extract_scopes(claims)
        if scopes is None:
            _logger.warning("Bearer token rejected for client %s: malformed scope claim", client_id)
            return None

        if self.required_scopes and not set(self.required_scopes).issubset(scopes):
            _logger.warning(
                "Bearer token rejected for client %s: missing required scopes", client_id
            )
            return None

        problem = jwt_time_claim_problem(claims, time.time())
        if problem is not None:
            _logger.warning("Bearer token rejected for client %s: %s", client_id, problem)
            _claim_rejection.set(problem)
            return None

        binding_problem = self._check_mtls_binding(claims)
        if binding_problem is not None:
            _logger.warning("Bearer token rejected for client %s: %s", client_id, binding_problem)
            _claim_rejection.set(binding_problem)
            return None

        exp = _numeric_date(claims, "exp")
        if not isinstance(exp, float):
            return None
        raw_sub = claims.get("sub")
        return AccessToken(
            token=token,
            client_id=client_id,
            scopes=scopes,
            expires_at=int(exp),
            subject=raw_sub if isinstance(raw_sub, str) else None,
            claims=claims,
        )

    def _check_mtls_binding(self, claims: dict[str, Any]) -> str | None:
        """Enforce RFC 8705 cnf.x5t#S256 certificate-bound access tokens."""
        from .tls import current_peer_cert

        peer = current_peer_cert()
        if "cnf" in claims:
            cnf = claims["cnf"]
            if not isinstance(cnf, dict):
                return "cnf claim must be a JSON object"
            if "x5t#S256" in cnf:
                expected = cnf["x5t#S256"]
                if not isinstance(expected, str) or not expected:
                    return "cnf.x5t#S256 claim must be a non-empty string"
                if peer is None:
                    return (
                        "token requires mTLS certificate binding (cnf.x5t#S256) "
                        "but no verified client certificate was presented"
                    )
                if not hmac.compare_digest(
                    expected.encode("utf-8", "surrogatepass"),
                    peer.thumbprint_s256.encode("ascii"),
                ):
                    return (
                        "token cnf.x5t#S256 thumbprint does not match the presented "
                        "client certificate"
                    )
                return None

        if self.require_mtls_binding:
            if peer is None:
                return (
                    "mTLS certificate-bound token required (MCP_OAUTH_REQUIRE_MTLS_BINDING) "
                    "but no verified client certificate was presented"
                )
            return (
                "token is missing required RFC 8705 cnf.x5t#S256 certificate binding "
                "(MCP_OAUTH_REQUIRE_MTLS_BINDING)"
            )
        return None

    async def load_access_token(self, token: str) -> AccessToken | None:
        """Alias of :meth:`verify_token` kept for direct callers and tests."""
        return await self.verify_token(token)


#: Default cap when buffering a POST body for write-scope step-up inspection (4 MiB,
#: matching the MCP SDK default ``max_request_body_size``).
DEFAULT_STEP_UP_MAX_BODY_BYTES = 4 * 1024 * 1024


def _quote_rfc6750(value: str) -> str:
    """Escape a parameter value for an RFC 6750 ``WWW-Authenticate`` quoted-string."""
    sanitized = value.replace("\r", " ").replace("\n", " ")
    return sanitized.replace("\\", "\\\\").replace('"', '\\"')


class ClaimRejectionMiddleware:
    """Answer a request whose JWT failed :class:`StrictJWTVerifier`'s claim check with a
    401 naming the claim (FastMCP's own 401 says only that the token is invalid)."""

    def __init__(self, app: ASGIApp, provider: StrictRemoteAuthProvider) -> None:
        self.app = app
        self.provider = provider

    def _challenge(self, description: str) -> str:
        from mcp.server.auth.routes import build_resource_metadata_url

        parts = [
            'error="invalid_token"',
            f'error_description="{_quote_rfc6750(description)}"',
        ]
        scopes = list(self.provider.challenge_scopes or self.provider.required_scopes or [])
        if scopes:
            parts.append(f'scope="{_quote_rfc6750(" ".join(scopes))}"')
        resource = self.provider.resource_url()
        if resource is not None:
            meta_url = str(build_resource_metadata_url(resource))
            parts.append(f'resource_metadata="{_quote_rfc6750(meta_url)}"')
        return "Bearer " + ", ".join(parts)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        problem = _claim_rejection.get()
        _claim_rejection.set(None)
        from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser

        user = scope.get("user")
        path = str(scope.get("path", ""))
        method = str(scope.get("method", "")).upper()
        if (
            problem is None
            or isinstance(user, AuthenticatedUser)
            or path.startswith("/.well-known/")
            or path == "/health"
            or method == "OPTIONS"
        ):
            await self.app(scope, receive, send)
            return
        description = f"The bearer token was rejected: {problem}."
        body = json.dumps({"error": "invalid_token", "error_description": description}).encode()
        await send(
            {
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                    (b"www-authenticate", self._challenge(description).encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


class StrictRemoteAuthProvider(RemoteAuthProvider):
    """:class:`RemoteAuthProvider` whose middleware adds :class:`ClaimRejectionMiddleware`
    and whose discovery routes publish both path-aware and bare RFC 9728 endpoints."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.mcp_path: str | None = None

    def set_mcp_path(self, mcp_path: str | None) -> None:
        super().set_mcp_path(mcp_path)
        self.mcp_path = mcp_path

    def resource_url(self) -> AnyHttpUrl | None:
        if not self.mcp_path:
            return None
        base = self.resource_base_url or self.base_url
        if base is None:
            return None
        return AnyHttpUrl(f"{str(base).rstrip('/')}/{self.mcp_path.lstrip('/')}")

    def get_challenge_scopes(self, required_scopes: list[str] | None = None) -> list[str]:
        if required_scopes is None:
            if self._challenge_scopes is not None:
                return list(self._challenge_scopes)
            return list(self.required_scopes)
        return list(required_scopes)

    def get_routes(self, mcp_path: str | None = None) -> list[Any]:
        from starlette.routing import Route

        routes = super().get_routes(mcp_path=mcp_path)
        bare_path = "/.well-known/oauth-protected-resource"
        if routes and not any(isinstance(r, Route) and r.path == bare_path for r in routes):
            primary = next((r for r in routes if isinstance(r, Route)), None)
            if primary is not None:
                routes.append(
                    Route(
                        bare_path,
                        endpoint=primary.endpoint,
                        methods=["GET", "OPTIONS"],
                    )
                )
        return routes

    def get_middleware(self) -> list:
        return [*super().get_middleware(), ASGIMiddleware(ClaimRejectionMiddleware, provider=self)]


# --- Opt-in write scope -----------------------------------------------------------------


async def _classify_write_tool_call(server: Any, raw_name: str, raw_args: Any) -> tuple[bool, str]:
    """Resolve discovery dispatchers and return ``(is_write, target_name)``."""
    from .read_only_tools import dispatch_target, is_write_tool_call

    target_name, target_args = dispatch_target(raw_name, raw_args)
    try:
        tool = await server.get_tool(target_name)
    except NotFoundError:
        tool = None
    if tool is None and target_name != raw_name:
        try:
            tool = await server.get_tool(raw_name)
        except NotFoundError:
            tool = None
    if tool is not None:
        return is_write_tool_call(tool, target_name, target_args), target_name
    if target_name == "fabric_connector_get":
        return is_write_tool_call(None, target_name, target_args), target_name
    return False, target_name


class WriteScopeStepUpMiddleware:
    """HTTP 403 ``insufficient_scope`` step-up for ``POST`` JSON-RPC write tool calls.

    Installed strictly inside ``RequireAuthMiddleware`` on protected MCP endpoints so
    unauthenticated requests still receive 401 and missing admission scopes still receive
    403 with admission scopes first.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        server: Any,
        write_scope: Callable[[], str],
        required_scopes: Sequence[str] = (),
        resource_metadata_url: AnyHttpUrl | str | None = None,
        audit: Callable[[str, str], None] | None = None,
        max_body_bytes: int = DEFAULT_STEP_UP_MAX_BODY_BYTES,
    ) -> None:
        self.app = app
        self._server = server
        self._write_scope = write_scope
        self._required_scopes = tuple(required_scopes)
        self._resource_metadata_url = (
            str(resource_metadata_url) if resource_metadata_url is not None else None
        )
        self._audit = audit
        self._max_body_bytes = max_body_bytes

    def _challenge(self, description: str, write_scope: str) -> str:
        step_up_scopes = list(dict.fromkeys([*self._required_scopes, write_scope]))
        parts = [
            'error="insufficient_scope"',
            f'error_description="{_quote_rfc6750(description)}"',
            f'scope="{_quote_rfc6750(" ".join(step_up_scopes))}"',
        ]
        if self._resource_metadata_url:
            parts.append(f'resource_metadata="{_quote_rfc6750(self._resource_metadata_url)}"')
        return "Bearer " + ", ".join(parts)

    def _record_refusal(self, user: Any, target_name: str) -> None:
        if self._audit is None:
            return
        from mcp.server.auth.middleware.auth_context import auth_context_var

        from .audit import audit_call

        with audit_call(target_name):
            if auth_context_var.get() is None:
                token = auth_context_var.set(user)
                try:
                    self._audit(target_name, WRITE_SCOPE_ENV)
                finally:
                    auth_context_var.reset(token)
            else:
                self._audit(target_name, WRITE_SCOPE_ENV)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or str(scope.get("method", "")).upper() != "POST":
            await self.app(scope, receive, send)
            return
        wscope = self._write_scope()
        if not wscope:
            await self.app(scope, receive, send)
            return
        from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser

        user = scope.get("user")
        if not isinstance(user, AuthenticatedUser):
            await self.app(scope, receive, send)
            return
        if wscope in user.access_token.scopes:
            await self.app(scope, receive, send)
            return

        chunks: list[Message] = []
        body_parts: list[bytes] = []
        total = 0
        exceeded = False
        while True:
            message = await receive()
            chunks.append(message)
            if message.get("type") != "http.request":
                break
            chunk = message.get("body", b"")
            if chunk:
                total += len(chunk)
                if total > self._max_body_bytes:
                    exceeded = True
                    break
                body_parts.append(chunk)
            if not message.get("more_body", False):
                break

        if not exceeded and body_parts:
            try:
                payload = json.loads(b"".join(body_parts).decode("utf-8"))
            except (UnicodeDecodeError, ValueError, RecursionError):
                payload = None
            entries = (
                payload if isinstance(payload, list) else ([payload] if payload is not None else [])
            )
            for entry in entries:
                if not isinstance(entry, dict) or entry.get("method") != "tools/call":
                    continue
                params = entry.get("params")
                if not isinstance(params, dict):
                    continue
                raw_name = params.get("name")
                if not isinstance(raw_name, str) or not raw_name:
                    continue
                try:
                    is_write, target_name = await _classify_write_tool_call(
                        self._server, raw_name, params.get("arguments")
                    )
                except ToolError:
                    break
                if is_write:
                    self._record_refusal(user, target_name)
                    description = (
                        f"Write tool {target_name!r} requires OAuth scope {wscope!r} "
                        f"({WRITE_SCOPE_ENV})."
                    )
                    body = json.dumps(
                        {"error": "insufficient_scope", "error_description": description}
                    ).encode()
                    await send(
                        {
                            "type": "http.response.start",
                            "status": 403,
                            "headers": [
                                (b"content-type", b"application/json"),
                                (b"content-length", str(len(body)).encode()),
                                (
                                    b"www-authenticate",
                                    self._challenge(description, wscope).encode(),
                                ),
                            ],
                        }
                    )
                    await send({"type": "http.response.body", "body": body})
                    return

        replay_iter = iter(chunks)

        async def replay_receive() -> Message:
            try:
                return next(replay_iter)
            except StopIteration:
                return await receive()

        await self.app(scope, replay_receive, send)


class WriteScopeMiddleware(Middleware):
    """Refuse a write tool when ``MCP_OAUTH_WRITE_SCOPE`` is set and the caller's access
    token lacks it. Read tools (``readOnlyHint``) need only the admission scopes, except
    known state-changing GET relay routes, which require the write scope too. Unset
    (the default), every admitted token can call every tool, as before."""

    def __init__(
        self,
        server: Any,
        write_scope: Callable[[], str],
        audit: Callable[[str, str], None] | None = None,
    ) -> None:
        self._server = server
        self._write_scope = write_scope
        self._audit = audit

    async def on_call_tool(
        self,
        context: MiddlewareContext[Any],
        call_next: CallNext[Any, Any],
    ) -> Any:
        scope = self._write_scope()
        if scope:
            from fastmcp.server.dependencies import get_access_token

            name = str(getattr(context.message, "name", ""))
            is_write, target_name = await _classify_write_tool_call(
                self._server, name, getattr(context.message, "arguments", None)
            )
            if is_write:
                token = get_access_token()
                scopes = list(token.scopes) if token is not None else []
                if scope not in scopes:
                    if self._audit is not None:
                        self._audit(target_name, WRITE_SCOPE_ENV)
                    raise ToolError(
                        f"{target_name} refused: write tools need the OAuth scope {scope!r} "
                        f"({WRITE_SCOPE_ENV}), and this access token carries "
                        f"{sorted(scopes) or 'no scopes'}. Ask your identity provider for a "
                        "token with that scope, or use read tools only."
                    )
        return await call_next(context)


_SECURITY_HEADERS_BASE: tuple[tuple[bytes, bytes], ...] = (
    (b"cache-control", b"no-store"),
    (b"x-content-type-options", b"nosniff"),
)
_HSTS_HEADER: tuple[bytes, bytes] = (
    b"strict-transport-security",
    b"max-age=31536000; includeSubDomains",
)
_SSE_LIMIT_BODY = b"Too many active SSE connections\n"


def _normalize_http_path(path: str) -> str:
    if not path.startswith("/"):
        path = "/" + path
    return path.rstrip("/") or "/"


def apply_security_headers(
    headers: Sequence[tuple[bytes, bytes]], *, enable_hsts: bool
) -> list[tuple[bytes, bytes]]:
    """Return ``headers`` with HTTP security response headers ensured without duplicates."""
    required = _SECURITY_HEADERS_BASE + ((_HSTS_HEADER,) if enable_hsts else ())
    required_names = {name for name, _ in required}
    out = [(k, v) for k, v in headers if k.lower() not in required_names]
    out.extend(required)
    return out


class SecurityHeadersMiddleware:
    """ASGI middleware setting security response headers on every HTTP response."""

    def __init__(self, app: ASGIApp, *, enable_hsts: bool = False) -> None:
        self.app = app
        self.enable_hsts = enable_hsts

    def __getattr__(self, name: str) -> Any:
        return getattr(self.app, name)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                message = {
                    **message,
                    "headers": apply_security_headers(
                        message.get("headers", ()), enable_hsts=self.enable_hsts
                    ),
                }
            await send(message)

        await self.app(scope, receive, send_with_headers)


class SseConnectionLimitMiddleware:
    """ASGI middleware capping concurrent GET requests on the SSE stream endpoint."""

    def __init__(self, app: ASGIApp, *, max_connections: int, sse_path: str) -> None:
        if max_connections < 1:
            raise ValueError("max_connections must be at least 1")
        self.app = app
        self.max_connections = max_connections
        self.sse_path = _normalize_http_path(sse_path)
        self._active = 0

    def __getattr__(self, name: str) -> Any:
        return getattr(self.app, name)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        method = str(scope.get("method", "")).upper()
        req_path = _normalize_http_path(str(scope.get("path", "")))
        if method != "GET" or req_path != self.sse_path:
            await self.app(scope, receive, send)
            return
        if self._active >= self.max_connections:
            await send(
                {
                    "type": "http.response.start",
                    "status": 503,
                    "headers": [
                        (b"content-type", b"text/plain; charset=utf-8"),
                        (b"content-length", str(len(_SSE_LIMIT_BODY)).encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": _SSE_LIMIT_BODY})
            return
        self._active += 1
        try:
            await self.app(scope, receive, send)
        finally:
            self._active -= 1
