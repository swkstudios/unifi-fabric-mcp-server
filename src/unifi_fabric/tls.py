"""Production-grade in-server TLS and mutual TLS (mTLS) primitives.

Provides:

- :class:`TLSConfigError`: clean fail-closed startup error for missing, unreadable,
  or invalid PEM files (never echoes ``MCP_TLS_KEY_PASSWORD``).
- :func:`build_ssl_context`: hardened ``ssl.SSLContext`` enforcing TLS 1.2+ (or 1.3),
  ``OP_NO_RENEGOTIATION``, ``OP_NO_COMPRESSION``, modern TLS 1.2 cipher suites,
  client CA verification, and optional leaf CRL verification.
- :class:`TLSContextManager`: Uvicorn ``ssl_context_factory`` with atomic ``SIGHUP``
  hot reload of server cert/key, client CA bundle, and CRL via ``sni_callback``
  (keeping the previous context active if a reload fails).
- :class:`TLSInfoHTTPProtocol`: Uvicorn HTTP protocol subclass that exposes the
  negotiated TLS metadata and peer DER certificate on ``scope['extensions']['tls']``.
- :class:`PeerCertIdentity` and :class:`MTLSIdentityMiddleware`: parses peer X.509
  certificates, enforces CN/SAN/SHA-256 fingerprint allowlists (fail-closed), binds
  request-scoped peer identity for RFC 8705 OAuth token binding and audit records.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import signal
import ssl
import stat
import threading
from collections.abc import Callable
from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID
from starlette.types import ASGIApp, Receive, Scope, Send
from uvicorn.protocols.http.auto import AutoHTTPProtocol

if TYPE_CHECKING:
    import uvicorn

    from .config import MCPTransportSettings

_logger = logging.getLogger(__name__)

#: Strong TLS 1.2 cipher suite list (TLS 1.3 suites are negotiated separately by OpenSSL).
TLS_1_2_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:!aNULL:!eNULL:!MD5:!DSS:!RC4:!3DES"

#: Maps MCP_TLS_MIN_VERSION values to stdlib ssl.TLSVersion constants.
_TLS_MIN_VERSION_MAP: dict[str, ssl.TLSVersion] = {
    "1.2": ssl.TLSVersion.TLSv1_2,
    "1.3": ssl.TLSVersion.TLSv1_3,
}

#: Maps MCP_TLS_CERT_REQS values to stdlib ssl.CERT_* constants.
CERT_REQS_MAP: dict[str, ssl.VerifyMode] = {
    "none": ssl.CERT_NONE,
    "optional": ssl.CERT_OPTIONAL,
    "required": ssl.CERT_REQUIRED,
}

_ACTIVE_PEER_CERT: ContextVar[PeerCertIdentity | None] = ContextVar(
    "unifi_fabric_active_peer_cert", default=None
)
_ACTIVE_AUTH_MODE: ContextVar[str | None] = ContextVar(
    "unifi_fabric_active_auth_mode", default=None
)


class TLSConfigError(ValueError):
    """Fail-closed startup error for unreadable, missing, or invalid TLS files."""


@dataclass(frozen=True)
class PeerCertIdentity:
    """Parsed client X.509 identity extracted from a verified mTLS peer certificate."""

    subject_cns: tuple[str, ...]
    subject_dn: str
    sans: tuple[str, ...]
    thumbprint_s256: str
    sha256_hex: str

    @classmethod
    def from_der(cls, der: bytes) -> PeerCertIdentity:
        """Parse a DER-encoded X.509 certificate into :class:`PeerCertIdentity`."""
        digest = hashlib.sha256(der).digest()
        sha256_hex = digest.hex()
        thumbprint_s256 = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        cert = x509.load_der_x509_certificate(der)
        subject_cns = tuple(
            str(attr.value) for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        )
        subject_dn = cert.subject.rfc4514_string()
        sans = _extract_normalized_sans(cert)
        return cls(
            subject_cns=subject_cns,
            subject_dn=subject_dn,
            sans=sans,
            thumbprint_s256=thumbprint_s256,
            sha256_hex=sha256_hex,
        )


def _extract_normalized_sans(cert: x509.Certificate) -> tuple[str, ...]:
    """Return normalized typed SAN entries matching :func:`normalize_san_entry` format."""
    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
    except x509.ExtensionNotFound:
        return ()
    san_value = san_ext.value
    if not isinstance(san_value, x509.SubjectAlternativeName):
        return ()
    out: list[str] = []
    for name in san_value:
        if isinstance(name, x509.DNSName):
            out.append(f"DNS:{name.value.lower()}")
        elif isinstance(name, x509.UniformResourceIdentifier):
            scheme, sep, rest = name.value.partition(":")
            out.append(f"URI:{scheme.lower()}:{rest}" if sep else f"URI:{name.value}")
        elif isinstance(name, x509.IPAddress):
            out.append(f"IP:{name.value}")
        elif isinstance(name, x509.RFC822Name):
            out.append(f"email:{name.value.lower()}")
    return tuple(out)


def current_peer_cert() -> PeerCertIdentity | None:
    """Return the verified client certificate identity for the active HTTP request, if any."""
    return _ACTIVE_PEER_CERT.get()


def current_auth_mode() -> str | None:
    """Return the active HTTP transport auth/mTLS mode label for audit attribution, if any."""
    return _ACTIVE_AUTH_MODE.get()


def effective_audit_auth_mode(auth_mode: str | None, tls_mode: str) -> str | None:
    """Compute the audit ``auth_mode`` label for an HTTP transport configuration."""
    resolved_auth = auth_mode if auth_mode in ("bearer", "oauth") else None
    if tls_mode == "mtls":
        return f"{resolved_auth}+mtls" if resolved_auth is not None else "mtls"
    return resolved_auth


@contextmanager
def bind_peer_cert(identity: PeerCertIdentity | None, *, auth_mode: str | None = None):
    """Temporarily bind request-scoped peer certificate identity (for middleware and tests)."""
    cert_token: Token[PeerCertIdentity | None] = _ACTIVE_PEER_CERT.set(identity)
    mode_token: Token[str | None] | None = (
        _ACTIVE_AUTH_MODE.set(auth_mode) if auth_mode is not None else None
    )
    try:
        yield
    finally:
        if mode_token is not None:
            _ACTIVE_AUTH_MODE.reset(mode_token)
        _ACTIVE_PEER_CERT.reset(cert_token)


def _check_readable_file(path: str, env_name: str, *, is_private_key: bool = False) -> None:
    """Verify ``path`` exists, is a regular/readable file, and can be opened by this uid."""
    try:
        st = os.stat(path)
    except FileNotFoundError:
        raise TLSConfigError(f"{env_name} file not found: {path}") from None
    except PermissionError:
        raise TLSConfigError(_permission_error_message(path, env_name, is_private_key)) from None
    except OSError as exc:
        detail = exc.strerror or type(exc).__name__
        raise TLSConfigError(f"{env_name} cannot be accessed ({path}): {detail}") from None

    if stat.S_ISDIR(st.st_mode):
        raise TLSConfigError(f"{env_name} points to a directory, not a PEM file: {path}")

    try:
        with open(path, "rb") as fh:
            fh.read(1)
    except PermissionError:
        raise TLSConfigError(_permission_error_message(path, env_name, is_private_key)) from None
    except OSError as exc:
        detail = exc.strerror or type(exc).__name__
        raise TLSConfigError(f"{env_name} cannot be read ({path}): {detail}") from None


def _permission_error_message(path: str, env_name: str, is_private_key: bool) -> str:
    uid = os.getuid() if hasattr(os, "getuid") else "current"
    if is_private_key:
        return (
            f"{env_name} is not readable by uid {uid} ({path}). "
            "In Docker the server runs as uid 10001 (mcp:mcp): set ownership and mode, e.g. "
            f"'chown 10001:10001 {path} && chmod 0400 {path}' (or mode 0440/0640 for gid 10001)"
        )
    return (
        f"{env_name} is not readable by uid {uid} ({path}); "
        "ensure the file is readable by the server user (e.g. mode 0444 or 0644)"
    )


def _ssl_error_reason(exc: BaseException) -> str:
    if isinstance(exc, ssl.SSLError):
        reason = getattr(exc, "reason", None)
        if isinstance(reason, str) and reason:
            return reason
    if isinstance(exc, OSError) and exc.strerror:
        return exc.strerror
    return type(exc).__name__


def build_ssl_context(
    s: MCPTransportSettings, *, alpn_protocols: list[str] | None = None
) -> ssl.SSLContext:
    """Construct a hardened server ``ssl.SSLContext`` from ``MCPTransportSettings``."""
    _check_readable_file(s.tls_certfile, "MCP_TLS_CERTFILE")
    _check_readable_file(s.tls_keyfile, "MCP_TLS_KEYFILE", is_private_key=True)
    if s.tls_mode == "mtls":
        _check_readable_file(s.tls_ca_certs, "MCP_TLS_CA_CERTS")
        if s.tls_crl_file:
            _check_readable_file(s.tls_crl_file, "MCP_TLS_CRL_FILE")

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = _TLS_MIN_VERSION_MAP[s.tls_min_version]
    ctx.options |= ssl.OP_NO_RENEGOTIATION | ssl.OP_NO_COMPRESSION
    try:
        ctx.set_ciphers(TLS_1_2_CIPHERS)
    except ssl.SSLError as exc:
        raise TLSConfigError(
            f"failed to configure TLS cipher suites: {_ssl_error_reason(exc)}"
        ) from None

    if alpn_protocols:
        try:
            ctx.set_alpn_protocols(alpn_protocols)
        except (NotImplementedError, ssl.SSLError):
            pass

    try:
        ctx.load_cert_chain(
            certfile=s.tls_certfile,
            keyfile=s.tls_keyfile,
            password=s.tls_key_password,
        )
    except (ssl.SSLError, OSError) as exc:
        raise TLSConfigError(
            "failed to load server certificate/key (MCP_TLS_CERTFILE / MCP_TLS_KEYFILE): "
            f"{_ssl_error_reason(exc)}"
        ) from None

    if s.tls_mode == "mtls":
        ctx.verify_mode = CERT_REQS_MAP[s.tls_cert_reqs or "required"]
        try:
            ctx.load_verify_locations(cafile=s.tls_ca_certs)
        except (ssl.SSLError, OSError) as exc:
            raise TLSConfigError(
                f"failed to load client CA bundle (MCP_TLS_CA_CERTS): {_ssl_error_reason(exc)}"
            ) from None
        if s.tls_crl_file:
            try:
                ctx.load_verify_locations(cafile=s.tls_crl_file)
            except (ssl.SSLError, OSError) as exc:
                raise TLSConfigError(
                    f"failed to load CRL file (MCP_TLS_CRL_FILE): {_ssl_error_reason(exc)}"
                ) from None
            ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF

    return ctx


class TLSContextManager:
    """Manages a hardened server ``SSLContext`` with atomic ``SIGHUP`` hot reload."""

    def __init__(self, settings: MCPTransportSettings) -> None:
        self._settings = settings
        self._lock = threading.Lock()
        self._initial_ctx: ssl.SSLContext | None = None
        self._active_ctx: ssl.SSLContext | None = None
        self._alpn_protocols: list[str] | None = None
        self._sighup_loop: asyncio.AbstractEventLoop | None = None
        self._prior_sighup: Any = None

    @property
    def active_context(self) -> ssl.SSLContext | None:
        """Currently active ``SSLContext`` used for new handshakes."""
        return self._active_ctx

    def _on_sni(
        self,
        ssl_obj: ssl.SSLObject,
        _server_name: str | None,
        initial_ctx: ssl.SSLContext,
    ) -> None:
        active = self._active_ctx
        if active is not None and active is not initial_ctx:
            ssl_obj.context = active

    def ssl_context_factory(
        self,
        config: uvicorn.Config,
        default_factory: Callable[[], ssl.SSLContext],  # noqa: ARG002
    ) -> ssl.SSLContext:
        """Uvicorn two-argument ``ssl_context_factory`` callback."""
        alpn = getattr(config.http_protocol_class, "alpn_protocols", None)
        with self._lock:
            self._alpn_protocols = list(alpn) if alpn else None
            ctx = build_ssl_context(self._settings, alpn_protocols=self._alpn_protocols)
            ctx.sni_callback = self._on_sni
            self._initial_ctx = ctx
            self._active_ctx = ctx
            return ctx

    def reload(self) -> bool:
        """Rebuild the ``SSLContext`` from disk and swap it atomically for new handshakes.

        Returns ``True`` on success. On any read/parse/SSL failure, keeps the previous
        context active, logs a warning, and returns ``False``.
        """
        with self._lock:
            try:
                new_ctx = build_ssl_context(self._settings, alpn_protocols=self._alpn_protocols)
            except (TLSConfigError, OSError, ssl.SSLError) as exc:
                _logger.warning("TLS reload failed; retaining previous SSLContext: %s", exc)
                return False
            self._active_ctx = new_ctx
            _logger.info("TLS context reloaded from disk")
            return True

    def install_sighup_handler(self, loop: asyncio.AbstractEventLoop) -> bool:
        """Install a POSIX ``SIGHUP`` handler on ``loop`` that triggers :meth:`reload`."""
        sighup = getattr(signal, "SIGHUP", None)
        if sighup is None:
            return False
        try:
            prior = signal.getsignal(sighup)
            loop.add_signal_handler(sighup, self.reload)
        except (NotImplementedError, RuntimeError, ValueError) as exc:
            _logger.debug("SIGHUP handler not installed: %s", exc)
            return False
        self._sighup_loop = loop
        self._prior_sighup = prior
        return True

    def remove_sighup_handler(self) -> None:
        """Remove the installed ``SIGHUP`` handler and restore any prior handler."""
        sighup = getattr(signal, "SIGHUP", None)
        loop = self._sighup_loop
        prior = self._prior_sighup
        self._sighup_loop = None
        self._prior_sighup = None
        if sighup is None or loop is None:
            return
        try:
            if not loop.is_closed():
                loop.remove_signal_handler(sighup)
            if prior is not None and prior is not signal.SIG_DFL:
                signal.signal(sighup, prior)
        except (NotImplementedError, RuntimeError, ValueError, OSError):
            pass


class TLSInfoHTTPProtocol(AutoHTTPProtocol):  # type: ignore[misc,valid-type]
    """Uvicorn HTTP protocol exposing negotiated TLS info on ``scope['extensions']['tls']``."""

    app: ASGIApp

    def connection_made(self, transport: asyncio.Transport) -> None:  # type: ignore[override]
        super().connection_made(transport)
        ssl_obj = transport.get_extra_info("ssl_object")
        if ssl_obj is None:
            return
        tls_info: dict[str, Any] = {
            "client_cert_der": ssl_obj.getpeercert(binary_form=True),
            "tls_version": ssl_obj.version(),
            "cipher_suite": ssl_obj.cipher(),
        }
        base_app: Any = getattr(self, "_unwrapped_tls_app", self.app)
        self._unwrapped_tls_app = base_app

        async def _inject_tls(scope: Scope, receive: Receive, send: Send) -> None:
            extensions = dict(scope.get("extensions") or {})
            extensions["tls"] = tls_info
            await base_app({**scope, "extensions": extensions}, receive, send)

        self.app = _inject_tls


class AuthModeContextMiddleware:
    """Bind the active HTTP transport auth mode label for audit attribution."""

    def __init__(self, app: ASGIApp, auth_mode: str) -> None:
        self.app = app
        self._auth_mode = auth_mode

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        token = _ACTIVE_AUTH_MODE.set(self._auth_mode)
        try:
            await self.app(scope, receive, send)
        finally:
            _ACTIVE_AUTH_MODE.reset(token)


class MTLSIdentityMiddleware:
    """Extract, verify, and enforce client X.509 identity allowlists under ``MCP_TLS_MODE=mtls``."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        allowed_cns: tuple[str, ...] = (),
        allowed_sans: tuple[str, ...] = (),
        allowed_fingerprints: tuple[str, ...] = (),
        cert_reqs: str = "required",
        auth_mode: str | None = "mtls",
        audit_reject: Callable[[str, str, PeerCertIdentity | None], None] | None = None,
    ) -> None:
        self.app = app
        self._allowed_cns = tuple(allowed_cns)
        self._allowed_sans = tuple(allowed_sans)
        self._allowed_fingerprints = tuple(allowed_fingerprints)
        self._has_allowlist = bool(
            self._allowed_cns or self._allowed_sans or self._allowed_fingerprints
        )
        self._cert_reqs = cert_reqs
        self._auth_mode = auth_mode
        self._audit_reject = audit_reject

    def _matches_allowlist(self, identity: PeerCertIdentity) -> bool:
        if self._allowed_cns and any(cn in self._allowed_cns for cn in identity.subject_cns):
            return True
        if self._allowed_sans and any(san in self._allowed_sans for san in identity.sans):
            return True
        if self._allowed_fingerprints and any(
            hmac.compare_digest(identity.sha256_hex, allowed)
            for allowed in self._allowed_fingerprints
        ):
            return True
        return False

    async def _send_403(self, send: Send, description: str) -> None:
        body = json.dumps(
            {
                "error": "mtls_identity_rejected",
                "error_description": description,
            }
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 403,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    def _record_rejection(self, scope: Scope, identity: PeerCertIdentity | None) -> None:
        if self._audit_reject is None:
            return
        method = str(scope.get("method", "HTTP"))
        path = str(scope.get("path", "/"))
        mode_token = (
            _ACTIVE_AUTH_MODE.set(self._auth_mode)
            if _ACTIVE_AUTH_MODE.get() is None and self._auth_mode is not None
            else None
        )
        try:
            self._audit_reject(method, path, identity)
        except Exception:  # noqa: BLE001 - audit failure must never break 403 response
            _logger.debug("failed to record mTLS rejection audit event", exc_info=True)
        finally:
            if mode_token is not None:
                _ACTIVE_AUTH_MODE.reset(mode_token)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        extensions = scope.get("extensions") or {}
        tls_info = extensions.get("tls") if isinstance(extensions, dict) else None
        peer_der = tls_info.get("client_cert_der") if isinstance(tls_info, dict) else None

        identity: PeerCertIdentity | None = None
        if isinstance(peer_der, (bytes, bytearray)) and peer_der:
            try:
                identity = PeerCertIdentity.from_der(bytes(peer_der))
            except Exception as exc:  # noqa: BLE001 - fail closed on malformed DER
                _logger.warning(
                    "mTLS request rejected: failed to parse client certificate (%s)",
                    type(exc).__name__,
                )
                self._record_rejection(scope, None)
                await self._send_403(send, "Client certificate could not be parsed.")
                return

        if identity is None:
            if self._has_allowlist or self._cert_reqs != "optional":
                _logger.warning("mTLS request rejected: missing verified client certificate")
                self._record_rejection(scope, None)
                await self._send_403(send, "A verified client certificate is required.")
                return
            no_cert_mode = (
                None if self._auth_mode in (None, "mtls") else self._auth_mode.removesuffix("+mtls")
            )
            mode_token = _ACTIVE_AUTH_MODE.set(no_cert_mode) if no_cert_mode is not None else None
            try:
                await self.app(scope, receive, send)
            finally:
                if mode_token is not None:
                    _ACTIVE_AUTH_MODE.reset(mode_token)
            return

        cert_token = _ACTIVE_PEER_CERT.set(identity)
        mode_token = _ACTIVE_AUTH_MODE.set(self._auth_mode)
        try:
            if self._has_allowlist and not self._matches_allowlist(identity):
                _logger.warning(
                    "mTLS client certificate rejected by allowlist: subject=%r thumbprint=%s",
                    identity.subject_dn,
                    identity.thumbprint_s256,
                )
                self._record_rejection(scope, identity)
                await self._send_403(send, "Client certificate identity is not allowlisted.")
                return
            await self.app(scope, receive, send)
        finally:
            _ACTIVE_AUTH_MODE.reset(mode_token)
            _ACTIVE_PEER_CERT.reset(cert_token)
