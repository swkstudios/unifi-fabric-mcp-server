"""Configuration for UniFi Fabric MCP Server."""

from __future__ import annotations

import base64
import binascii
import hmac
import ipaddress
import os
import re
import sys
import unicodedata
from collections.abc import Mapping
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    Field,
    ModelWrapValidatorHandler,
    SecretStr,
    ValidationInfo,
    field_validator,
    model_validator,
)
from pydantic.fields import FieldInfo
from pydantic_core import PydanticUseDefault
from pydantic_settings import (
    BaseSettings,
    EnvSettingsSource,
    NoDecode,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
    SettingsError,
)

from . import credential_providers
from . import fingerprint as _fingerprint
from .selector_syntax import selector_reason
from .switches import FALSE_VALUES, TRUE_VALUES, parse_bool

_AUDIT_HMAC_KEY_RE = re.compile(r"[A-Za-z0-9_-]{43}")


def whole_number(value: object) -> int | None:
    """``value`` as a whole number, or ``None`` when it is not one.

    A Python ``int`` (never a ``bool``) is taken as is; a string must be ASCII digits
    only once surrounding whitespace is stripped -- no sign, no ``_`` separator, no
    decimal point and no non-ASCII digit (``int()`` accepts ``"1_000"``, ``"+5"`` and
    ``"\u0663"``, which are not how an operator writes a count).
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or not text.isascii() or not text.isdigit():
        return None
    return int(text)


def _negative_whole_number(value: object) -> int | None:
    """``-N`` (ASCII digits) as a negative number, so a below-bound value gets the bound
    message rather than the syntax one; ``None`` otherwise."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value if value < 0 else None
    if isinstance(value, str) and value.strip().startswith("-"):
        magnitude = whole_number(value.strip()[1:])
        return -magnitude if magnitude else None
    return None


def api_base_url_problem(url: str, *, allow_query: bool = False) -> str | None:
    """Why ``url`` cannot be ``UNIFI_API_BASE_URL`` (or another absolute http(s) URL
    setting), or None (the value is never echoed: a URL may carry credentials).
    ``allow_query`` admits a query string (a JWKS URI may carry one)."""
    from urllib.parse import urlsplit

    if not url.isascii() and not _utf8_encodable(url):
        return "is not encodable as UTF-8"
    if any(ch.isspace() or unicodedata.category(ch) == "Cc" for ch in url):
        return "contains whitespace or a control character"
    try:
        parts = urlsplit(url)
        port = parts.port  # raises on a non-numeric or out-of-range port
    except ValueError:
        return "is not a valid URL (invalid host, IPv6 address or port)"
    if parts.scheme.lower() not in ("http", "https") or "://" not in url:
        return "must start with http:// or https://"
    if "@" in parts.netloc:
        return "must not carry user info (user:password@); pass the API key via UNIFI_API_KEY"
    if not parts.hostname:
        return "has no host"
    if not allow_query and (parts.query or "?" in url):
        return "must not carry a query string (?...)"
    if parts.fragment or "#" in url:
        return "must not carry a fragment (#...)"
    del port
    return None


def _is_loopback_host(host: str) -> bool:
    """True for ``localhost`` (and ``*.localhost``) and loopback IP literals.

    The rule of ``transport_security.is_loopback_host``, kept here so the startup gate
    does not import the HTTP stack. Tests keep the two rules equivalent.
    """
    import ipaddress

    name = host.strip().lower()
    if name.startswith("[") and name.endswith("]"):
        name = name[1:-1]
    if name == "localhost" or name.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


def api_base_url_warning(url: str) -> str | None:
    """The startup WARNING line for a plain-``http://`` ``UNIFI_API_BASE_URL``, or None.

    ``http://`` is accepted (a proxy or a test server on this host), but to any other
    host every request carries the UniFi API key in cleartext. None for ``https://``, for
    a loopback host. Returns None when :func:`api_base_url_problem` refuses the URL;
    the settings load reports that error. The URL is never echoed: it may carry credentials.
    """
    from urllib.parse import urlsplit

    if api_base_url_problem(url) is not None:
        return None
    try:
        parts = urlsplit(url.strip())
        host = parts.hostname or ""
    except ValueError:
        return None
    if parts.scheme.lower() != "http" or not host or _is_loopback_host(host):
        return None
    return (
        "WARNING: UNIFI_API_BASE_URL uses plain http:// to a host that is not loopback: "
        "every request sends the UniFi API key in cleartext, so anyone on the network "
        "path can read it. Fix: use the https:// URL of the API (unset the variable for "
        "the default https://api.ui.com); keep http:// only for a proxy on this host. "
        "See docs/CONFIGURATION.md."
    )


#: Startup warning lines already printed by this process (the gate runs once in the
#: entrypoint and once in the server's own main).
_startup_warned: set[str] = set()


def _utf8_encodable(value: str) -> bool:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def text_setting_problem(value: str) -> str | None:
    """Why a free-text setting (a path, an audience, a label) is malformed, or None: it
    must be encodable as UTF-8 and hold no control character and no surrounding
    whitespace (a stray newline or space copied with the value). The value is never
    echoed by the caller's message."""
    if not _utf8_encodable(value):
        return "is not encodable as UTF-8 (it holds a lone surrogate, e.g. a non-UTF-8 byte)"
    if any(unicodedata.category(ch) == "Cc" for ch in value):
        return "contains a control character (such as a NUL or a line break)"
    if value != value.strip():
        return "has surrounding whitespace"
    return None


#: Accepted MCP_OAUTH_ALGORITHM values: the asymmetric JWT algorithms FastMCP's
#: StrictJWTVerifier verifies against a JWKS (MCP_OAUTH_JWKS_URI is required, and a JWKS never
#: holds an HS* shared secret, which FastMCP refuses with a JWKS URI).
OAUTH_ALGORITHMS = (
    "RS256",
    "RS384",
    "RS512",
    "ES256",
    "ES384",
    "ES512",
    "PS256",
    "PS384",
    "PS512",
    "EdDSA",
    "Ed25519",
    "Ed448",
)

#: An OAuth scope token (RFC 6749 3.3): printable ASCII except space, ``"`` and ``\``.
_SCOPE_CHARS = frozenset(chr(c) for c in range(0x21, 0x7F)) - {'"', "\\"}


#: Integer settings that must be at least 1, with what 0 or a negative value would do.
#: Validated at construction so a bad value fails startup with an actionable message
#: instead of hanging (concurrency 0), raising on every cache write (cache size 0), or
#: being silently accepted (a page cap of 0 or below).
_MIN_ONE_INTS: dict[str, str] = {
    "max_concurrency": "0 would block every upstream request forever",
    "connector_max_rpm": "0 would never send a request to a console",
    "cache_max_hosts": "0 would make every host-cache write raise",
    "cache_max_sites": "0 would make every site-cache write raise",
    "paginate_max_pages": "a cap below 1 would stop every list before its first page; "
    "leave it unset for no page cap",
    "audit_remote_max_attempts": "0 would drop every audit batch unsent",
    "audit_remote_batch_max_records": "0 would never send an audit batch",
    "audit_remote_batch_max_bytes": "0 would never send an audit batch",
    "audit_remote_buffer_max_records": "0 would drop every audit record",
    "audit_remote_buffer_max_bytes": "0 would drop every audit record",
}

#: Remote audit sink switches (parsed like every boolean setting).
_AUDIT_BOOL_FIELDS = ("audit_remote_plaintext", "audit_hmac_identifiers")
#: Remote audit sink durations: a finite number of seconds above 0.
_AUDIT_POSITIVE_FLOATS: dict[str, str] = {
    "audit_remote_retry_backoff_seconds": "0 would retry a failing collector without a pause",
    "audit_remote_flush_interval_seconds": "0 would send a batch for every record in a busy loop",
}
#: Remote audit sink TLS file paths (unset by default).
_AUDIT_REMOTE_FILES = (
    "audit_remote_ca_file",
    "audit_remote_cert_file",
    "audit_remote_key_file",
)

#: Upper bounds of integer settings, with what a value above the bound would do.
_MAX_INTS: dict[str, tuple[int, str]] = {
    "connector_max_rpm": (
        100,
        "the Fabric connector answers HTTP 429 above 100 requests per minute per console",
    ),
}

#: Integer settings that may be 0 but not negative.
_MIN_ZERO_INTS: dict[str, str] = {
    "cache_ttl_seconds": "0 disables registry caching",
}

#: Boolean settings: an empty or whitespace-only value means unset (the default).
_BOOL_FIELDS = ("redact_secrets", "audit_calls", "audit_chain")

#: The spellings a boolean setting accepts live in ``switches`` (one parser for
#: ``Settings`` and every runtime switch reader).
_TRUE_VALUES = TRUE_VALUES
_FALSE_VALUES = FALSE_VALUES

#: Valid UNIFI_LOG_LEVEL values (standard Python logging levels, case-insensitive).
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")

#: Valid UNIFI_AUDIT_LOG_FORMAT values (case-insensitive).
AUDIT_LOG_FORMATS = ("text", "json")
#: Valid UNIFI_AUDIT_SINK / UNIFI_AUDIT_LEVEL / UNIFI_AUDIT_LOG_MODE values.
AUDIT_SINKS = ("none", "stderr", "file", "remote")
AUDIT_LEVELS = ("off", "normal", "debug")
AUDIT_LOG_MODES = ("0600", "0640")

#: The expected format of each JSON-decoded (complex) setting, named in its error.
API_KEYS_FORMAT = (
    'a JSON list of {"key": "<api key>", "label": "<name>", "is_org_key": false} '
    'objects, e.g. [{"key": "...", "label": "default"}]'
)
_COMPLEX_FORMATS: dict[str, str] = {"UNIFI_API_KEYS": API_KEYS_FORMAT}


def _env_name(field: str) -> str:
    return f"UNIFI_{field.upper()}"


class _EnvFormatError(ValueError):
    """A present but malformed complex env value; the message names the variable."""


class _StrictEnvSource(EnvSettingsSource):
    """The environment source with two guarantees for every setting.

    * An empty or whitespace-only value means unset: the setting keeps its default
      (``env_ignore_empty`` alone covers only the exact empty string).
    * A malformed JSON value (``UNIFI_API_KEYS``) fails naming the variable and the
      expected format; the value itself is never included.
    """

    def _load_env_vars(self) -> Any:
        loaded = super()._load_env_vars()
        return {k: v for k, v in loaded.items() if v is None or v.strip()}

    def decode_complex_value(self, field_name: str, field: FieldInfo, value: Any) -> Any:
        try:
            return super().decode_complex_value(field_name, field, value)
        except ValueError as exc:
            env = f"{self.env_prefix}{field_name}".upper()
            expected = _COMPLEX_FORMATS.get(env, "valid JSON")
            # json's message carries a position only, never the document.
            raise _EnvFormatError(f"{env} is not valid JSON ({exc}); expected {expected}") from None

    def __call__(self) -> dict[str, Any]:
        try:
            return super().__call__()
        except SettingsError as exc:
            if isinstance(exc.__cause__, _EnvFormatError):
                raise SettingsError(str(exc.__cause__)) from None
            raise


def _strict_sources(
    settings_cls: type[BaseSettings], init_settings: PydanticBaseSettingsSource
) -> tuple[PydanticBaseSettingsSource, ...]:
    """Constructor arguments, then the strict environment (no dotenv or secrets dir)."""
    return (init_settings, _StrictEnvSource(settings_cls))


#: A boolean setting: the server's single boolean parser (``switches.parse_bool``).
_parse_bool = parse_bool


#: How a credential value is checked (see :func:`credential_problem`).
#: ``"header"``: sent in an HTTP header (an API key, the bearer token): printable ASCII
#: with no whitespace. ``"password"``: the TLS private-key password, handed to OpenSSL as
#: UTF-8 bytes: spaces and non-ASCII are legitimate, control characters are not.
CredentialKind = Literal["header", "password"]


def credential_problem(value: str, kind: CredentialKind = "header") -> str | None:
    """What is wrong with a credential value, or None when it is usable.

    The value is never quoted in the result, and is never stripped or otherwise changed:
    surrounding whitespace is part of a secret as configured, so it is reported instead
    of being silently removed. The single check used by the server's settings and the
    placement-snapshot CLI (which loads the same settings).
    """
    if not _utf8_encodable(value):
        return (
            "is not encodable as UTF-8 (it holds a lone surrogate, e.g. a non-UTF-8 byte in "
            "the environment)"
        )
    if kind == "header":
        if not value:
            return "is empty"
        if not value.strip():
            return "is whitespace-only"
        if any(ch.isspace() for ch in value):
            return (
                "contains whitespace (a space, tab or line break; often a stray newline "
                "or space copied with the value)"
            )
    if any(unicodedata.category(ch) == "Cc" for ch in value):
        return "contains a control character (such as a NUL or a line break)"
    if kind == "header" and not value.isascii():
        return "contains a non-ASCII character (an HTTP header value must be ASCII)"
    return None


def _credential_error(what: str, problem: str) -> str:
    """The actionable message for a bad credential; names it, never shows its value."""
    return (
        f"{what} {problem}. Set it to the exact credential with nothing added; the value "
        "is not shown here"
    )


def key_fingerprint(key: str) -> str:
    """A keyed one-way fingerprint of an API key, for comparison within this process (never
    logged)."""
    return _fingerprint.key_digest(key)


class APIKeyConfig(BaseModel):
    """Configuration for a single UniFi Site Manager API key.

    A plain model, not a settings class: it is built from a ``UNIFI_API_KEYS`` entry or
    from ``UNIFI_API_KEY``, never from bare ``KEY`` / ``LABEL`` environment variables.
    """

    # hide_input_in_errors: a validation error never echoes the key value; repr=False
    # keeps the key out of str() and repr() of the model. extra="forbid": an unknown field
    # (a misspelt "is_org_key", say) fails startup instead of being silently ignored;
    # Settings names the entry and the field (``UNIFI_API_KEYS[i]``).
    model_config = {"hide_input_in_errors": True, "extra": "forbid"}

    key: str = Field(repr=False)
    label: str = "default"
    is_org_key: bool = Field(
        default=False,
        description="Organization keys cover all sites under the org. "
        "Personal keys only access consoles owned by the key holder.",
    )

    @field_validator("is_org_key", mode="before")
    @classmethod
    def _is_org_key(cls, v: object) -> object:
        return _parse_bool(v, "UNIFI_API_KEYS entry is_org_key")

    def __repr__(self) -> str:
        return f"APIKeyConfig(label={self.label!r}, key='***', is_org_key={self.is_org_key!r})"


_PLAIN_HEX_SHA256_RE = re.compile(r"[0-9a-fA-F]{64}")
_B64URL_SHA256_RE = re.compile(r"[A-Za-z0-9_-]{43}")
_URI_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*")


def normalize_sha256_fingerprint(raw: str) -> str | None:
    """Normalize a SHA-256 certificate fingerprint to lowercase 64-hex, or None.

    Accepts 64-character hex, colon-separated 32-byte hex (both with an optional
    case-insensitive sha256: prefix), or a canonical 43-character unpadded
    base64url RFC 8705 x5t#S256 thumbprint.
    """
    text = raw.strip()
    if (
        not text
        or not _utf8_encodable(text)
        or any(unicodedata.category(ch) == "Cc" for ch in text)
    ):
        return None
    body = text[7:].strip() if text.lower().startswith("sha256:") else text
    if ":" in body:
        parts = body.split(":")
        if len(parts) == 32 and all(len(part) == 2 for part in parts):
            joined = "".join(parts)
            if _PLAIN_HEX_SHA256_RE.fullmatch(joined):
                return joined.lower()
        return None
    if _PLAIN_HEX_SHA256_RE.fullmatch(body):
        return body.lower()
    if _B64URL_SHA256_RE.fullmatch(body):
        try:
            raw_bytes = base64.urlsafe_b64decode(body + "=")
        except (binascii.Error, ValueError):
            return None
        if len(raw_bytes) != 32:
            return None
        if base64.urlsafe_b64encode(raw_bytes).rstrip(b"=").decode("ascii") != body:
            return None
        return raw_bytes.hex()
    return None


def normalize_san_entry(raw: str) -> str | None:
    """Normalize a typed SAN allowlist entry (DNS:, URI:, IP:, email:)."""
    text = raw.strip()
    if (
        not text
        or not _utf8_encodable(text)
        or any(unicodedata.category(ch) == "Cc" for ch in text)
    ):
        return None
    kind, sep, raw_value = text.partition(":")
    if not sep:
        return None
    kind_lower = kind.strip().lower()
    value = raw_value.strip()
    if not value:
        return None
    if kind_lower == "dns":
        if (
            any(ch.isspace() or ch in "/@?#" or not ch.isprintable() for ch in value)
            or value.startswith(".")
            or value.endswith(".")
            or ".." in value
        ):
            return None
        return f"DNS:{value.lower()}"
    if kind_lower == "uri":
        from urllib.parse import urlsplit

        if any(ch.isspace() or not ch.isprintable() for ch in value):
            return None
        scheme, uri_sep, rest = value.partition(":")
        if not uri_sep or not rest or not _URI_SCHEME_RE.fullmatch(scheme):
            return None
        if not urlsplit(value).scheme:
            return None
        return f"URI:{scheme.lower()}:{rest}"
    if kind_lower == "ip":
        try:
            canonical_ip = str(ipaddress.ip_address(value))
        except ValueError:
            return None
        return f"IP:{canonical_ip}"
    if kind_lower == "email":
        if any(ch.isspace() or not ch.isprintable() for ch in value):
            return None
        local, at, domain = value.partition("@")
        if not at or not local or not domain or "@" in domain:
            return None
        return f"email:{value.lower()}"
    return None


def _resolved_fastmcp_transport() -> str:
    """Resolve the effective FastMCP transport (the ``FASTMCP_*`` namespace).

    The auth/TLS selectors live in the ``MCP_*`` namespace; the transport lives in
    the ``FASTMCP_*`` namespace. These two namespaces must be reconciled explicitly.
    The live ``FASTMCP_TRANSPORT`` env var is read first so runtime and
    test overrides are honoured, falling back to ``fastmcp.settings.transport`` and
    finally the documented ``"stdio"`` default.
    """
    env_val = os.environ.get("FASTMCP_TRANSPORT")
    if env_val:
        return env_val.strip().lower()
    try:
        from fastmcp import settings as _fastmcp_settings
    except Exception:
        # FastMCP not importable — fall back to the documented default.
        return "stdio"
    transport = getattr(_fastmcp_settings, "transport", None)
    return str(transport).strip().lower() if transport else "stdio"


_TRANSPORT_FILE_SECRETS: tuple[credential_providers.FileSecretSpec, ...] = (
    credential_providers.FileSecretSpec(
        direct_var="MCP_BEARER_TOKEN",
        file_var="MCP_BEARER_TOKEN_FILE",
        direct_field="bearer_token",
        file_field="bearer_token_file",
    ),
    credential_providers.FileSecretSpec(
        direct_var="MCP_TLS_KEY_PASSWORD",
        file_var="MCP_TLS_KEY_PASSWORD_FILE",
        direct_field="tls_key_password",
        file_field="tls_key_password_file",
    ),
)

_AUDIT_FILE_SECRETS: tuple[credential_providers.FileSecretSpec, ...] = (
    credential_providers.FileSecretSpec(
        direct_var="UNIFI_AUDIT_HMAC_KEY",
        file_var="UNIFI_AUDIT_HMAC_KEY_FILE",
        direct_field="audit_hmac_key",
        file_field="audit_hmac_key_file",
    ),
    credential_providers.FileSecretSpec(
        direct_var="UNIFI_AUDIT_CHAIN_KEY",
        file_var="UNIFI_AUDIT_CHAIN_KEY_FILE",
        direct_field="audit_chain_key",
        file_field="audit_chain_key_file",
    ),
)


class MCPTransportSettings(BaseSettings):
    """Transport-layer auth + TLS selectors (env_prefix ``MCP_``).

    Defines the auth (``auth_mode``) and TLS (``tls_mode``) selector matrix for the
    HTTP transports. All validation is **fail-closed**: an incomplete or
    inconsistent selector combination raises at construction rather than silently
    degrading to an insecure default.

    Backward compatibility / deprecation note:
        ``bearer_token`` (``MCP_BEARER_TOKEN``) predates the ``auth_mode`` selector.
        When ``auth_mode`` is left unset (``MCP_AUTH_MODE`` absent) it is resolved
        automatically: a non-empty ``bearer_token`` resolves to ``"bearer"`` (the
        legacy behaviour) and an empty one resolves to ``"none"``. Setting
        ``MCP_AUTH_MODE`` explicitly is preferred going forward; the implicit
        bearer resolution is retained for compatibility and is **not** removed in
        this release.

    Security invariant (fail-closed):
        Auth and TLS apply to HTTP transports only. If the resolved FastMCP
        transport (``FASTMCP_TRANSPORT`` / ``fastmcp.settings.transport``) is
        ``stdio`` while ``auth_mode`` or ``tls_mode`` is anything other than
        ``"none"``, construction raises — silently ignoring auth/TLS on stdio is a
        security footgun.
    """

    # hide_input_in_errors: a startup validation error never echoes an input value
    # (MCP_BEARER_TOKEN, MCP_TLS_KEY_PASSWORD). Empty or whitespace means unset.
    model_config = SettingsConfigDict(
        env_prefix="MCP_", hide_input_in_errors=True, env_ignore_empty=True
    )

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        return _strict_sources(settings_cls, init_settings)

    bearer_token: str = Field(
        default="",
        repr=False,
        description="Optional shared secret for bearer-token auth on HTTP transport. "
        "When set, all incoming MCP requests must include 'Authorization: Bearer <token>'. "
        "When empty (default), the server runs without transport auth. "
        "Deprecated in favour of the explicit MCP_AUTH_MODE selector, but still honoured.",
    )
    bearer_token_file: str | None = Field(
        default=None,
        repr=False,
        description="Absolute path of a file holding the bearer token (MCP_BEARER_TOKEN_FILE), "
        "read once at startup; trailing line breaks are removed. Mutually exclusive with "
        "MCP_BEARER_TOKEN.",
    )
    bearer_token_secondary: str = Field(
        default="",
        repr=False,
        description="Optional secondary shared secret for zero-downtime bearer-token rotation "
        "(MCP_BEARER_TOKEN_SECONDARY). Accepted alongside MCP_BEARER_TOKEN in bearer mode.",
    )

    # --- Auth selector -------------------------------------------------------
    auth_mode: Literal["none", "bearer", "oauth"] | None = Field(
        default=None,
        description="Auth mode selector (MCP_AUTH_MODE): one of 'none', 'bearer', 'oauth'. "
        "Unset resolves from bearer_token for backward compatibility.",
    )
    oauth_issuer: str = Field(
        default="",
        description="OAuth 2.0 issuer URL (MCP_OAUTH_ISSUER). Required when auth_mode='oauth'.",
    )
    oauth_jwks_uri: str = Field(
        default="",
        description="OAuth JWKS URI for signature verification (MCP_OAUTH_JWKS_URI). "
        "Required when auth_mode='oauth'.",
    )
    oauth_audience: str = Field(
        default="",
        description="Expected token audience or comma-separated audiences "
        "(MCP_OAUTH_AUDIENCE), e.g. the RFC 8707 resource URI. "
        "Required when auth_mode='oauth'.",
    )
    oauth_required_scopes: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="Comma-separated list of scopes a token must carry "
        "(MCP_OAUTH_REQUIRED_SCOPES).",
    )
    oauth_algorithm: str = Field(
        default="RS256",
        description="JWT signing algorithm to accept (MCP_OAUTH_ALGORITHM).",
    )
    oauth_base_url: str = Field(
        default="",
        description="Public base URL of this resource server (MCP_OAUTH_BASE_URL). "
        "Required when auth_mode='oauth'.",
    )
    oauth_authorization_servers: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="Comma-separated authorization-server URLs "
        "(MCP_OAUTH_AUTHORIZATION_SERVERS). Defaults to [oauth_issuer] when unset.",
    )

    # --- TLS selector --------------------------------------------------------
    tls_mode: Literal["none", "https", "mtls"] = Field(
        default="none",
        description="TLS mode selector (MCP_TLS_MODE): one of 'none', 'https', 'mtls'.",
    )
    tls_certfile: str = Field(
        default="",
        description="Path to the server certificate (MCP_TLS_CERTFILE). "
        "Required when tls_mode is 'https' or 'mtls'.",
    )
    tls_keyfile: str = Field(
        default="",
        description="Path to the server private key (MCP_TLS_KEYFILE). "
        "Required when tls_mode is 'https' or 'mtls'.",
    )
    tls_ca_certs: str = Field(
        default="",
        description="Path to the client CA bundle used to verify client certificates "
        "(MCP_TLS_CA_CERTS). Required when tls_mode='mtls'.",
    )
    tls_key_password: str = Field(
        default="",
        repr=False,
        description="Password for an encrypted private key (MCP_TLS_KEY_PASSWORD). Optional.",
    )
    tls_key_password_file: str | None = Field(
        default=None,
        repr=False,
        description="Absolute path of a file holding the TLS private-key password "
        "(MCP_TLS_KEY_PASSWORD_FILE), read once at startup; trailing line breaks are removed. "
        "Mutually exclusive with MCP_TLS_KEY_PASSWORD.",
    )
    tls_cert_reqs: Literal["none", "optional", "required"] | None = Field(
        default=None,
        description="Client-certificate verification level for mTLS (MCP_TLS_CERT_REQS): "
        "one of 'none', 'optional', 'required'.",
    )
    tls_min_version: Literal["1.2", "1.3"] = Field(
        default="1.2",
        description="Minimum TLS protocol version (MCP_TLS_MIN_VERSION): '1.2' (default) "
        "or '1.3'. Applies only when MCP_TLS_MODE is 'https' or 'mtls'.",
    )
    tls_crl_file: str = Field(
        default="",
        description="Path to a PEM-encoded Certificate Revocation List (MCP_TLS_CRL_FILE) "
        "for leaf revocation checking under MCP_TLS_MODE=mtls. Optional.",
    )
    tls_allowed_cns: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="Comma-separated allowlist of exact client certificate Subject Common Names "
        "(MCP_TLS_ALLOWED_CNS) enforced under MCP_TLS_MODE=mtls.",
    )
    tls_allowed_sans: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="Comma-separated allowlist of typed client certificate Subject Alternative "
        "Names (MCP_TLS_ALLOWED_SANS): DNS:<host>, URI:<uri>, IP:<addr>, email:<addr>. "
        "Enforced under MCP_TLS_MODE=mtls.",
    )
    tls_allowed_fingerprints: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="Comma-separated allowlist of SHA-256 client certificate fingerprints "
        "(MCP_TLS_ALLOWED_FINGERPRINTS) in hex (with optional sha256: prefix/colons) or "
        "base64url x5t#S256 form. Enforced under MCP_TLS_MODE=mtls.",
    )
    oauth_require_mtls_binding: bool = Field(
        default=False,
        description="Require RFC 8705 cnf.x5t#S256 certificate-bound OAuth access tokens "
        "(MCP_OAUTH_REQUIRE_MTLS_BINDING). Applies only with MCP_AUTH_MODE=oauth and "
        "MCP_TLS_MODE=mtls.",
    )

    # --- Opt-in liveness route ------------------------------------------------
    health_route: bool = Field(
        default=False,
        description="Opt-in GET /health liveness route on the HTTP transports "
        "(MCP_HEALTH_ROUTE): off by default. When on, the route answers 'ok' or "
        "'degraded:<reason>' from local process state only; it never contacts a console.",
    )
    health_port: int | None = Field(
        default=None,
        description="Optional loopback-only (127.0.0.1) plain HTTP port serving only GET /health "
        "(MCP_HEALTH_PORT), for container health probes when the main listener requires mTLS. "
        "Requires MCP_HEALTH_ROUTE=on and an HTTP transport.",
    )

    # --- Host / Origin validation (DNS-rebinding and cross-site defence) -------
    host_origin_protection: bool = Field(
        default=True,
        description="Host and Origin header validation on the HTTP transports "
        "(MCP_HOST_ORIGIN_PROTECTION): on by default; 'off' disables both checks.",
    )
    allowed_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="Comma-separated browser origins allowed besides loopback and the origin "
        "of MCP_OAUTH_BASE_URL (MCP_ALLOWED_ORIGINS), e.g. https://app.example.com.",
    )
    allowed_hosts: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="Comma-separated Host header values accepted besides loopback "
        "(MCP_ALLOWED_HOSTS); setting it turns the Host check on for every bind address.",
    )
    oauth_write_scope: str = Field(
        default="",
        description="OAuth scope a token must carry to call write tools "
        "(MCP_OAUTH_WRITE_SCOPE). Unset: every admitted token can call every tool.",
    )

    cache_ttl: int = Field(
        default=300,
        validation_alias="UNIFI_MCP_CACHE_TTL",
        description="Seconds MCP clients may cache the tool list and other list results "
        "(UNIFI_MCP_CACHE_TTL). Sent as a private cache hint to clients that negotiate MCP "
        "protocol 2026-07-28; older clients ignore it. Unset -> 300; 0 -> ttlMs 0 (do not "
        "reuse).",
    )

    # --- HTTP / SSE concurrency bounds ---------------------------------------
    http_max_concurrency: int = Field(
        default=256,
        ge=1,
        description="Maximum concurrent HTTP requests accepted by uvicorn "
        "(MCP_HTTP_MAX_CONCURRENCY). Positive integer (1 or greater); defaults to 256.",
    )
    sse_max_connections: int = Field(
        default=64,
        ge=1,
        description="Maximum concurrent SSE stream connections accepted by the SSE transport "
        "(MCP_SSE_MAX_CONNECTIONS). Positive integer (1 or greater); defaults to 64.",
    )

    # --- Field-level normalisation / enum guards -----------------------------
    @field_validator("oauth_required_scopes", "oauth_authorization_servers", mode="before")
    @classmethod
    def _split_csv(cls, v: object, info: ValidationInfo) -> object:
        """Parse a comma-separated env string into a list (JSON decoding disabled), then
        check each item: a scope is an RFC 6749 scope token, an authorization server an
        absolute http(s) URL. The error names the variable."""
        env = f"MCP_{str(info.field_name).upper()}"
        if v is None or (isinstance(v, str) and not v.strip()):
            return []
        items = [item.strip() for item in v.split(",")] if isinstance(v, str) else v
        if not isinstance(items, list):
            return items
        for index, item in enumerate(items):
            if not isinstance(item, str):
                raise ValueError(f"{env} item {index} must be a string")
            if info.field_name == "oauth_required_scopes":
                if (
                    not item
                    or not _utf8_encodable(item)
                    or any(ch not in _SCOPE_CHARS for ch in item)
                ):
                    raise ValueError(
                        f"{env} item {index} is not an OAuth scope token: printable "
                        "ASCII with no space, '\"' or '\\'; separate scopes with commas"
                    )
            else:
                problem = api_base_url_problem(item)
                if problem is not None:
                    raise ValueError(
                        f"{env} item {index} must be an absolute http(s) URL: it {problem}"
                    )
        return items

    @field_validator("host_origin_protection", mode="before")
    @classmethod
    def _protection_switch(cls, v: object) -> object:
        """A boolean switch (on/off and the other accepted spellings); empty = on."""
        if v is None or (isinstance(v, str) and not v.strip()):
            return True
        return parse_bool(v, "MCP_HOST_ORIGIN_PROTECTION")

    @field_validator("health_route", mode="before")
    @classmethod
    def _health_route_switch(cls, v: object) -> object:
        """A boolean switch (the accepted spellings); empty = off."""
        if v is None or (isinstance(v, str) and not v.strip()):
            return False
        return parse_bool(v, "MCP_HEALTH_ROUTE")

    @field_validator("allowed_origins", "allowed_hosts", mode="before")
    @classmethod
    def _split_allowlist(cls, v: object, info: ValidationInfo) -> object:
        """Parse a comma-separated allowlist. An origin is ``scheme://host[:port]`` (http or
        https, no path); a host is a host name or IP literal with an optional port. The
        error names the variable."""
        from .transport_security import normalize_origin

        env = f"MCP_{str(info.field_name).upper()}"
        if v is None or v == "":
            return []
        items = [item.strip() for item in v.split(",") if item.strip()] if isinstance(v, str) else v
        if not isinstance(items, list):
            return items
        for index, item in enumerate(items):
            if not isinstance(item, str):
                raise ValueError(f"{env} item {index} must be a string")
            if info.field_name == "allowed_origins":
                if normalize_origin(item) is None or item.rstrip("/").count("/") != 2:
                    raise ValueError(
                        f"{env} item {index} is not an origin (the value is not shown here): use "
                        "scheme://host[:port] with http or https and no path, e.g. "
                        "https://app.example.com"
                    )
            elif any(ch.isspace() or ch in "/@?#" or not ch.isprintable() for ch in item):
                raise ValueError(
                    f"{env} item {index} is not a host name (the value is not shown here): use "
                    "a host name or IP literal with an optional port, e.g. mcp.example.com or "
                    "mcp.example.com:3000"
                )
        return items

    @field_validator("oauth_write_scope", mode="before")
    @classmethod
    def _write_scope(cls, v: object) -> object:
        """Empty means unset; otherwise one RFC 6749 scope token."""
        if v is None or (isinstance(v, str) and not v.strip()):
            return ""
        if (
            not isinstance(v, str)
            or not _utf8_encodable(v)
            or any(ch not in _SCOPE_CHARS for ch in v)
        ):
            raise ValueError(
                "MCP_OAUTH_WRITE_SCOPE is not an OAuth scope token (the value is not shown "
                "here): printable ASCII with no space, '\"' or '\\'; give exactly one scope"
            )
        return v

    @field_validator("oauth_issuer", "oauth_jwks_uri", "oauth_base_url", mode="before")
    @classmethod
    def _url_setting(cls, v: object, info: ValidationInfo) -> object:
        """Empty means unset; otherwise an absolute http(s) URL with a host (a JWKS URI
        may carry a query string), the error naming the variable."""
        if v is None or (isinstance(v, str) and not v.strip()):
            return ""
        env = f"MCP_{str(info.field_name).upper()}"
        if not isinstance(v, str):
            raise ValueError(f"{env} must be a string URL")
        problem = api_base_url_problem(v, allow_query=info.field_name == "oauth_jwks_uri")
        if problem is not None:
            raise ValueError(
                f"{env} must be an absolute http(s) URL such as https://auth.example.com/: "
                f"it {problem}"
            )
        if info.field_name == "oauth_jwks_uri":
            from urllib.parse import urlsplit

            parts = urlsplit(v)
            if parts.scheme.lower() == "http" and not _is_loopback_host(parts.hostname or ""):
                raise ValueError(
                    "MCP_OAUTH_JWKS_URI must use https:// for non-loopback hosts "
                    "(plain http:// is allowed only for loopback addresses such as "
                    "127.0.0.1, localhost, or [::1])"
                )
        return v

    @field_validator("oauth_algorithm", mode="before")
    @classmethod
    def _validate_algorithm(cls, v: object) -> object:
        """Empty means unset (RS256); otherwise one of :data:`OAUTH_ALGORITHMS`
        (case-sensitive, as JWT ``alg`` values are)."""
        if v is None or (isinstance(v, str) and not v.strip()):
            return "RS256"
        if v not in OAUTH_ALGORITHMS:
            raise ValueError(
                f"MCP_OAUTH_ALGORITHM must be one of {', '.join(OAUTH_ALGORITHMS)} (case-sensitive)"
            )
        return v

    @field_validator("oauth_audience", mode="before")
    @classmethod
    def _audience_setting(cls, v: object) -> object:
        """Keep a single audience opaque (including spaces); for comma-separated
        audiences, strip around commas and reject empty entries."""
        if v is None:
            return ""
        if not isinstance(v, str):
            raise ValueError("MCP_OAUTH_AUDIENCE must be a string")
        if not _utf8_encodable(v):
            raise ValueError("MCP_OAUTH_AUDIENCE is not encodable as UTF-8")
        if any(unicodedata.category(ch) == "Cc" for ch in v):
            raise ValueError("MCP_OAUTH_AUDIENCE contains a control character")
        if "," in v:
            parts = [part.strip() for part in v.split(",")]
            if any(not part for part in parts):
                raise ValueError("MCP_OAUTH_AUDIENCE contains an empty entry")
        return v

    def oauth_audiences(self) -> str | list[str]:
        """Expected JWT audience(s): list when comma-separated, else the opaque string."""
        if "," in self.oauth_audience:
            return [part.strip() for part in self.oauth_audience.split(",")]
        return self.oauth_audience

    @field_validator("tls_certfile", "tls_keyfile", "tls_ca_certs", "tls_crl_file", mode="before")
    @classmethod
    def _text_setting(cls, v: object, info: ValidationInfo) -> object:
        """Empty means unset; otherwise UTF-8 text with no control character and no
        surrounding whitespace, the error naming the variable."""
        if v is None or (isinstance(v, str) and not v.strip()):
            return ""
        env = f"MCP_{str(info.field_name).upper()}"
        if not isinstance(v, str):
            raise ValueError(f"{env} must be a string")
        problem = text_setting_problem(v)
        if problem is not None:
            raise ValueError(f"{env} {problem}")
        return v

    @field_validator("cache_ttl", mode="before")
    @classmethod
    def _validate_cache_ttl(cls, v: object) -> object:
        if v is None or (isinstance(v, str) and v.strip() == ""):
            return 300
        ttl = whole_number(v)
        if ttl is None:
            ttl = _negative_whole_number(v)
        if ttl is None or ttl < 0:
            raise ValueError(
                "UNIFI_MCP_CACHE_TTL must be a whole number of seconds, 0 or greater, "
                "written with ASCII digits only (no sign, '_' or decimal point); "
                "0 sends ttlMs 0 (do not reuse)"
            )
        return ttl

    @field_validator("auth_mode", mode="before")
    @classmethod
    def _validate_auth_mode(cls, v: object) -> object:
        if v is None or (isinstance(v, str) and not v.strip()):
            return None
        valid = ("none", "bearer", "oauth")
        # Case-insensitive, edge whitespace ignored (like every enumerated setting).
        value = v.strip().lower() if isinstance(v, str) else v
        if value not in valid:
            raise ValueError(f"MCP_AUTH_MODE must be one of {', '.join(valid)} (case-insensitive)")
        return value

    @field_validator("tls_mode", mode="before")
    @classmethod
    def _validate_tls_mode(cls, v: object) -> object:
        if v is None or (isinstance(v, str) and not v.strip()):
            return "none"
        valid = ("none", "https", "mtls")
        # Case-insensitive, edge whitespace ignored (like every enumerated setting).
        value = v.strip().lower() if isinstance(v, str) else v
        if value not in valid:
            raise ValueError(f"MCP_TLS_MODE must be one of {', '.join(valid)} (case-insensitive)")
        return value

    @field_validator("tls_cert_reqs", mode="before")
    @classmethod
    def _validate_cert_reqs(cls, v: object) -> object:
        if v is None or (isinstance(v, str) and not v.strip()):
            return None
        valid = ("none", "optional", "required")
        # Case-insensitive, edge whitespace ignored (like every enumerated setting).
        value = v.strip().lower() if isinstance(v, str) else v
        if value not in valid:
            raise ValueError(
                f"MCP_TLS_CERT_REQS must be one of {', '.join(valid)} (case-insensitive)"
            )
        return value

    @field_validator("http_max_concurrency", "sse_max_connections", mode="before")
    @classmethod
    def _validate_positive_cap(cls, v: object, info: ValidationInfo) -> object:
        default = 256 if info.field_name == "http_max_concurrency" else 64
        env = f"MCP_{str(info.field_name).upper()}"
        if v is None or (isinstance(v, str) and not v.strip()):
            return default
        parsed = whole_number(v)
        if parsed is None or parsed < 1:
            raise ValueError(f"{env} must be a positive whole number (1 or greater)")
        return parsed

    @model_validator(mode="before")
    @classmethod
    def _resolve_file_secrets(cls, data: object) -> object:
        """Resolve ``MCP_BEARER_TOKEN_FILE`` and ``MCP_TLS_KEY_PASSWORD_FILE`` once per process."""
        if not isinstance(data, dict):
            return data
        resolved = dict(data)
        credential_providers.resolve_file_secrets(resolved, _TRANSPORT_FILE_SECRETS)
        return resolved

    @property
    def bearer_tokens(self) -> tuple[str, ...]:
        """Configured non-empty bearer tokens, primary first."""
        return tuple(t for t in (self.bearer_token, self.bearer_token_secondary) if t)

    @field_validator("tls_min_version", mode="before")
    @classmethod
    def _validate_tls_min_version(cls, v: object) -> object:
        if v is None or (isinstance(v, str) and not v.strip()):
            return "1.2"
        valid = ("1.2", "1.3")
        value = v.strip().lower() if isinstance(v, str) else v
        if value not in valid:
            raise ValueError(
                f"MCP_TLS_MIN_VERSION must be one of {', '.join(valid)} (case-insensitive)"
            )
        return value

    @field_validator("tls_allowed_cns", mode="before")
    @classmethod
    def _validate_tls_allowed_cns(cls, v: object) -> object:
        if v is None or (isinstance(v, str) and not v.strip()):
            return []
        items = [item.strip() for item in v.split(",")] if isinstance(v, str) else v
        if not isinstance(items, list):
            return items
        out: list[str] = []
        for index, item in enumerate(items):
            if not isinstance(item, str):
                raise ValueError(f"MCP_TLS_ALLOWED_CNS item {index} must be a string")
            cleaned = item.strip()
            if (
                not cleaned
                or not _utf8_encodable(cleaned)
                or any(unicodedata.category(ch) == "Cc" for ch in cleaned)
            ):
                raise ValueError(
                    f"MCP_TLS_ALLOWED_CNS item {index} must be a non-empty UTF-8 Common Name "
                    "with no control characters"
                )
            out.append(cleaned)
        return out

    @field_validator("tls_allowed_sans", mode="before")
    @classmethod
    def _validate_tls_allowed_sans(cls, v: object) -> object:
        if v is None or (isinstance(v, str) and not v.strip()):
            return []
        items = [item.strip() for item in v.split(",")] if isinstance(v, str) else v
        if not isinstance(items, list):
            return items
        out: list[str] = []
        for index, item in enumerate(items):
            if not isinstance(item, str):
                raise ValueError(f"MCP_TLS_ALLOWED_SANS item {index} must be a string")
            normalized = normalize_san_entry(item)
            if normalized is None:
                raise ValueError(
                    f"MCP_TLS_ALLOWED_SANS item {index} is invalid (the value is not shown here): "
                    "use DNS:<host>, URI:<uri>, IP:<addr>, or email:<addr>"
                )
            out.append(normalized)
        return out

    @field_validator("tls_allowed_fingerprints", mode="before")
    @classmethod
    def _validate_tls_allowed_fingerprints(cls, v: object) -> object:
        if v is None or (isinstance(v, str) and not v.strip()):
            return []
        items = [item.strip() for item in v.split(",")] if isinstance(v, str) else v
        if not isinstance(items, list):
            return items
        out: list[str] = []
        for index, item in enumerate(items):
            if not isinstance(item, str):
                raise ValueError(f"MCP_TLS_ALLOWED_FINGERPRINTS item {index} must be a string")
            normalized = normalize_sha256_fingerprint(item)
            if normalized is None:
                raise ValueError(
                    f"MCP_TLS_ALLOWED_FINGERPRINTS item {index} is not a valid SHA-256 "
                    "fingerprint (the value is not shown here): use 64 hex chars (optional "
                    "sha256: prefix or colons) or a 43-char base64url x5t#S256 thumbprint"
                )
            out.append(normalized)
        return out

    @field_validator("oauth_require_mtls_binding", mode="before")
    @classmethod
    def _validate_oauth_require_mtls_binding(cls, v: object) -> object:
        if v is None or (isinstance(v, str) and not v.strip()):
            return False
        return parse_bool(v, "MCP_OAUTH_REQUIRE_MTLS_BINDING")

    @field_validator("health_port", mode="before")
    @classmethod
    def _validate_health_port(cls, v: object) -> object:
        if v is None or (isinstance(v, str) and not v.strip()):
            return None
        port = whole_number(v)
        if port is None or port < 1 or port > 65535:
            raise ValueError(
                "MCP_HEALTH_PORT must be a whole TCP port number from 1 to 65535, "
                "written with ASCII digits only"
            )
        return port

    @model_validator(mode="wrap")
    @classmethod
    def _reject_explicit_tls_min_version_without_tls(
        cls, data: Any, handler: ModelWrapValidatorHandler[MCPTransportSettings]
    ) -> MCPTransportSettings:
        explicit = False
        if isinstance(data, dict):
            for key in ("tls_min_version", "MCP_TLS_MIN_VERSION"):
                if key in data:
                    raw = data[key]
                    if raw is not None and not (isinstance(raw, str) and not raw.strip()):
                        explicit = True
        obj = handler(data)
        if explicit and obj.tls_mode == "none":
            raise ValueError(
                "MCP_TLS_MIN_VERSION applies only when MCP_TLS_MODE is 'https' or 'mtls' "
                "(resolved tls_mode='none'); unset it, or set MCP_TLS_MODE=https or mtls"
            )
        return obj

    # --- Cross-field, fail-closed resolution + reconciliation ----------------
    @model_validator(mode="after")
    def _resolve_and_validate(self) -> MCPTransportSettings:
        # Credential values are checked as configured (never stripped); the message names
        # the variable and never shows the value.
        problems = []
        if self.bearer_token:
            problem = credential_problem(self.bearer_token, "header")
            if problem:
                problems.append(_credential_error("MCP_BEARER_TOKEN", problem))
        if self.bearer_token_secondary:
            problem = credential_problem(self.bearer_token_secondary, "header")
            if problem:
                problems.append(_credential_error("MCP_BEARER_TOKEN_SECONDARY", problem))
        if self.tls_key_password:
            problem = credential_problem(self.tls_key_password, "password")
            if problem:
                problems.append(_credential_error("MCP_TLS_KEY_PASSWORD", problem))
        if problems:
            raise ValueError("; ".join(problems))
        # Backward-compat: resolve an unset auth_mode from configured bearer tokens.
        if self.auth_mode is None:
            self.auth_mode = (
                "bearer" if (self.bearer_token or self.bearer_token_secondary) else "none"
            )

        # Bearer requires a non-empty primary shared secret (fail-closed: an empty token
        # would build a verifier whose only valid credential is the empty string, and a
        # secondary token alone has no primary rotation anchor).
        if self.auth_mode == "bearer" and not self.bearer_token:
            raise ValueError(
                "auth_mode='bearer' requires a non-empty MCP_BEARER_TOKEN shared secret"
            )

        # Fail-closed: bearer token variables outside bearer mode (none or oauth) would
        # silently ignore a configured credential while the operator believes bearer auth
        # guards the listener.
        if self.auth_mode != "bearer":
            stray_bearer = [
                env
                for env, value in (
                    ("MCP_BEARER_TOKEN", self.bearer_token),
                    ("MCP_BEARER_TOKEN_SECONDARY", self.bearer_token_secondary),
                )
                if value
            ]
            if stray_bearer:
                verb = "applies" if len(stray_bearer) == 1 else "apply"
                pronoun = "it" if len(stray_bearer) == 1 else "them"
                raise ValueError(
                    f"{', '.join(stray_bearer)} {verb} only to MCP_AUTH_MODE=bearer (resolved "
                    f"auth_mode={self.auth_mode!r}); set MCP_AUTH_MODE=bearer, or unset {pronoun}"
                )

        # OAuth requires a complete resource-server descriptor (fail-closed).
        if self.auth_mode == "oauth":
            required = {
                "MCP_OAUTH_ISSUER": self.oauth_issuer,
                "MCP_OAUTH_JWKS_URI": self.oauth_jwks_uri,
                "MCP_OAUTH_AUDIENCE": self.oauth_audience,
                "MCP_OAUTH_BASE_URL": self.oauth_base_url,
            }
            missing = [name for name, value in required.items() if not value]
            if missing:
                raise ValueError(
                    "auth_mode='oauth' requires "
                    + ", ".join(required)
                    + "; missing: "
                    + ", ".join(missing)
                )
            # Default the advertised authorization servers to the issuer.
            if not self.oauth_authorization_servers:
                self.oauth_authorization_servers = [self.oauth_issuer]
        elif self.oauth_write_scope:
            # Fail-closed: a write scope with no OAuth token to read it from would
            # silently leave writes open to every caller.
            raise ValueError(
                "MCP_OAUTH_WRITE_SCOPE applies only to MCP_AUTH_MODE=oauth (resolved "
                f"auth_mode={self.auth_mode!r}); unset it, or set MCP_AUTH_MODE=oauth"
            )
        else:
            # Fail-closed: an OAuth setting outside oauth mode is ignored, so the server
            # would start with bearer or no authentication while the operator believes
            # OAuth guards it (an unset or misspelled MCP_AUTH_MODE).
            stray = [
                env
                for env, value in (
                    ("MCP_OAUTH_ISSUER", self.oauth_issuer),
                    ("MCP_OAUTH_JWKS_URI", self.oauth_jwks_uri),
                    ("MCP_OAUTH_AUDIENCE", self.oauth_audience),
                    ("MCP_OAUTH_BASE_URL", self.oauth_base_url),
                    ("MCP_OAUTH_REQUIRED_SCOPES", self.oauth_required_scopes),
                    ("MCP_OAUTH_AUTHORIZATION_SERVERS", self.oauth_authorization_servers),
                    ("MCP_OAUTH_ALGORITHM", self.oauth_algorithm != "RS256"),
                )
                if value
            ]
            if stray:
                raise ValueError(
                    f"{', '.join(stray)} apply only to MCP_AUTH_MODE=oauth (resolved "
                    f"auth_mode={self.auth_mode!r}), so the server would start without "
                    "OAuth authentication; set MCP_AUTH_MODE=oauth, or unset them"
                )

        # HTTPS/mTLS require a server cert + key; mTLS additionally a client CA.
        if self.tls_mode in ("https", "mtls"):
            missing = [
                name
                for name, value in (
                    ("MCP_TLS_CERTFILE", self.tls_certfile),
                    ("MCP_TLS_KEYFILE", self.tls_keyfile),
                )
                if not value
            ]
            if missing:
                raise ValueError(
                    f"tls_mode={self.tls_mode!r} requires MCP_TLS_CERTFILE and "
                    f"MCP_TLS_KEYFILE; missing: {', '.join(missing)}"
                )
        if self.tls_mode == "mtls":
            if not self.tls_ca_certs:
                raise ValueError(
                    "tls_mode='mtls' requires MCP_TLS_CA_CERTS (client CA bundle for "
                    "verifying client certificates)"
                )
            # Fail-closed: mTLS exists to verify client certs. Allowing
            # tls_cert_reqs='none' would silently turn the client-cert check off
            # while still advertising mTLS, so reject the combination outright.
            # (Unset defaults to CERT_REQUIRED in build_uvicorn_config.)
            if self.tls_cert_reqs == "none":
                raise ValueError(
                    "tls_mode='mtls' is incompatible with MCP_TLS_CERT_REQS='none' — "
                    "mTLS must verify client certificates; use 'optional' or 'required'"
                )
        else:
            mtls_only = [
                env
                for env, value in (
                    ("MCP_TLS_CRL_FILE", self.tls_crl_file),
                    ("MCP_TLS_ALLOWED_CNS", self.tls_allowed_cns),
                    ("MCP_TLS_ALLOWED_SANS", self.tls_allowed_sans),
                    ("MCP_TLS_ALLOWED_FINGERPRINTS", self.tls_allowed_fingerprints),
                )
                if value
            ]
            if mtls_only:
                raise ValueError(
                    f"{', '.join(mtls_only)} apply only to MCP_TLS_MODE=mtls (resolved "
                    f"tls_mode={self.tls_mode!r}); set MCP_TLS_MODE=mtls, or unset them"
                )

        if self.oauth_require_mtls_binding and (
            self.auth_mode != "oauth" or self.tls_mode != "mtls"
        ):
            raise ValueError(
                "MCP_OAUTH_REQUIRE_MTLS_BINDING requires MCP_AUTH_MODE=oauth and "
                f"MCP_TLS_MODE=mtls (resolved auth_mode={self.auth_mode!r}, "
                f"tls_mode={self.tls_mode!r})"
            )

        # fail-closed: auth/TLS are HTTP-only. Reconcile the MCP_* selectors with the
        # FASTMCP_* transport namespace and fail closed on the stdio footgun.
        transport = _resolved_fastmcp_transport()
        if self.health_port is not None:
            if transport == "stdio":
                raise ValueError(
                    "FastMCP transport is 'stdio' but MCP_HEALTH_PORT is set. "
                    "MCP_HEALTH_PORT applies to HTTP transports only — set "
                    "FASTMCP_TRANSPORT=streamable-http (or sse), or unset MCP_HEALTH_PORT"
                )
            if not self.health_route:
                raise ValueError(
                    "MCP_HEALTH_PORT requires MCP_HEALTH_ROUTE=on; enable MCP_HEALTH_ROUTE "
                    "or unset MCP_HEALTH_PORT"
                )

        if transport == "stdio" and (self.auth_mode != "none" or self.tls_mode != "none"):
            active = [
                f"{name}={value!r}"
                for name, value in (("auth_mode", self.auth_mode), ("tls_mode", self.tls_mode))
                if value != "none"
            ]
            raise ValueError(
                "FastMCP transport is 'stdio' but "
                f"{', '.join(active)} is set. "
                "Auth and TLS apply to HTTP transports only — set "
                "FASTMCP_TRANSPORT=streamable-http (or sse), or clear "
                "MCP_AUTH_MODE/MCP_BEARER_TOKEN/MCP_BEARER_TOKEN_SECONDARY and MCP_TLS_MODE"
            )
        return self


def _json_type(value: object) -> str:
    """The JSON type name of a decoded value (never the value itself)."""
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int | float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    if value is None:
        return "null"
    return type(value).__name__


class Settings(BaseSettings):
    """Top-level settings loaded from environment variables."""

    # hide_input_in_errors: a validation error must never echo the input, which for this
    # model includes every API key value. Empty or whitespace means unset, for every
    # setting (see _StrictEnvSource).
    model_config = SettingsConfigDict(
        env_prefix="UNIFI_",
        env_nested_delimiter="__",
        hide_input_in_errors=True,
        env_ignore_empty=True,
    )

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        return _strict_sources(settings_cls, init_settings)

    api_base_url: str = Field(
        default="https://api.ui.com",
        description="UniFi Site Manager API base URL.",
    )
    api_keys: list[APIKeyConfig] = Field(
        default_factory=list,
        description="List of API key configs. Set via UNIFI_API_KEY for single key.",
    )
    api_key: str = Field(
        default="",
        repr=False,
        description="Single API key shorthand. Used when api_keys is empty.",
    )
    api_key_file: str | None = Field(
        default=None,
        repr=False,
        description="Absolute path of a file holding the single API key (UNIFI_API_KEY_FILE), "
        "read once at startup; trailing line breaks are removed. Set exactly one of "
        "UNIFI_API_KEY, UNIFI_API_KEY_FILE or UNIFI_API_KEY_COMMAND.",
    )
    api_key_command: str | None = Field(
        default=None,
        repr=False,
        description="Helper command whose standard output is the single API key "
        "(UNIFI_API_KEY_COMMAND), run once at startup without a shell: POSIX-quoted words, "
        "the first an absolute path or a name on PATH. Trailing line breaks are removed.",
    )
    api_keys_file: str | None = Field(
        default=None,
        repr=False,
        description="Absolute path of a file holding the UNIFI_API_KEYS JSON list "
        "(UNIFI_API_KEYS_FILE), read once at startup. Set exactly one of UNIFI_API_KEYS, "
        "UNIFI_API_KEYS_FILE or UNIFI_API_KEYS_COMMAND.",
    )
    api_keys_command: str | None = Field(
        default=None,
        repr=False,
        description="Helper command whose standard output is the UNIFI_API_KEYS JSON list "
        "(UNIFI_API_KEYS_COMMAND), run once at startup without a shell, like "
        "UNIFI_API_KEY_COMMAND.",
    )
    cache_ttl_seconds: int = Field(
        default=900,
        ge=0,
        description="TTL for host/site registry cache (default 15 min).",
    )
    cache_max_hosts: int = Field(
        default=512,
        ge=1,
        description="Max entries in the hosts TTLCache (default 512).",
    )
    cache_max_sites: int = Field(
        default=2048,
        ge=1,
        description="Max entries in the sites TTLCache (default 2048).",
    )
    max_concurrency: int = Field(
        default=10,
        ge=1,
        description="Max concurrent requests for cross-site aggregation.",
    )
    connector_max_rpm: int = Field(
        default=95,
        ge=1,
        le=100,
        description="Max requests sent to one Fabric connector console in any 60 seconds "
        "(1-100, default 95). The connector answers HTTP 429 above 100 per minute per "
        "console; writes start only 5 below this cap.",
    )
    request_timeout_seconds: None = Field(
        default=None,
        description="Removed setting. Leave unset: UniFi HTTP calls await completion "
        "or cancellation without an elapsed-time deadline.",
    )
    paginate_max_pages: int | None = Field(
        default=None,
        ge=1,
        description="Hard cap on pages drained per list call; query_traffic_flows and "
        "export_traffic_flows are exempt and always drain every page. "
        "Unset by default — stall detection is the primary safeguard. "
        "Set UNIFI_PAGINATE_MAX_PAGES to a generous number (e.g. 100000) if desired. "
        "Bound a traffic-flow call with body.pageSize instead.",
    )
    log_level: str = Field(
        default="INFO",
        description="Logging level for the server. Accepts standard Python logging levels: "
        "DEBUG, INFO, WARNING, ERROR, CRITICAL. Logs go to stderr only — no file handlers. "
        "Request/response bodies are not logged, except that with the audit log on, a "
        "failed write logs the first 2 KB of the upstream error body at WARNING, "
        "scrubbed and with credential fields masked.",
    )
    redact_secrets: bool = Field(
        default=False,
        description="Opt-in credential redaction for responses. Env: UNIFI_REDACT_SECRETS. "
        "Default OFF: the server is a faithful pass-through and returns upstream "
        "responses verbatim (byte-identical to prior behaviour). Set to a truthy value "
        "(1/true/yes/on/t/y) to mask documented credential fields in every tool "
        "response: an explicit list of exact key names (x_passphrase, x_password, "
        "passphrase, password, secret, token, RADIUS secrets, WPA/cert key material), "
        "string values under keys ending in _api_key, _private_key, _secret, _token, "
        "_password or "
        "_passphrase, and string values under hidden x_ credential fields (x_ keys "
        "ending in key, psk, passphrase, password, passwd, secret, token or signature, "
        "except x_has_ flags). Matching is case-insensitive and anchored to the key.",
    )
    audit_log: str = Field(
        default="",
        description="Opt-in audit-log file path for ALL write/action operations. "
        "Env: UNIFI_AUDIT_LOG. Unset/empty by default: no audit file is written and the request "
        "path is byte-identical to today. When set to a path, every write attempt at the shared "
        "HTTP chokepoint appends a structured record (timestamp, method, resolved path, outcome, "
        "status). The API key value is never recorded; the request body only at "
        "UNIFI_AUDIT_LEVEL=debug, with credential fields masked.",
    )
    audit_log_format: str = Field(
        default="json",
        description="Format of the audit stream. Env: UNIFI_AUDIT_LOG_FORMAT. One of "
        '"json" (default, one canonical JSON object per line) or "text" (key=value line), '
        "case-insensitive; any other value fails at startup listing the formats.",
    )
    audit_sink: str = Field(
        default="",
        description="Audit stream sink. Env: UNIFI_AUDIT_SINK. One of none, stderr, file or "
        "remote. Unset means file when UNIFI_AUDIT_LOG is set and none otherwise. file "
        "requires UNIFI_AUDIT_LOG; none or stderr with UNIFI_AUDIT_LOG set fails at "
        "startup. remote with UNIFI_AUDIT_LOG also writes the local file first.",
    )
    audit_level: str = Field(
        default="normal",
        description="Audit stream level. Env: UNIFI_AUDIT_LEVEL. off (only the two policy "
        "records), normal (default, metadata only) or debug (adds scrubbed request bodies "
        "and call arguments).",
    )
    audit_calls: bool = Field(
        default=False,
        description="Per-call audit records. Env: UNIFI_AUDIT_CALLS. Off by default; when on, "
        "every tool call writes one call record (or one error record when it fails).",
    )
    audit_log_mode: str = Field(
        default="0600",
        description="Permission bits of a NEW audit file. Env: UNIFI_AUDIT_LOG_MODE. 0600 "
        "(default, owner only) or 0640 (owner plus group read). An existing file keeps its "
        "mode.",
    )
    audit_remote_url: str = Field(
        default="",
        repr=False,
        description="Collector endpoint of the remote audit sink. Env: UNIFI_AUDIT_REMOTE_URL. "
        "Required when UNIFI_AUDIT_SINK=remote: an absolute https:// URL (http:// only with "
        "UNIFI_AUDIT_REMOTE_PLAINTEXT=true) with no user information, query string or "
        "fragment. Records are POSTed as NDJSON batches over TLS 1.3; output names only its "
        "scheme://host:port.",
    )
    audit_remote_plaintext: bool = Field(
        default=False,
        description="Plain HTTP for the remote audit sink. Env: UNIFI_AUDIT_REMOTE_PLAINTEXT. "
        "Off by default (TLS). true allows an http:// UNIFI_AUDIT_REMOTE_URL and requires the "
        "three TLS file settings unset; records then travel unencrypted and unauthenticated.",
    )
    audit_remote_ca_file: str = Field(
        default="",
        repr=False,
        description="PEM bundle of the CAs trusted for the collector certificate. Env: "
        "UNIFI_AUDIT_REMOTE_CA_FILE. Unset means the platform trust store; when set, only "
        "these CAs are trusted. Certificate and host-name verification are always on.",
    )
    audit_remote_cert_file: str = Field(
        default="",
        repr=False,
        description="PEM client certificate chain for mutual TLS to the collector. Env: "
        "UNIFI_AUDIT_REMOTE_CERT_FILE. Set together with UNIFI_AUDIT_REMOTE_KEY_FILE or not "
        "at all.",
    )
    audit_remote_key_file: str = Field(
        default="",
        repr=False,
        description="PEM private key (unencrypted) of UNIFI_AUDIT_REMOTE_CERT_FILE. Env: "
        "UNIFI_AUDIT_REMOTE_KEY_FILE. The server reads it per connection attempt and never "
        "logs its path or contents.",
    )
    audit_remote_max_attempts: int = Field(
        default=5,
        description="Delivery attempts per remote audit batch, the first included. Env: "
        "UNIFI_AUDIT_REMOTE_MAX_ATTEMPTS. Transport errors, 408, 429 and 5xx are retried; "
        "an exhausted or rejected batch is dropped and counted.",
    )
    audit_remote_retry_backoff_seconds: float = Field(
        default=1,
        description="Base b of the remote audit retry schedule: attempt n waits b*2^(n-2) "
        "seconds. Env: UNIFI_AUDIT_REMOTE_RETRY_BACKOFF_SECONDS. A number above 0.",
    )
    audit_remote_batch_max_records: int = Field(
        default=100,
        description="Most records in one remote audit batch. Env: "
        "UNIFI_AUDIT_REMOTE_BATCH_MAX_RECORDS.",
    )
    audit_remote_batch_max_bytes: int = Field(
        default=1048576,
        description="Most body bytes in one remote audit batch (each record plus its newline). "
        "Env: UNIFI_AUDIT_REMOTE_BATCH_MAX_BYTES. At least 1024; a larger record is dropped "
        "and counted.",
    )
    audit_remote_flush_interval_seconds: float = Field(
        default=1,
        description="Seconds between remote audit delivery rounds (each sends all buffered). "
        "Env: UNIFI_AUDIT_REMOTE_FLUSH_INTERVAL_SECONDS. A number above 0.",
    )
    audit_remote_buffer_max_records: int = Field(
        default=10000,
        description="Most unacknowledged remote audit records held in memory. Env: "
        "UNIFI_AUDIT_REMOTE_BUFFER_MAX_RECORDS. When full, the arriving record is dropped "
        "(drop-newest) and counted; tool calls are never blocked.",
    )
    audit_remote_buffer_max_bytes: int = Field(
        default=16777216,
        description="Most unacknowledged remote audit bytes held in memory. Env: "
        "UNIFI_AUDIT_REMOTE_BUFFER_MAX_BYTES.",
    )
    audit_hmac_identifiers: bool = Field(
        default=False,
        description="Pseudonymised identifiers in audit records. Env: "
        "UNIFI_AUDIT_HMAC_IDENTIFIERS. Off by default; when on, client MAC addresses and user "
        "identifiers are written as hmac:<32 hex> (HMAC-SHA256 under UNIFI_AUDIT_HMAC_KEY, "
        "which it requires), the same token for the same identifier, on every sink and in "
        "both formats.",
    )
    audit_hmac_key: SecretStr | None = Field(
        default=None,
        repr=False,
        description="Per-installation audit HMAC key (Code Mode argument audit and "
        "pseudonymised audit identifiers). Env: UNIFI_AUDIT_HMAC_KEY. Canonical unpadded "
        "base64url encoding of exactly 32 bytes. "
        "Required when UNIFI_TOOL_MODE=codemode or UNIFI_AUDIT_HMAC_IDENTIFIERS=true; "
        "every replica in one installation "
        "must receive the same operator-provisioned key.",
    )
    audit_hmac_key_file: str | None = Field(
        default=None,
        repr=False,
        description="Absolute path of a file holding the audit HMAC key "
        "(UNIFI_AUDIT_HMAC_KEY_FILE), read once at startup; trailing line breaks are removed. "
        "Mutually exclusive with UNIFI_AUDIT_HMAC_KEY.",
    )
    audit_chain: bool = Field(
        default=False,
        description="Opt-in tamper evidence for the JSON audit file. Env: UNIFI_AUDIT_CHAIN. "
        "Off by default (the audit stream is then byte-identical to 0.7.1). When on, every "
        "record carries a keyed HMAC-SHA256 hash chain (chain, seq, prev, mac) that "
        "unifi-fabric-audit-verify checks; requires UNIFI_AUDIT_LOG_FORMAT=json, the file "
        "sink and UNIFI_AUDIT_CHAIN_KEY. Tamper-evident, not tamper-proof.",
    )
    audit_chain_key: SecretStr | None = Field(
        default=None,
        repr=False,
        description="Audit hash-chain key. Env: UNIFI_AUDIT_CHAIN_KEY. Canonical unpadded "
        "base64url encoding of exactly 32 bytes, distinct from UNIFI_AUDIT_HMAC_KEY. "
        "Operator-provisioned; the server never generates, persists or logs it.",
    )
    audit_chain_key_file: str | None = Field(
        default=None,
        repr=False,
        description="Absolute path of a file holding the audit hash-chain key "
        "(UNIFI_AUDIT_CHAIN_KEY_FILE), read once at startup; trailing line breaks are removed. "
        "Mutually exclusive with UNIFI_AUDIT_CHAIN_KEY.",
    )
    tool_mode: Literal["full", "discovery", "codemode"] = Field(
        default="discovery",
        description="Tool catalog mode (UNIFI_TOOL_MODE): full advertises every selected tool; "
        "discovery advertises compact search, describe and registered-dispatch meta-tools; "
        "codemode (experimental, read-only, opt-in) advertises search_tools, describe_tool "
        "and execute, which runs a sandboxed Python script over the read tools.",
    )
    preload: str = Field(
        default="none",
        description="Tool families loaded at startup (UNIFI_PRELOAD): none (default) loads each "
        "family's tools on their first call; all loads every exposed family at startup; "
        "family:<id>[,<id>...] loads those families. Startup time and memory only: the "
        "advertised tools and schemas are the same in every value. The container image sets "
        "all. Empty means none; other values fail startup.",
    )
    background_tasks: Literal["off", "on"] = Field(
        default="off",
        description="MCP background tasks (UNIFI_BACKGROUND_TASKS): off (default) or on. On, a "
        "client that opts in to the io.modelcontextprotocol/tasks extension on a 2026-07-28 "
        "request may run search_across_sites, collect_network_incident_evidence and "
        "collect_protect_incident_evidence as a task it polls with tasks/get; every other "
        "client and tool runs synchronously, unchanged. Tasks are held in this process only. "
        "Empty means off; other values fail startup.",
    )
    write_policy: str | None = Field(
        default=None,
        description="Global write policy (UNIFI_WRITE_POLICY): allow (default), dry-run or deny. "
        "dry-run returns a labelled preview for every write without sending it; deny refuses "
        "every write tool and write route before any upstream call (write_denied). "
        "Case-sensitive; a blank value fails startup.",
    )
    write_exceptions: str | None = Field(
        default=None,
        description="Per-family and per-tool write exceptions (UNIFI_WRITE_EXCEPTIONS): one "
        "semicolon list of <target>=deny or <target>=dry-run, the target family:<family-id> or "
        "tool:<public-name>, e.g. family:protect=deny;tool:fabric_connector_post=dry-run. The "
        "strictest of the global policy and every matching exception wins (allow < dry-run < "
        "deny); there is no allow exception. Unset means none; a blank value fails startup.",
    )
    family_allow: str | None = Field(
        default=None,
        description="Tool-family allowlist (UNIFI_FAMILY_ALLOW): a comma set of family IDs "
        "(unifi_fabric.families.ALL_FAMILIES), default (every family except carrier), or "
        "standalone all (every family, carrier included). Unset enables the default families "
        "and excludes carrier; set UNIFI_FAMILY_ALLOW=default,carrier or UNIFI_FAMILY_ALLOW=all "
        "to opt in to Carrier Fabric. Tools of other families are not registered. The meta tools "
        "are never removed. A blank value fails startup.",
    )
    exclude: str | None = Field(
        default=None,
        description="Exclusions (UNIFI_EXCLUDE): one comma list of family:<id>, tool:<name>, "
        "module:<module> (a sub-area module, unifi_fabric.catalog.membership.modules(); a "
        "module can span families: network_services_proxy holds network, vpn, devices and "
        "firewall tools, network_dpi_policy network and firewall tools), "
        "source:<selector> (unifi_fabric.api_sources.valid_selectors(), case-sensitive) and "
        "unofficial (every tool whose primary API source is private). Excluded tools are not "
        "registered; no token removes a meta tool. Unset means none; a blank value fails "
        "startup.",
    )

    @field_validator("write_policy", "write_exceptions", "family_allow", "exclude", mode="before")
    @classmethod
    def _policy_setting(cls, v: object, info: ValidationInfo) -> object:
        """Checked at load with the startup grammar (:mod:`unifi_fabric.policy`); the message
        names the setting, never the value. ``tool:`` targets are checked for form here and
        against the registered catalog at server startup."""
        if v is None:
            return None
        env = _env_name(str(info.field_name))
        if not isinstance(v, str):
            raise ValueError(f"{env} must be a string")
        from .policy import StartupRefusal, operator_policy

        try:
            operator_policy({env: v}, None)
        except StartupRefusal as exc:
            # The message starts with the startup token, the one line a refusal prints.
            raise ValueError(f"{exc.token}: {exc.message}") from None
        return v

    @field_validator("request_timeout_seconds", mode="before")
    @classmethod
    def _retired_request_deadline(cls, _value: object) -> None:
        """Fail clearly rather than silently accepting an obsolete deadline knob.

        Like every settings error, the message ends without a period: the startup line
        appends ``. See docs/CONFIGURATION.md`` to it.
        """
        if _value is not None and (not isinstance(_value, str) or _value.strip()):
            raise ValueError(
                "UNIFI_REQUEST_TIMEOUT_SECONDS setting removed; delete it "
                "from configuration. Requests await completion or cancellation"
            )
        return None

    @field_validator(*_BOOL_FIELDS, mode="before")
    @classmethod
    def _bool_setting(cls, v: object, info: ValidationInfo) -> object:
        """Empty means unset; otherwise an accepted boolean spelling, else an error
        naming the variable and listing the accepted values."""
        if isinstance(v, str) and not v.strip():
            raise PydanticUseDefault()
        return _parse_bool(v, _env_name(str(info.field_name)))

    @field_validator("log_level", mode="before")
    @classmethod
    def _log_level(cls, v: object) -> object:
        """Empty means unset (INFO); otherwise one of the standard levels."""
        if v is None or (isinstance(v, str) and not v.strip()):
            raise PydanticUseDefault()
        level = str(v).strip().upper()
        if level not in LOG_LEVELS:
            raise ValueError(
                f"UNIFI_LOG_LEVEL must be one of {', '.join(LOG_LEVELS)} (case-insensitive)"
            )
        return level

    @field_validator("audit_log_format", mode="before")
    @classmethod
    def _audit_log_format(cls, v: object) -> object:
        """Empty means unset (json); otherwise one of the formats, else fail fast."""
        if v is None or (isinstance(v, str) and not v.strip()):
            raise PydanticUseDefault()
        fmt = str(v).strip().lower()
        if fmt not in AUDIT_LOG_FORMATS:
            raise ValueError(
                f"UNIFI_AUDIT_LOG_FORMAT must be one of {', '.join(AUDIT_LOG_FORMATS)} "
                f"(case-insensitive)"
            )
        return fmt

    @field_validator("audit_sink", "audit_level", "audit_log_mode", mode="before")
    @classmethod
    def _audit_choice(cls, v: object, info: ValidationInfo) -> object:
        """Empty means unset; otherwise one of the listed values, else fail fast."""
        if v is None or (isinstance(v, str) and not v.strip()):
            return (
                ""
                if info.field_name == "audit_sink"
                else ("normal" if info.field_name == "audit_level" else "0600")
            )
        choices, env = {
            "audit_sink": (AUDIT_SINKS, "UNIFI_AUDIT_SINK"),
            "audit_level": (AUDIT_LEVELS, "UNIFI_AUDIT_LEVEL"),
            "audit_log_mode": (AUDIT_LOG_MODES, "UNIFI_AUDIT_LOG_MODE"),
        }[info.field_name or ""]
        value = str(v).strip()
        value = value if info.field_name == "audit_log_mode" else value.lower()
        if value not in choices:
            raise ValueError(f"{env} must be one of {', '.join(choices)}")
        return value

    @model_validator(mode="after")
    def _audit_sink_matches_path(self) -> Settings:
        """file needs a path; none or stderr with a path set is a contradiction."""
        path = (self.audit_log or "").strip()
        if self.audit_sink == "file" and not path:
            raise ValueError("UNIFI_AUDIT_SINK=file requires UNIFI_AUDIT_LOG (a file path)")
        if self.audit_sink in ("none", "stderr") and path:
            raise ValueError(
                f"UNIFI_AUDIT_SINK={self.audit_sink} conflicts with UNIFI_AUDIT_LOG; unset one"
            )
        return self

    @field_validator(*_AUDIT_BOOL_FIELDS, mode="before")
    @classmethod
    def _audit_bool_setting(cls, v: object, info: ValidationInfo) -> object:
        """The boolean parser of every switch (empty means unset)."""
        if isinstance(v, str) and not v.strip():
            raise PydanticUseDefault()
        return _parse_bool(v, _env_name(str(info.field_name)))

    @field_validator(*_AUDIT_POSITIVE_FLOATS, mode="before")
    @classmethod
    def _audit_positive_float(cls, v: object, info: ValidationInfo) -> object:
        """Empty means unset; otherwise a finite number above 0 (never echoed)."""
        if isinstance(v, str) and not v.strip():
            raise PydanticUseDefault()
        env, why = _env_name(str(info.field_name)), _AUDIT_POSITIVE_FLOATS[str(info.field_name)]
        number: float | None = None
        if isinstance(v, int | float) and not isinstance(v, bool):
            number = float(v)
        elif isinstance(v, str) and v.strip().isascii():
            try:
                number = float(v.strip())
            except ValueError:
                number = None
        if number is None or not 0 < number < float("inf"):
            raise ValueError(
                f"{env} must be a number of seconds above 0 written with ASCII digits; "
                f"{why}; the value is not shown here"
            )
        return number

    @field_validator("audit_remote_url", *_AUDIT_REMOTE_FILES, mode="before")
    @classmethod
    def _audit_remote_text(cls, v: object, info: ValidationInfo) -> object:
        """Empty means unset; otherwise UTF-8 text with no control character."""
        if v is None or (isinstance(v, str) and not v.strip()):
            return ""
        env = _env_name(str(info.field_name))
        if not isinstance(v, str):
            raise ValueError(f"{env} must be text")
        problem = text_setting_problem(v)
        if problem is not None:
            raise ValueError(f"{env} {problem}")
        return v

    @model_validator(mode="after")
    def _audit_remote_sink(self) -> Settings:
        """The remote sink's settings checked as one contract at startup; a remote setting
        without UNIFI_AUDIT_SINK=remote is refused (it would ship nothing). Messages name
        settings, never a value."""
        from .audit_remote import RemoteConfig, RemoteConfigError

        remote_fields = sorted(
            name
            for name in self.model_fields_set
            if name.startswith("audit_remote_")
            and getattr(self, name) != type(self).model_fields[name].default
        )
        if self.audit_sink != "remote":
            if remote_fields:
                raise ValueError(
                    f"{_env_name(remote_fields[0])} is set but UNIFI_AUDIT_SINK is not remote; "
                    "set UNIFI_AUDIT_SINK=remote or unset it"
                )
            return self
        if self.audit_log_format != "json":
            raise ValueError("UNIFI_AUDIT_SINK=remote requires UNIFI_AUDIT_LOG_FORMAT=json")
        try:
            RemoteConfig.from_settings(self)
        except RemoteConfigError as exc:
            raise ValueError(str(exc)) from None
        return self

    @model_validator(mode="after")
    def _audit_identifiers_need_key(self) -> Settings:
        if self.audit_hmac_identifiers and self.audit_hmac_key is None:
            raise ValueError(
                "UNIFI_AUDIT_HMAC_IDENTIFIERS=true requires UNIFI_AUDIT_HMAC_KEY "
                "(canonical unpadded base64url for 32 bytes)"
            )
        return self

    @field_validator("audit_log", mode="before")
    @classmethod
    def _audit_log_path(cls, v: object) -> object:
        """Empty means unset (no audit file); otherwise a path that is UTF-8 text with no
        control character and no surrounding whitespace."""
        if v is None or (isinstance(v, str) and not v.strip()):
            return ""  # the default; validated defaults must not raise UseDefault (recursion)
        if not isinstance(v, str):
            raise ValueError("UNIFI_AUDIT_LOG must be a file path")
        problem = text_setting_problem(v)
        if problem is not None:
            raise ValueError(f"UNIFI_AUDIT_LOG {problem}")
        return v

    @field_validator("audit_hmac_key", "audit_chain_key", mode="before")
    @classmethod
    def _audit_hmac_key(cls, value: object, info: ValidationInfo) -> SecretStr | None:
        """Validate key shape without ever echoing the key in an error."""
        if value is None or (isinstance(value, str) and not value.strip()):
            return None
        message = (
            f"{_env_name(str(info.field_name))} must be canonical unpadded base64url for 32 bytes"
        )
        if isinstance(value, SecretStr):
            text = value.get_secret_value()
        elif isinstance(value, str):
            text = value
        else:
            raise ValueError(message)
        if _AUDIT_HMAC_KEY_RE.fullmatch(text) is None:
            raise ValueError(message)
        try:
            raw = base64.b64decode(text + "=", altchars=b"-_", validate=True)
        except (binascii.Error, ValueError):
            raise ValueError(message) from None
        canonical = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
        if len(raw) != 32 or canonical != text:
            raise ValueError(message)
        return SecretStr(text)

    @model_validator(mode="after")
    def _audit_chain_requirements(self) -> Settings:
        """The chain key is never the Code Mode key; the chain needs its key, the JSON
        format and the file sink. Messages name settings, never a value."""
        chain_key, hmac_key = self.audit_chain_key, self.audit_hmac_key
        if (
            chain_key is not None
            and hmac_key is not None
            and hmac.compare_digest(
                chain_key.get_secret_value().encode("ascii"),
                hmac_key.get_secret_value().encode("ascii"),
            )
        ):
            raise ValueError(
                "UNIFI_AUDIT_CHAIN_KEY must differ from UNIFI_AUDIT_HMAC_KEY; "
                "provision a distinct key for each"
            )
        if not self.audit_chain:
            return self
        if chain_key is None:
            raise ValueError("UNIFI_AUDIT_CHAIN=true requires UNIFI_AUDIT_CHAIN_KEY")
        if self.audit_log_format != "json":
            raise ValueError("UNIFI_AUDIT_CHAIN=true requires UNIFI_AUDIT_LOG_FORMAT=json")
        path = (self.audit_log or "").strip()
        sink = self.audit_sink or ("file" if path else "none")
        # remote with UNIFI_AUDIT_LOG writes the file first and ships a copy: the chain
        # covers the file.
        if sink != "file" and not (sink == "remote" and path):
            raise ValueError(
                "UNIFI_AUDIT_CHAIN=true requires the file sink: set UNIFI_AUDIT_LOG "
                "(UNIFI_AUDIT_SINK unset or file)"
            )
        return self

    @field_validator("preload", mode="before")
    @classmethod
    def _preload(cls, value: object) -> str:
        from .catalog.deferred import parse_preload

        text = "" if value is None else str(value).strip()
        if not text:
            return "none"
        parse_preload(text)
        return text

    @field_validator("background_tasks", mode="before")
    @classmethod
    def _background_tasks(cls, value: object) -> str:
        if value is None or (isinstance(value, str) and not value.strip()):
            return "off"
        if isinstance(value, str) and value.strip().lower() in {"off", "on"}:
            return value.strip().lower()
        raise ValueError("UNIFI_BACKGROUND_TASKS must be on or off")

    @field_validator("tool_mode", mode="before")
    @classmethod
    def _tool_mode(cls, value: object) -> str:
        if value is None or (isinstance(value, str) and not value.strip()):
            return "discovery"
        if isinstance(value, str) and value.strip().lower() in {"discovery", "full", "codemode"}:
            return value.strip().lower()
        raise ValueError("UNIFI_TOOL_MODE must be one of discovery, full, codemode")

    @model_validator(mode="after")
    def _code_mode_requires_audit_hmac_key(self) -> Settings:
        if self.tool_mode == "codemode" and self.audit_hmac_key is None:
            raise ValueError("UNIFI_AUDIT_HMAC_KEY is required when UNIFI_TOOL_MODE=codemode")
        return self

    def audit_chain_key_bytes(self) -> bytes | None:
        """Decoded audit hash-chain key, passed to the audit stream only."""
        if self.audit_chain_key is None:
            return None
        text = self.audit_chain_key.get_secret_value()
        return base64.b64decode(text + "=", altchars=b"-_", validate=True)

    def audit_hmac_key_bytes(self) -> bytes | None:
        """Decoded Code Mode audit key, passed through lifecycle wiring only."""
        if self.audit_hmac_key is None:
            return None
        text = self.audit_hmac_key.get_secret_value()
        return base64.b64decode(text + "=", altchars=b"-_", validate=True)

    @field_validator("api_base_url", mode="before")
    @classmethod
    def _api_base_url(cls, v: object) -> object:
        """Empty means unset; otherwise an absolute http(s) URL with a host and no user
        info, query, fragment or whitespace (the value is not echoed)."""
        if v is None or (isinstance(v, str) and not v.strip()):
            raise PydanticUseDefault()
        url = str(v)
        problem = api_base_url_problem(url)
        if problem is not None:
            raise ValueError(
                "UNIFI_API_BASE_URL must be an absolute http(s) URL such as "
                f"https://api.ui.com: it {problem} (unset or empty keeps that default)"
            )
        return url

    @model_validator(mode="before")
    @classmethod
    def _resolve_audit_file_secrets(cls, data: object) -> object:
        """Resolve ``UNIFI_AUDIT_HMAC_KEY_FILE`` and ``UNIFI_AUDIT_CHAIN_KEY_FILE`` once per
        process, independent of ``UNIFI_KEY_MODE``."""
        if not isinstance(data, dict):
            return data
        resolved = dict(data)
        credential_providers.resolve_file_secrets(resolved, _AUDIT_FILE_SECRETS)
        return resolved

    @model_validator(mode="before")
    @classmethod
    def _resolve_key_providers(cls, data: object) -> object:
        """Resolve the trusted startup key providers into ``api_key`` / ``api_keys``.

        ``UNIFI_API_KEY_FILE`` / ``UNIFI_API_KEY_COMMAND`` and ``UNIFI_API_KEYS_FILE`` /
        ``UNIFI_API_KEYS_COMMAND`` come only from this model's own input (the server's
        environment or constructor), once per process; conflicts are refused before any
        file is read or helper run (:mod:`unifi_fabric.credential_providers`). Under
        ``UNIFI_KEY_MODE=header`` the configured keys are ignored, so no provider is read.
        """
        mode = os.environ.get("UNIFI_KEY_MODE")
        # Providers run only in the default mode: header mode reads none, and an invalid
        # mode must be refused by the startup check before any helper runs.
        if not isinstance(data, dict) or (mode is not None and mode != "environment"):
            return data
        resolved = dict(data)
        credential_providers.resolve_into(resolved)
        return resolved

    def configured_key_providers(self) -> list[str]:
        """The key provider settings configured (variable names, never values)."""
        return credential_providers.configured_providers(
            {field: getattr(self, field) for field in credential_providers.FIELD_OF.values()}
        )

    @field_validator("api_keys", mode="before")
    @classmethod
    def _api_keys_shape(cls, v: object) -> object:
        """UNIFI_API_KEYS must be a list of key objects; name the variable and format.

        Only the JSON type of a bad entry is reported, never its content.
        """
        if v is None:
            raise PydanticUseDefault()
        if not isinstance(v, list):
            raise ValueError(
                f"UNIFI_API_KEYS must be {API_KEYS_FORMAT} (got a JSON {_json_type(v)})"
            )
        for index, item in enumerate(v):
            if isinstance(item, APIKeyConfig):
                continue
            if not isinstance(item, dict):
                raise ValueError(
                    f'UNIFI_API_KEYS entry {index} must be an object with a string "key" '
                    f"(got a JSON {_json_type(item)}); expected {API_KEYS_FORMAT}"
                )
            unknown_count = sum(k not in APIKeyConfig.model_fields for k in item)
            if unknown_count:
                raise ValueError(
                    f"UNIFI_API_KEYS[{index}] has {unknown_count} unknown field(s); "
                    f"the allowed fields are "
                    f"{', '.join(repr(k) for k in APIKeyConfig.model_fields)}. Remove or "
                    f"rename the field; expected {API_KEYS_FORMAT}"
                )
            if not isinstance(item.get("key"), str):
                raise ValueError(
                    f'UNIFI_API_KEYS entry {index} needs a string "key"; expected {API_KEYS_FORMAT}'
                )
        return v

    @field_validator(*_MIN_ONE_INTS, *_MIN_ZERO_INTS, mode="before")
    @classmethod
    def _bounded_int(cls, v: object, info: ValidationInfo) -> object:
        """Empty means unset; otherwise a whole number within the field's bound.

        The message names the environment variable, the bound and what an out-of-bound
        value would do, so startup fails fast and says how to fix it. The value received is
        never shown (a value set in the wrong variable may be a credential).
        """
        field = str(info.field_name)
        if v is None:
            # Only the optional page cap admits None (its default: no cap); the type
            # check rejects None for every other field. Defaults are validated too
            # (validate_default), so None must not be routed back to the default here.
            return v
        if isinstance(v, str) and not v.strip():
            raise PydanticUseDefault()
        if field in _MIN_ONE_INTS:
            floor, why = 1, _MIN_ONE_INTS[field]
        else:
            floor, why = 0, _MIN_ZERO_INTS[field]
        number = whole_number(v)
        if number is None:
            number = _negative_whole_number(v)
        if number is None:
            raise ValueError(
                f"{_env_name(field)} must be a whole number >= {floor} written with ASCII "
                "digits only (no sign, '_' separator, decimal point or non-ASCII digit); "
                f"{why}; the value is not shown here"
            )
        if number < floor:
            raise ValueError(
                f"{_env_name(field)} must be >= {floor}: {why}. "
                f"Set it to {floor} or more, or unset it for the default"
            )
        if field in _MAX_INTS and number > _MAX_INTS[field][0]:
            ceiling, ceiling_why = _MAX_INTS[field]
            raise ValueError(
                f"{_env_name(field)} must be <= {ceiling}: {ceiling_why}. "
                f"Set it to {ceiling} or less, or unset it for the default"
            )
        return number

    @model_validator(mode="after")
    def _valid_credentials(self) -> Settings:
        """Fail fast on an unusable API key or label, naming its position and never its value.

        ``UNIFI_API_KEY`` and every ``UNIFI_API_KEYS`` key must be printable ASCII with
        no whitespace (an HTTP header value); a key is never stripped, so a stray newline
        or space is reported instead of being silently sent or removed. Every
        ``UNIFI_API_KEYS`` entry needs a label that passes the ``key_label`` selector rule
        (non-empty, no control character, no surrounding whitespace; the error names
        ``UNIFI_API_KEYS[i].label``), and one key may not be configured under two labels
        (compared by fingerprint).
        """
        problems: list[str] = []
        if self.api_key:
            problem = credential_problem(self.api_key, "header")
            if problem:
                problems.append(_credential_error("UNIFI_API_KEY", problem))
        entries_by_fingerprint: dict[str, list[tuple[int, str]]] = {}
        for index, cfg in enumerate(self.api_keys):
            # The SAME selector rule key_label is checked with at call time, so every
            # label config accepts is selectable via key_label.
            label_reason = selector_reason(cfg.label)
            if label_reason is not None:
                problems.append(
                    f"UNIFI_API_KEYS[{index}].label {label_reason}. Give every key a unique "
                    "non-empty 'label' with no surrounding whitespace or control character "
                    "(labels select the key for key_label arguments)"
                )
            name = f"UNIFI_API_KEYS entry {index}"
            problem = credential_problem(cfg.key, "header")
            if problem:
                problems.append(_credential_error(f"the key of {name}", problem))
            elif label_reason is None:
                entries_by_fingerprint.setdefault(key_fingerprint(cfg.key), []).append(
                    (index, cfg.label)
                )
        for entries in entries_by_fingerprint.values():
            if len({label for _index, label in entries}) > 1:
                problems.append(
                    "UNIFI_API_KEYS configures the same key under different labels at entries "
                    + ", ".join(str(index) for index, _label in entries)
                    + ". Keep one entry per key (values are not shown here)"
                )
        if problems:
            raise ValueError("; ".join(problems))
        return self

    @model_validator(mode="after")
    def _unique_key_labels(self) -> Settings:
        """Fail fast when two API keys share a label.

        Keys are looked up and their HTTP clients cached by label, so a duplicate label
        would route one key's requests with another key's credential. The error lists the
        affected entry positions only, never a label or key value.
        """
        # Only UNIFI_API_KEYS can carry several keys (UNIFI_API_KEY is one 'default').
        # Labels already passed the selector rule, so duplicates are compared exactly.
        indices_by_label: dict[str, list[int]] = {}
        for index, cfg in enumerate(self.api_keys):
            indices_by_label.setdefault(cfg.label, []).append(index)
        duplicates = sorted(
            index for indices in indices_by_label.values() if len(indices) > 1 for index in indices
        )
        if duplicates:
            raise ValueError(
                "UNIFI_API_KEYS has duplicate key labels at entries "
                + ", ".join(str(index) for index in duplicates)
                + ". Give every key a unique 'label' (labels select the key for "
                "key_label arguments and route each request with that key)"
            )
        return self

    def get_key_configs(self) -> list[APIKeyConfig]:
        """Return resolved list of API key configs."""
        if self.api_keys:
            return self.api_keys
        if self.api_key:
            return [APIKeyConfig(key=self.api_key, label="default")]
        return []


#: ``UNIFI_*`` settings read outside the two settings models: the credential mode
#: (header or environment keys). Every other current setting is a field (or alias) of
#: :class:`Settings` or :class:`MCPTransportSettings`.
_DIRECT_SETTINGS: frozenset[str] = frozenset({"UNIFI_KEY_MODE"})

#: Variables of the maintainers' test harnesses (tests/, scripts/). The
#: server never reads them; they are tolerated so a live run that exports them into the
#: shell that starts the server does not refuse to start. They configure nothing here.
_HARNESS_VARIABLES: frozenset[str] = frozenset(
    {
        "UNIFI_MATRIX_API_KEY",
        "UNIFI_PAGINATION_PROFILE",
        "UNIFI_SCRUB_CORPUS_AGGREGATE",
        "UNIFI_SCRUB_CORPUS_EVIDENCE",
        "UNIFI_SCRUB_ORACLE_SLOW",
        "UNIFI_TEST_ALLOW_MUTATIONS",
        "UNIFI_TEST_AXIS_BATCH",
        "UNIFI_TEST_CONSOLE_ID",
        "UNIFI_TEST_DERIVED_BATCH",
        "UNIFI_TEST_HOST",
        "UNIFI_TEST_MAX_BATCH",
        "UNIFI_TEST_SELECTION_CACHE",
        "UNIFI_TEST_SELECTION_CACHE_DIR",
        "UNIFI_TEST_SITE",
    }
)

#: Variables the server reads only during the maintainers' live acceptance runs
#: (the shared send ceiling state file, the known-upstream route table, and the
#: opt-in transport handoff observer). Unset, they change nothing; they are not operator
#: settings, so they have no settings-model field or configuration-reference row.
_ACCEPTANCE_VARIABLES: frozenset[str] = frozenset(
    {
        "UNIFI_B15_OBSERVE_HANDOFF",
        "UNIFI_STAGEL_KNOWN_UPSTREAM",
        "UNIFI_STAGEL_SEND_STATE",
    }
)


def known_setting_names() -> frozenset[str]:
    """Every current ``UNIFI_*`` setting name: both settings models, their aliases, the
    settings read directly and the harness and acceptance-run variables. Any other
    ``UNIFI_*`` name in the environment is retired and refuses startup
    (:func:`unifi_fabric.policy.check_retired_settings`)."""
    names: set[str] = set(_DIRECT_SETTINGS) | _HARNESS_VARIABLES | _ACCEPTANCE_VARIABLES
    for model in (Settings, MCPTransportSettings):
        prefix = str(model.model_config.get("env_prefix") or "")
        for field_name, field in model.model_fields.items():
            alias = field.validation_alias
            if isinstance(alias, str):
                names.add(alias.upper())
            else:
                names.add(f"{prefix}{field_name}".upper())
    return frozenset(n for n in names if n.startswith("UNIFI_"))


def startup_gate(environ: Mapping[str, str] | None = None) -> None:
    """The one startup gate, run before any settings model loads.

    Refuses a retired (or non-canonically spelled) ``UNIFI_*`` name, then a blank or
    malformed policy setting (:mod:`unifi_fabric.policy` grammar; ``tool:`` targets are
    checked for form here and against the registered catalog in the server lifespan). A
    refusal prints its startup token as the last stderr line and exits 2; an unrecognized
    ``UNIFI_*`` name also prints the migration line before it.

    A start that passes prints one WARNING line when ``UNIFI_API_BASE_URL`` is plain
    ``http://`` to a host that is not loopback (:func:`api_base_url_warning`); the
    server still starts. The line is printed once per process.
    """
    from .policy import StartupRefusal, check_retired_settings, operator_policy

    env = os.environ if environ is None else environ
    try:
        check_retired_settings(env, known_setting_names())
        operator_policy(env, None)
    except StartupRefusal as exc:
        print(exc.stderr_text(), end="", file=sys.stderr, flush=True)
        raise SystemExit(2) from None
    warning = api_base_url_warning(env.get("UNIFI_API_BASE_URL") or "")
    if warning is not None and warning not in _startup_warned:
        _startup_warned.add(warning)
        print(f"unifi-fabric-mcp: {warning}", file=sys.stderr, flush=True)
