"""Opt-in credential redaction (public issue https://github.com/swkstudios/unifi-fabric-mcp-server/issues/26).

By default the server is a faithful pass-through: upstream responses are returned
verbatim and redaction is a no-op. When the operator sets ``UNIFI_REDACT_SECRETS``
to a truthy value, EVERY tool response has a DOCUMENTED, EXPLICIT set of credential
fields masked at one shared point before it leaves the server.

A key is a credential field when it matches one of three documented rules, all
case-insensitive and anchored (never a free substring search):

1. its exact name is in :data:`CREDENTIAL_FIELDS` (any value is masked, except null or
   the empty string, which hold nothing to mask), or in :data:`CREDENTIAL_STRING_FIELDS`
   and its value is a non-empty string;
2. it ends with a suffix in :data:`CREDENTIAL_SUFFIXES` (``google_maps_api_key``,
   ``wireguard_private_key``, ``utm_token``) and its value is a string;
3. it is a controller hidden ``x_`` field (not an ``x_has_`` presence flag) whose name
   ends with an ending in :data:`X_FIELD_CREDENTIAL_ENDINGS` (``x_authkey``,
   ``x_stripe_api_key``, ``x_ssh_sha512passwd``) and its value is a string;
4. it is a child key listed in :data:`CREDENTIAL_ITEM_FIELDS` for an object item of a
   list under a documented parent key (``pin_codes[].code``, the Protect external arm
   profile PINs), and its value is not null or the empty string. The item's other keys
   (the PIN's ``title``) are kept.

A pagination cursor (:data:`CURSOR_FIELDS`: ``nextToken``, ``page_token`` ...) is
never a credential field, under any rule.

Rules 2 and 3 never mask a boolean, number, null, object or list (a flag such as
``radius_macacl_empty_password: false`` is a setting, not a credential); containers are
recursed into instead. Every non-credential field is left byte-identical to the
unmasked response, except that a private-key block inside any string value (a PEM
``PRIVATE KEY`` block, an OpenVPN static key, an SSH2 or PuTTY private key,
:func:`mask_private_key_blocks`) is replaced by the mask whatever its key, and so is each
list item that continues a block an earlier item opens; the text around a block is kept
and a certificate is never masked.

Coverage is installed once, server-wide, by :func:`install_response_redaction`,
which wraps every registered tool's handler. The wrapper reads the flag at call
time: when redaction is disabled it returns the handler result unchanged (a
byte-identical pass-through with no transform), so the default output and the
pre-publish pass-through guard baseline are unaffected.

The reverse direction is handled in the client's single write path: a write body
field whose value is exactly :data:`REDACTION_MASK` is left out of the request only
when redaction is enabled (so a
redacted read fed back into an update never overwrites the stored secret with the
mask) and the dropped paths are reported on the tool result under
:data:`MASKED_FIELDS_KEY`. A write is refused if any remaining string contains the mask,
including a list element or a string with surrounding text
(:func:`unresolved_mask_paths`).
"""

from __future__ import annotations

import ast
import functools
import inspect
import json
import re
import sys
import unicodedata
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext

from .switches import env_flag

#: Replacement value substituted for a matched credential field.
REDACTION_MASK = "***REDACTED***"

#: Opt-in rule 1: documented explicit set of credential-class field names masked when
#: ``UNIFI_REDACT_SECRETS`` is enabled, whatever the value type. Matched
#: case-insensitively against the exact key name. Keep this list, the suffix and ``x_``
#: rules below and the docs/CONFIGURATION.md "Credential redaction" section in sync.
CREDENTIAL_FIELDS: frozenset[str] = frozenset(
    {
        # WLAN / wlanconf pre-shared keys and passwords
        "x_passphrase",
        "x_password",
        "x_iapp_key",
        "x_wep",
        "wpa_psk",
        "sae_psk",  # WPA3 SAE passwords (scalar or list), not an enable flag.
        "x_mesh_psk",
        # WPA-Enterprise / certificate key material
        "x_ca_crt",
        "x_ca_key",
        "x_certificate_crt",
        "x_certificate_key",
        "server_certificate_key",
        "x_private_key",
        "private_key",
        "privatekey",
        # RADIUS shared secrets
        "x_secret",
        "x_radius_secret",
        "radius_secret",
        # SSH / device management credentials (get_system_info, device settings)
        "x_ssh_password",
        "ssh_password",
        "x_ssh_sudopassword",
        "syslog_key",
        # VPN pre-shared keys / tunnel secrets (IPsec / L2TP / WireGuard)
        "x_ipsec_pre_shared_key",
        "ipsec_pre_shared_key",
        "pre_shared_key",
        "preshared_key",
        "presharedkey",
        "psk",
        "x_psk",
        # VPN client credentials (Classic networkconf vpn-client records: list_vpn_clients,
        # create_vpn_client / update_vpn_client bodies and dry-run previews)
        "x_wireguard_private_key",
        "x_openvpn_password",
        "openvpn_configuration",
        # The whole WireGuard client .conf (inline PrivateKey / PresharedKey lines) and the
        # standalone client pre-shared key (public issue #46).
        "wireguard_client_configuration_file",
        "wireguard_client_preshared_key",
        # API tokens / auth material / cloud access
        "api_token",
        "x_api_token",
        "api_key",
        "apikey",
        "device_auth",  # Cloud device authentication material, distinct from device_id.
        "auth_token",
        "x_auth_token",
        "access_token",
        "refresh_token",
        # Controller camelCase credential fields.
        "sharedsecret",
        "authserversecret",
        "wanpassword",
        "wireguardprivatekey",
        "wireguardclientconfigurationfile",
        "wireguardclientpresharedkey",
        "clientsecret",
        "bearertoken",
        "apitoken",
        "accesstoken",
        "refreshtoken",
        "radiussecret",
        "pppoepassword",
        "sshpassword",
        "devicepassword",  # Protect changeDevicePassword request/response credential.
        # Controller x_ aliases for the documented camelCase fields.
        "x_shared_secret",
        "x_auth_server_secret",
        "x_wan_password",
        "x_client_secret",
        "x_bearer_token",
        "x_access_token",
        "x_refresh_token",
        "x_pppoe_password",
        # Protect 7.4.96 external arm profile PIN (write-only; the profile reports has_pin)
        "pin_code",
        # Generic named credential fields (WLAN, Dynamic DNS, hotspot operator,
        # RADIUS account, settings objects)
        "passphrase",
        "password",
        "secret",
        "token",
    }
)


#: Opt-in rule 1, string values only: exact credential names (matched
#: case-insensitively) whose value is masked when it is a non-empty string. A boolean,
#: number, null, object or list under one of these names is left as is.
CREDENTIAL_STRING_FIELDS: frozenset[str] = frozenset(
    {
        "acctserversecret",  # RADIUS accounting server secret (acctServerSecret)
        "authtoken",  # authToken
        "hashedpassword",  # hashedPassword
        "wpapsk",  # WLAN pre-shared key (wpaPsk)
    }
)

#: Pagination cursors: never credential fields, whatever the rules above would say
#: (``page_token`` / ``next_token`` end with the ``_token`` suffix). Matched
#: case-insensitively against the exact key name.
CURSOR_FIELDS: frozenset[str] = frozenset(
    {
        "nexttoken",
        "next_token",
        "pagetoken",
        "page_token",
        "continuationtoken",
        "continuation_token",
    }
)

#: Opt-in rule 2: a key ending with one of these snake_case suffixes (case-insensitive)
#: is a credential when its value is a string. The underscore is part of the suffix, so
#: camelCase identifiers such as Protect ``profileToken`` (a stream-profile id) and
#: ``digitalInputTokens`` are never matched, and neither are ``token_count`` / ``key_id``.
CREDENTIAL_SUFFIXES: tuple[str, ...] = (
    "_api_key",
    "_private_key",
    "_secret",
    "_token",
    "_password",
    "_passphrase",
)

#: Opt-in rule 3: the controller prefixes its hidden fields with ``x_``; such a key is a
#: credential when its name ends with one of these (case-insensitive) and its value is a
#: string. Derived from :data:`CREDENTIAL_FIELDS` and the ``x_`` keys in
#: ``tests/fixtures/recorded``. Matched there: ``x_iapp_key``, ``x_authkey``,
#: ``x_inform_authkey``, ``x_vwirekey``, ``x_mgmt_key``, ``x_private_key``,
#: ``x_wireguard_private_key``, ``x_pregenerated_dh_key``, ``x_stripe_api_key``,
#: ``x_quickpay_apikey``, ``x_merchantwarrior_apikey``, ``x_authorize_transactionkey``,
#: ``x_mesh_psk``, ``x_element_psk``, ``x_passphrase``,
#: ``x_merchantwarrior_apipassphrase``, ``x_password``, ``x_paypal_password``,
#: ``x_ssh_password``, ``x_ssh_sha512passwd``, ``x_secret``, ``x_api_token``,
#: ``x_sso_token``, ``x_paypal_signature``; VPN clients (r18 list_vpn_clients /
#: create_vpn_client) add ``x_wireguard_private_key`` and ``x_openvpn_password``.
#: Left verbatim: identifiers and flags (``x_ssh_username``, ``x_paypal_username``,
#: ``x_quickpay_merchantid``,
#: ``x_quickpay_agreementid``, ``x_authorize_loginid``, ``x_ippay_terminalid``,
#: ``x_merchantwarrior_merchantuuid``, ``x_mesh_essid``, ``x_element_essid``,
#: ``x_ssh_enabled``, ``x_ssh_bind_wildcard``, ``x_ssh_auth_password_enabled``,
#: ``x_aes_gcm``), public material (``x_certificate_pem``, ``x_certificate_arn``,
#: ``x_ssh_keys`` authorized public keys, ``x_ssh_hostkey_fingerprint``) and ``x_has_``
#: presence flags (``x_has_ssh_hostkey``).
X_FIELD_CREDENTIAL_ENDINGS: tuple[str, ...] = (
    "key",
    "psk",
    "passphrase",
    "password",
    "passwd",
    "secret",
    "token",
    "signature",
)

#: Opt-in rule 4: credential keys nested in the object items of a documented list. The
#: key is the list's field name and the value the item keys whose value is masked (any
#: value but null or the empty string, as rule 1); both matched case-insensitively. The
#: child names are too generic to be credentials anywhere else (``code`` is also an
#: error or country code), so they are masked only inside these lists. Keep this table
#: and the docs/CONFIGURATION.md "Credential redaction" section in sync.
CREDENTIAL_ITEM_FIELDS: dict[str, frozenset[str]] = {
    # Protect 7.4.114 externalArmProfileRequest / externalArmProfilePatch pin_codes:
    # [{title, code}], code a 4-digit PIN that arms and disarms the profile.
    "pin_codes": frozenset({"code"}),
}


def _mask_credential_items(key: Any, value: Any) -> Any:
    """``value`` with rule 4 applied to its own object items, when ``key`` names a list.

    Only the listed child keys of each object item are replaced; every other key, item
    and value is kept as it is, for the caller's own walk to recurse into. The input is
    never mutated.
    """
    children = CREDENTIAL_ITEM_FIELDS.get(key.lower()) if isinstance(key, str) else None
    if not children or not isinstance(value, list | tuple):
        return value
    items = [
        {
            child: REDACTION_MASK
            if isinstance(child, str) and child.lower() in children and not _is_empty(field)
            else field
            for child, field in item.items()
        }
        if isinstance(item, dict)
        else item
        for item in value
    ]
    return items if isinstance(value, list) else tuple(items)


def _is_pattern_credential_key(lowered: str) -> bool:
    """Rules 2 and 3 on an already lower-cased key (value type checked by the caller)."""
    if lowered.endswith(CREDENTIAL_SUFFIXES):
        return True
    return (
        lowered.startswith("x_")
        and not lowered.startswith("x_has_")
        and lowered.endswith(X_FIELD_CREDENTIAL_ENDINGS)
    )


def is_credential_field(key: Any) -> bool:
    """Return True if ``key`` names a credential field under any documented rule.

    This classifies the key only. :func:`redact_credentials` masks a rule 2 or 3 match
    only when its value is a string; callers that inspect values apply the same gate.
    """
    if not isinstance(key, str):
        return False
    lowered = key.lower()
    if lowered in CURSOR_FIELDS:
        return False
    return (
        lowered in CREDENTIAL_FIELDS
        or lowered in CREDENTIAL_STRING_FIELDS
        or _is_pattern_credential_key(lowered)
    )


def _is_empty(value: Any) -> bool:
    """True for a value that holds nothing to mask: null or the empty string."""
    return value is None or value == ""


def _should_mask(key: Any, value: Any) -> bool:
    """True when ``key: value`` is masked under ``UNIFI_REDACT_SECRETS``."""
    if not isinstance(key, str):
        return False
    lowered = key.lower()
    if lowered in CURSOR_FIELDS:
        return False
    if lowered in CREDENTIAL_FIELDS or lowered in CREDENTIAL_STRING_FIELDS:
        # Rule 1 (exact names): a null or empty value holds nothing to mask.
        if _is_empty(value):
            return False
        return lowered in CREDENTIAL_FIELDS or isinstance(value, str)
    return isinstance(value, str) and _is_pattern_credential_key(lowered)


def _may_mask_key(key: str) -> bool:
    """False when :func:`_should_mask` is False for ``key`` whatever its value."""
    lowered = key.lower()
    if lowered in CURSOR_FIELDS:
        return False
    return (
        lowered in CREDENTIAL_FIELDS
        or lowered in CREDENTIAL_STRING_FIELDS
        or _is_pattern_credential_key(lowered)
    )


#: Keys that name a field in a validation echo (``{"field": "x_passphrase", "value": v}``)
#: and the keys that carry its value. Lower case; matched case-insensitively.
_ECHO_NAME_KEYS = frozenset({"field", "fieldname", "field_name", "property", "parameter", "param"})
_ECHO_VALUE_KEYS = frozenset({"value", "rejectedvalue", "rejected_value", "invalidvalue"})


def _echoed_credential_keys(obj: dict) -> frozenset[Any]:
    """The value keys of ``obj`` to mask because a sibling names a credential field.

    An upstream validation error can echo a rejected credential as
    ``{"field": "x_passphrase", "value": "<v>"}``: the credential name is a value, not a
    key, so the key rules alone never see it.
    """
    named = [
        value
        for key, value in obj.items()
        if isinstance(key, str) and key.lower() in _ECHO_NAME_KEYS and isinstance(value, str)
    ]
    if not named:
        return frozenset()
    return frozenset(
        key
        for key, value in obj.items()
        if isinstance(key, str)
        and key.lower() in _ECHO_VALUE_KEYS
        and any(_should_mask(name, value) for name in named)
    )


#: A private-key block, from its BEGIN line through the END line of the same label:
#:
#: * a PEM ``PRIVATE KEY`` block of any type (plain, ``ENCRYPTED``, ``RSA``, ``EC``,
#:   ``DSA``, ``OPENSSH``, ``X9.42 DH``, a PGP ``PRIVATE KEY BLOCK``) or an OpenVPN static
#:   or tls-crypt-v2 key;
#: * an SSH2 (SSH.com, RFC 4716 style) private key with four-dash lines
#:   (``---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----``);
#: * a PuTTY ``.ppk`` private key, from its ``PuTTY-User-Key-File-`` header through the
#:   ``Private-Lines`` block and the ``Private-MAC`` line.
#:
#: A block whose END line is missing or differs runs to the end of the text: it is still
#: key material. The span between the lines is matched whatever its line endings or
#: escapes, so a block written into a JSON string inside a text body is found too. A
#: certificate, public key or certificate request never matches: those are public. The
#: labels are bounded, so the scan is linear in the text. The named ``*end`` groups are
#: set only when the block's own END line closed it.
_PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN (?P<label>(?:[A-Z0-9.]+ ){0,4}PRIVATE KEY(?: BLOCK)?"
    r"|OpenVPN Static key V[0-9]{1,3}|OpenVPN tls-crypt-v2 (?:client|server) key)-----"
    r".*?(?:(?P<end>-----END (?P=label)-----)|\Z)"
    r"|---- BEGIN (?P<ssh2>(?:[A-Z0-9.]+ ){0,4}PRIVATE KEY) ----"
    r".*?(?:(?P<ssh2end>---- END (?P=ssh2) ----)|\Z)"
    r"|PuTTY-User-Key-File-[0-9]{1,3}:.*?(?:(?P<ppkend>Private-MAC:[ \t]*[0-9A-F]*)|\Z)",
    re.DOTALL | re.IGNORECASE,
)

#: Cheap pre-check: text without any of these holds no private-key block.
_KEY_BLOCK_HINT = re.compile(r"----|PuTTY-User-Key-File-", re.IGNORECASE)


def _may_hold_key_block(text: str) -> bool:
    return _KEY_BLOCK_HINT.search(text) is not None


def mask_private_key_blocks(text: str) -> str:
    """``text`` with every private-key block replaced by :data:`REDACTION_MASK`.

    The text around each block is kept as it is, so an OpenVPN profile or a PEM bundle
    keeps its directives and certificates. ``text`` itself is returned when it holds no
    block. Used only on the ``UNIFI_REDACT_SECRETS`` paths.
    """
    if not _may_hold_key_block(text):
        return text
    masked, count = _PRIVATE_KEY_BLOCK.subn(REDACTION_MASK, text)
    return masked if count else text


def holds_private_key_block(text: str) -> bool:
    """True when ``text`` holds a private-key block (:func:`mask_private_key_blocks`)."""
    return _may_hold_key_block(text) and _PRIVATE_KEY_BLOCK.search(text) is not None


#: The END line of any private-key block :data:`_PRIVATE_KEY_BLOCK` opens, with the same
#: bounded labels; :func:`_open_block_end` names which one closes an open block.
_KEY_BLOCK_END = re.compile(
    r"-----END (?P<label>(?:[A-Z0-9.]+ ){0,4}PRIVATE KEY(?: BLOCK)?"
    r"|OpenVPN Static key V[0-9]{1,3}|OpenVPN tls-crypt-v2 (?:client|server) key)-----"
    r"|---- END (?P<ssh2>(?:[A-Z0-9.]+ ){0,4}PRIVATE KEY) ----"
    r"|(?P<ppk>Private-MAC:)",
    re.IGNORECASE,
)


def _open_block_end(text: str) -> tuple[str, str] | None:
    """The END line that closes a private-key block ``text`` opens but does not close.

    Returned as the :data:`_KEY_BLOCK_END` group and the case-folded label it must carry;
    ``None`` when ``text`` holds no block, or its last block is closed by its own END line.
    """
    if not _may_hold_key_block(text):
        return None
    last = None
    for last in _PRIVATE_KEY_BLOCK.finditer(text):  # noqa: B007 - only the last is needed
        pass
    if last is None or last["end"] or last["ssh2end"] or last["ppkend"]:
        return None
    if last["label"]:
        return "label", last["label"].casefold()
    if last["ssh2"]:
        return "ssh2", last["ssh2"].casefold()
    return "ppk", ""


def _closing_end(text: str, closing: tuple[str, str]) -> int | None:
    """Where the END line ``closing`` names ends in ``text``; ``None`` when it is absent."""
    group, label = closing
    for found in _KEY_BLOCK_END.finditer(text):
        value = found[group]
        if value is not None and (group == "ppk" or value.casefold() == label):
            return found.end()
    return None


def split_key_block_items(items: list[Any] | tuple[Any, ...]) -> frozenset[int]:
    """Indices of the list items that continue a private-key block an earlier item opens.

    A key written one line per list item leaves its body and END line in the items after
    the one holding its BEGIN line. When a string item opens a block without its END line,
    every following string item through the one holding that END line is a continuation;
    a non-string item, or the end of the list, ends the run. The opening item itself is
    masked by :func:`mask_private_key_blocks` (to its end); the continuations are masked
    whole by the callers. Used only on the ``UNIFI_REDACT_SECRETS`` paths.
    """
    continued: set[int] = set()
    closing: tuple[str, str] | None = None
    for index, item in enumerate(items):
        if not isinstance(item, str):
            closing = None
            continue
        rest = item
        if closing is not None:
            continued.add(index)
            end = _closing_end(item, closing)
            if end is None:
                continue
            # The text after the END line may open the next block.
            rest = item[end:]
        closing = _open_block_end(rest)
    return frozenset(continued)


def mask_private_key_blocks_in(obj: Any) -> Any:
    """``obj`` with :func:`mask_private_key_blocks` applied to every string value.

    Recurses through dicts, lists and tuples; keys and non-string values are kept. A list
    item that continues a key block an earlier item opens (:func:`split_key_block_items`)
    is masked whole. The same object is returned when nothing was masked, and the input is
    never mutated.
    """
    if isinstance(obj, str):
        return mask_private_key_blocks(obj)
    if isinstance(obj, dict):
        masked = {key: mask_private_key_blocks_in(value) for key, value in obj.items()}
        return masked if any(masked[key] is not value for key, value in obj.items()) else obj
    if isinstance(obj, list | tuple):
        continued = split_key_block_items(obj)
        items = [
            REDACTION_MASK if index in continued else mask_private_key_blocks_in(item)
            for index, item in enumerate(obj)
        ]
        if all(new is old for new, old in zip(items, obj, strict=True)):
            return obj
        return items if isinstance(obj, list) else tuple(items)
    return obj


def redact_credentials(obj: Any) -> Any:
    """Return a deep copy of ``obj`` with every documented credential field masked.

    Recurses through dicts, lists and tuples. The value of any key in
    :data:`CREDENTIAL_FIELDS`, and the string value of any key matching
    :data:`CREDENTIAL_SUFFIXES` or the ``x_`` rule, and each :data:`CREDENTIAL_ITEM_FIELDS`
    child of an item of its documented list, is replaced with
    :data:`REDACTION_MASK`, and every private-key block in any other string is masked
    (:func:`mask_private_key_blocks`, :func:`split_key_block_items`); all other keys and
    values are preserved unchanged. The input object is never mutated.
    """
    if isinstance(obj, dict):
        echoed = _echoed_credential_keys(obj)
        return {
            k: (
                REDACTION_MASK
                if k in echoed or _should_mask(k, v)
                else redact_credentials(_mask_credential_items(k, v))
            )
            for k, v in obj.items()
        }
    if isinstance(obj, list | tuple):
        continued = split_key_block_items(obj)
        items = [
            REDACTION_MASK if index in continued else redact_credentials(item)
            for index, item in enumerate(obj)
        ]
        return items if isinstance(obj, list) else tuple(items)
    if isinstance(obj, str):
        return mask_private_key_blocks(obj)
    return obj


#: How many enclosing string layers the error-text mask decodes (a repr of JSON-encoded
#: JSON is 3); deeper text goes to the fail-closed scan as it is.
_ERROR_KEY_DEPTH = 6
#: Maximum fallback escape-decoding iterations; scan the result of every iteration.
_ERROR_ESCAPE_ITERATIONS = 128
_ERROR_WITHHELD = (
    "upstream error withheld: it contained credential-shaped content (UNIFI_REDACT_SECRETS)"
)
#: The work one :func:`mask_error_text` call may do, in characters scanned or parsed per
#: input character (plus a floor for short texts). Ordinary messages use a small
#: multiple; only shapes built to defeat the scans reach it.
_ERROR_WORK_PER_CHAR = 64
_ERROR_WORK_FLOOR = 1 << 16
_ERROR_OVER_BUDGET = (
    "error text withheld: it is too large or too deeply structured to mask within the "
    "work bound (UNIFI_REDACT_SECRETS)"
)
#: The work left in the current :func:`mask_error_text` call (None outside one).
_error_work: ContextVar[list[int] | None] = ContextVar("unifi_error_mask_work", default=None)


class _MaskBudgetExceeded(Exception):
    """The masking work bound was reached: the whole text is withheld (fail closed)."""


def _charge(units: int) -> None:
    """Spend ``units`` of the current call's work budget; raise when it runs out."""
    left = _error_work.get()
    if left is None:
        return
    left[0] -= units
    if left[0] < 0:
        raise _MaskBudgetExceeded


#: The separator after a key token in the fallback scan, and a tool-header name.
_FALLBACK_SEPARATOR = re.compile(r"[\"']?\s*[:=]\s*")
_FALLBACK_TOOL_HEADER = re.compile(r"[\w.-]+':")
_FALLBACK_TOKEN = re.compile(r"[\w./@$+-]+")
_FALLBACK_SEGMENT = re.compile(r"[./@$+-]")
#: One JSON or Python string escape: ``\uXXXX``, ``\UXXXXXXXX``, ``\xXX``, ``\N{name}``,
#: an octal escape, or a backslash before any other character.
_KEY_ESCAPE = re.compile(
    r"\\(?:u(?P<u>[0-9A-Fa-f]{4})|U(?P<U>[0-9A-Fa-f]{8})|x(?P<x>[0-9A-Fa-f]{2})"
    r"|N\{(?P<name>[^}]*)\}|(?P<octal>[0-7]{1,3})|(?P<char>.))",
    re.DOTALL,
)
_KEY_SIMPLE_ESCAPES = {
    "a": "\a",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
}
#: The opening quote of a quoted value, with the backslashes its escape depth adds.
_ERROR_QUOTE = re.compile(r"\\*[\"']")
#: An unquoted value: a JSON scalar, a repr'd number or a bare ``k=v`` value.
_ERROR_BARE_VALUE = re.compile(r"[^\s,;&)\]}]+")
_ERROR_SCALARS: dict[str, Any] = {
    "null": None,
    "None": None,
    "true": True,
    "True": True,
    "false": False,
    "False": False,
}


def _quoted_value_end(text: str, start: int, quote: str) -> tuple[int, int]:
    """Find the closing quote at the enclosing representation's escape parity.

    Each enclosing string doubles the backslashes representing an escape. A closing
    quote can also follow any number of literal backslashes; only its delimiter's
    backslashes belong outside the masked content. An unclosed value runs to the end
    of the text.
    """
    depth, char = len(quote) - 1, quote[-1]
    escape_scale = depth + 1
    limit = len(text)
    cursor = start
    while (found := text.find(char, cursor, limit)) >= 0:
        first = found
        while first > start and text[first - 1] == "\\":
            first -= 1
        if (found - first - depth) % (2 * escape_scale) == 0:
            _charge(found + 1 - start)
            return found - depth, found + 1
        cursor = found + 1
    _charge(limit - start + 1)
    return limit, limit


def _unescape_key(key: str) -> str:
    """``key`` with one layer of JSON or Python string escapes decoded.

    Covers both grammars (``json.loads`` for a double-quoted key, a Python literal for a
    single-quoted one): ``\\uXXXX``, ``\\UXXXXXXXX``, ``\\xXX``, ``\\N{name}``, octal,
    the single-letter escapes and an escaped quote or backslash. Never evaluates code and
    never raises: an escape that does not decode is kept as written.
    """

    def decode(match: re.Match[str]) -> str:
        code = match.group("u") or match.group("U") or match.group("x")
        if code is not None:
            point = int(code, 16)
            return chr(point) if point <= sys.maxunicode else match.group()
        if (name := match.group("name")) is not None:
            try:
                return unicodedata.lookup(name)
            except KeyError:
                return match.group()
        if (octal := match.group("octal")) is not None:
            return chr(int(octal, 8))
        char = match.group("char")
        return _KEY_SIMPLE_ESCAPES.get(char, char)

    return _KEY_ESCAPE.sub(decode, key) if "\\" in key else key


def _bare_value(token: str) -> Any:
    """An unquoted value as the type it spells (``null`` -> None, ``12`` -> 12)."""
    if token in _ERROR_SCALARS:
        return _ERROR_SCALARS[token]
    try:
        return int(token)
    except ValueError:
        pass
    try:
        return float(token)
    except ValueError:
        return token


def _literal_end(text: str, start: int, unclosed: set[int] | None = None) -> int | None:
    """Scan one balanced literal with local quote and backslash state.

    Prose apostrophes never establish representation depth. Only completely
    parsed literals may decode an enclosing representation.

    A failed scan adds to ``unclosed`` every start it proves fails too: each bracket
    still open when it failed (a scan from it meets the same mismatch or the same end of
    text) and the quote it ended inside. A caller scanning many starts skips those, so
    a run of unclosed openers costs one scan, not one per opener.
    """
    stack: list[str] = []
    opened: list[int] = []
    quote = ""
    quote_at = -1
    cursor = start
    end = len(text)
    while cursor < end:
        char = text[cursor]
        if quote:
            if char == "\\":
                cursor += 2
                continue
            if char == quote:
                quote = ""
                if not stack:
                    _charge(cursor + 1 - start)
                    return cursor + 1
        elif char in "\"'":
            quote = char
            quote_at = cursor
        elif char in "{[(":
            stack.append({"{": "}", "[": "]", "(": ")"}[char])
            opened.append(cursor)
        elif char in "}])":
            if not stack or stack[-1] != char:
                break
            stack.pop()
            opened.pop()
            if not stack:
                _charge(cursor + 1 - start)
                return cursor + 1
        cursor += 1
    _charge(min(cursor, end) + 1 - start)
    if unclosed is not None:
        unclosed.update(opened)
        if quote:
            unclosed.add(quote_at)
    return None


def _mask_literal_value(value: Any, depth: int) -> Any:
    """Apply the shared predicate, including structures encoded inside strings."""
    if isinstance(value, dict):
        echoed = _echoed_credential_keys(value)
        return {
            key: REDACTION_MASK
            if key in echoed or _should_mask(key, item)
            else _mask_literal_value(_mask_credential_items(key, item), depth)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_mask_literal_value(item, depth) for item in value]
    if isinstance(value, tuple):
        return tuple(_mask_literal_value(item, depth) for item in value)
    if isinstance(value, str):
        return _mask_error_text(value, depth + 1)
    return value


def _split_string_container(value: str) -> bool:
    """Reject prose-string prefixes that end partway through a container.

    A complete encoded string is authoritative at its own escape layer. For
    prose, only the first container matters: its quoted values may contain
    arbitrary unmatched braces.
    """
    _charge(2 * len(value))
    try:
        json.loads(value)
        return False
    except ValueError:
        try:
            ast.literal_eval(value)
            return False
        except (ValueError, TypeError, SyntaxError, RecursionError):
            pass
    opening = re.search(r"[{\[(]", value)
    return opening is not None and _literal_end(value, opening.start()) is None


def _mask_embedded_json(text: str, depth: int) -> str:
    """Mask complete JSON/repr literals; leave other spans to the fallback.

    Never use raw_decode: accepting a prefix of a represented document can change
    its escape grammar and expose the remainder of a credential value.
    """
    literals: list[tuple[int, int, str]] = []
    unclosed: set[int] = set()
    position = 0
    while position < len(text):
        char = text[position]
        if char not in "{[(\"'" or (
            char in "\"'"
            and position
            and (text[position - 1].isalnum() or text[position - 1] == "\\")
        ):
            position += 1
            continue
        end = None if position in unclosed else _literal_end(text, position, unclosed)
        if end is None:
            position += 1
            continue
        span = text[position:end]
        _charge(2 * len(span))
        try:
            value = json.loads(span)
            is_json = True
        except ValueError:
            try:
                value = ast.literal_eval(span)
                is_json = False
            except (ValueError, TypeError, SyntaxError, RecursionError):
                position += 1
                continue
        if isinstance(value, str) and _split_string_container(value):
            # A prose quote can close inside a represented container. Test the
            # decoded layer, never raw nested offsets from another escape layer.
            position += 1
            continue
        if isinstance(value, str):
            _charge(len(value))
            try:
                inner = json.loads(value)
            except (ValueError, RecursionError):
                try:
                    inner = ast.literal_eval(value)
                except (ValueError, TypeError, SyntaxError, RecursionError):
                    position += 1
                    continue
            if not isinstance(inner, (dict, list, tuple, str)):
                position += 1
                continue
        masked = _mask_literal_value(value, depth)
        if masked != value:
            rendered = json.dumps(masked, ensure_ascii=False) if is_json else repr(masked)
            _charge(len(rendered))
            # Render before the quoting-agnostic final fallback scan.
            literals.append((position, end, rendered))
            position = end
        elif isinstance(value, (dict, list, tuple, str)):
            literals.append((position, end, span))
            position = end
        else:
            # A valid string may only be a prefix delimited by prose quotes.
            # Keep looking inside it for an independently complete structure.
            position += 1
    # Scan the FINAL rendering too, including every structured span. Descendants
    # such as bytes and sets may contain credential pairs that literal traversal
    # does not interpret; no enclosing container grants them an exemption.
    pieces: list[str] = []
    cursor = 0
    for first, end, rendered in literals:
        pieces.extend((text[cursor:first], rendered))
        cursor = end
    pieces.append(text[cursor:])
    return _fail_closed_error_text("".join(pieces))


def mask_error_text(text: str) -> str:
    """Error text with every credential field's value masked, whatever form carries it.

    The one boundary every tool error passes on its way to the client under
    ``UNIFI_REDACT_SECRETS`` (``server.SecretScrubMiddleware``); the per-site renderings
    (``client.upstream_error_value`` and friends) mask first, and this is the guarantee
    behind them. The keys are the documented credential fields (:func:`_should_mask`,
    the list :func:`redact_credentials` and ``route_secrets`` use). Every private-key
    block is masked first (:func:`mask_private_key_blocks`). The text is then masked
    in two passes:

    * :func:`_mask_embedded_json` finds every complete JSON or Python-repr literal in
      the text (an object, an array, a tuple, or a quoted string that encodes one, read
      through up to six enclosing string layers), masks the credential fields in it
      under the same type rules as a response and renders it back in place. The text
      around the literal and its other fields are kept, so a single-level JSON or repr
      diagnostic stays readable.
    * :func:`_fail_closed_error_text` then scans the result for a credential key that
      is followed by ``:`` or ``=`` (``password='v'``, ``api_key=v``, a ``"token": "v``
      pair of a truncated body): the key as written, decoded through its escape layers
      (``pass\\u0077ord``), and read from each later segment of a dotted or hyphenated
      name too (``service.password=v`` is read as ``password``). A value outside a
      complete literal has no reliable end, so the text from that key to the end of the
      message is replaced by the mask: identifiers and reasons after it are withheld.
      A message builder therefore puts a credential-named path or pair last. A quoted
      value that already is the mask is left alone, and a complete ``Error calling tool
      '<name>':`` header is not read as a key.

    Parser errors never escape this boundary. Masking is idempotent. The work is linear
    in the text: a text that would need more than :data:`_ERROR_WORK_PER_CHAR` steps per
    character is withheld whole (:data:`_ERROR_OVER_BUDGET`).
    """
    if not isinstance(text, str) or not text:
        return text
    # A private-key block is masked where it stands first, whatever form encloses it.
    text = mask_private_key_blocks(text)
    # Linear time: every scan and parse draws on one budget proportional to the text, and
    # a text that exhausts it is withheld whole, never returned partly masked.
    token = _error_work.set([_ERROR_WORK_FLOOR + _ERROR_WORK_PER_CHAR * len(text)])
    try:
        return _mask_error_text(text, 0)
    except _MaskBudgetExceeded:
        return _ERROR_OVER_BUDGET
    finally:
        _error_work.reset(token)


def _fail_closed_error_text(text: str) -> str:
    """Find credential tokens through escape layers and drop an uncertain suffix.

    Keep source offsets while decoding so an escaped key cannot hide the start
    of the unsafe span. Scan each level, including the final result, until a
    fixed point. Exhausting the decoding bound withholds the whole message.
    This fallback does not attempt to recover diagnostics.
    """
    decoded = text
    offsets = list(range(len(text)))
    earliest = len(text)
    for iteration in range(_ERROR_ESCAPE_ITERATIONS + 1):
        _charge(len(decoded))
        unclosed: set[int] = set()
        for token in _FALLBACK_TOKEN.finditer(decoded):
            # Only keys qualify; prose and longer tool identifiers are preserved.
            separator = _FALLBACK_SEPARATOR.match(decoded, token.end())
            if separator is None:
                continue
            if decoded.endswith(
                "Error calling tool '", 0, token.start()
            ) and _FALLBACK_TOOL_HEADER.match(decoded, token.start()):
                continue  # Only a complete, identifier-only tool header is exempt.
            value_start = separator.end()
            word = token.group()
            starts = [0, *(match.end() for match in _FALLBACK_SEGMENT.finditer(word))]
            _charge(sum(len(word) - start + 1 for start in starts))
            keys = [word[start:] for start in starts]
            if not any(_may_mask_key(key) for key in keys):
                continue  # _should_mask is False for these keys whatever the value.
            # Unless a narrower form below matches, the value runs to the end of the text.
            # _should_mask reads only its type and emptiness, so its first character (or
            # "" at the end) stands in for it: copying the rest of the text for every
            # token is quadratic in the number of tokens.
            value: Any = decoded[value_start : value_start + 1]
            if (quote := _ERROR_QUOTE.match(decoded, value_start)) is not None:
                last, end = _quoted_value_end(decoded, quote.end(), quote.group())
                if last != end:  # closed: the quoted content, already charged by the scan
                    quoted = decoded[quote.end() : last]
                    if quoted == REDACTION_MASK:
                        continue  # Proven masked value, not a trusted container span.
                    # Empty quoted values are valid; a third quote is ambiguous.
                    if quoted or not decoded.startswith(quote.group(), end):
                        value = quoted
            elif value_start < len(decoded) and decoded[value_start] in "{[(":
                literal_end = (
                    None
                    if value_start in unclosed
                    else _literal_end(decoded, value_start, unclosed)
                )
                if literal_end is not None:
                    _charge(literal_end - value_start)
                    try:
                        value = ast.literal_eval(decoded[value_start:literal_end])
                    except (ValueError, TypeError, SyntaxError, RecursionError):
                        pass
            elif (bare := _ERROR_BARE_VALUE.match(decoded, value_start)) is not None:
                _charge(bare.end() - value_start)
                value = _bare_value(bare.group())
            for start, key in zip(starts, keys, strict=True):
                if _should_mask(key, value):
                    earliest = min(earliest, offsets[token.start() + start])
        matches = list(_KEY_ESCAPE.finditer(decoded))
        if not matches:
            break
        parts: list[str] = []
        mapped: list[int] = []
        cursor = 0
        for match in matches:
            parts.append(decoded[cursor : match.start()])
            mapped.extend(offsets[cursor : match.start()])
            replacement = _unescape_key(match.group())
            parts.append(replacement)
            mapped.extend([offsets[match.start()]] * len(replacement))
            cursor = match.end()
        parts.append(decoded[cursor:])
        mapped.extend(offsets[cursor:])
        updated = "".join(parts)
        if updated == decoded:
            break
        if iteration == _ERROR_ESCAPE_ITERATIONS:
            # The final decoded level was scanned above. Further decoding is
            # unresolved, so even an apparently safe prefix cannot be trusted.
            return _ERROR_WITHHELD
        decoded, offsets = updated, mapped
    return text[:earliest] + REDACTION_MASK if earliest < len(text) else text


def _mask_error_text(text: str, depth: int) -> str:
    """Decode at most six enclosing strings; every failure uses the same guard."""
    try:
        if depth >= _ERROR_KEY_DEPTH:
            return _fail_closed_error_text(text)
        return _mask_embedded_json(text, depth)
    except _MaskBudgetExceeded:
        raise
    except Exception:
        try:
            return _fail_closed_error_text(text)
        except _MaskBudgetExceeded:
            raise
        except Exception:
            return REDACTION_MASK


#: Additive key on a write tool's result listing the body fields that held exactly
#: :data:`REDACTION_MASK` and were therefore left out of the upstream request.
MASKED_FIELDS_KEY = "_redactedFieldsNotSent"

#: Per tool call: the masked body-field paths the client dropped from its writes.
#: ``None`` outside a tool call (direct client use); the tool wrapper sets a fresh list.
_dropped_masked_fields: ContextVar[list[str] | None] = ContextVar(
    "unifi_dropped_masked_fields", default=None
)


_write_redaction: ContextVar[bool | None] = ContextVar("unifi_write_redaction", default=None)


def write_redaction_enabled() -> bool:
    """Use the enclosing tool/client setting, or the explicit environment opt-in."""
    enabled = _write_redaction.get()
    return env_flag("UNIFI_REDACT_SECRETS", False) if enabled is None else enabled


@contextmanager
def write_redaction_scope(enabled: bool) -> Iterator[None]:
    """Bind mask interpretation to the same setting as response redaction."""
    token = _write_redaction.set(enabled)
    try:
        yield
    finally:
        _write_redaction.reset(token)


class RedactionScopeMiddleware(Middleware):
    """Use the runtime setting for mask handling even before the tool handler runs."""

    def __init__(self, should_redact: Callable[[], bool]) -> None:
        self._should_redact = should_redact

    async def on_call_tool(
        self, context: MiddlewareContext[Any], call_next: CallNext[Any, Any]
    ) -> Any:
        with write_redaction_scope(self._should_redact()):
            return await call_next(context)


def drop_masked_fields(body: Any) -> tuple[Any, list[str]]:
    """Return ``(body without masked fields, dropped field paths)``.

    A read under ``UNIFI_REDACT_SECRETS`` returns credential fields as
    :data:`REDACTION_MASK`. Sending that object back to a write would overwrite the real
    secret with the literal mask, so every object field whose value is exactly the mask
    is left out of the request and the upstream keeps its stored value. Recurses through
    nested objects and lists; a list keeps every element (only object fields inside it
    are dropped). Paths are dotted with list indices in brackets (``radius.x_secret``,
    ``peers[0].private_key``). The input is never mutated; a body with no masked field
    is returned as the same object.
    """
    if not write_redaction_enabled():
        return body, []
    dropped: list[str] = []

    def walk(node: Any, path: str) -> Any:
        if isinstance(node, dict):
            out: dict[Any, Any] = {}
            changed = False
            for k, v in node.items():
                child = f"{path}.{k}" if path else str(k)
                if isinstance(v, str) and v == REDACTION_MASK:
                    dropped.append(child)
                    changed = True
                    continue
                new_v = walk(v, child)
                changed = changed or new_v is not v
                out[k] = new_v
            return out if changed else node
        if isinstance(node, list | tuple):
            items = [walk(item, f"{path}[{i}]") for i, item in enumerate(node)]
            if all(a is b for a, b in zip(items, node, strict=True)):
                return node
            return tuple(items) if isinstance(node, tuple) else items
        return node

    return walk(body, ""), dropped


def _shown_key(key: str) -> str:
    """``key`` when it is an explicit credential name (ASCII case variants), else ``<key>``."""
    names = CREDENTIAL_FIELDS | CREDENTIAL_STRING_FIELDS
    if key.isascii() and "[" not in key and "]" not in key and key.lower() in names:
        return key
    return "<key>"


def masked_field_path(path: str) -> str:
    """A dropped path for output: only explicit credential names may be echoed.

    Allow ASCII case variants of the explicit credential-name sets only. Suffix
    and x_ pattern matches, and every bracketed segment, are withheld. Raw paths
    stay internal so stored-secret readback can withdraw the right notice.
    """
    return ".".join(_shown_key(segment) for segment in path.split("."))


def unresolved_mask_paths(body: Any) -> list[str]:
    """Output paths of string values containing a mask that the write would send.

    Skip object fields holding exactly the mask because :func:`drop_masked_fields`
    drops them. Other string values containing :data:`REDACTION_MASK` require a real
    value, including a bare body or a list element. Return no paths with redaction off.
    Only explicit credential names and list indices appear in the output paths.
    """
    if not write_redaction_enabled():
        return []
    found: list[str] = []

    def walk(node: Any, path: str) -> None:
        if isinstance(node, str) and REDACTION_MASK in node:
            found.append(path or "body root")
        elif isinstance(node, dict):
            for key, value in node.items():
                if isinstance(value, str) and value == REDACTION_MASK:
                    continue
                shown = _shown_key(str(key))
                walk(value, f"{path}.{shown}" if path else shown)
        elif isinstance(node, list | tuple):
            for index, item in enumerate(node):
                walk(item, f"{path}[{index}]")

    walk(body, "")
    return found


def note_dropped_fields(paths: list[str]) -> None:
    """Record masked field paths dropped from a write, for the current tool call."""
    sink = _dropped_masked_fields.get()
    if sink is not None:
        sink.extend(p for p in paths if p not in sink)


def unnote_dropped_fields(paths: list[str]) -> None:
    """Withdraw paths from the current call's report: their stored value was sent."""
    sink = _dropped_masked_fields.get()
    if sink is not None:
        sink[:] = [p for p in sink if p not in paths]


def drop_and_note_masked_fields(body: Any) -> Any:
    """:func:`drop_masked_fields` plus :func:`note_dropped_fields`; returns the clean body."""
    clean, dropped = drop_masked_fields(body)
    if dropped:
        note_dropped_fields(dropped)
    return clean


def _with_dropped_report(result: Any, dropped: list[str]) -> Any:
    """Add the dropped masked-field paths to a tool result (additive ``_`` key).

    An object result gains :data:`MASKED_FIELDS_KEY`. Bare arrays keep their shape:
    metadata goes on their object records, as with write warnings. An array containing
    only scalars (or no records) has nowhere for additive keys and stays unchanged.
    Other scalar results use the server's list envelope.
    """
    if not dropped:
        return result
    dropped = list(dict.fromkeys(masked_field_path(path) for path in dropped))
    # Local import: the tools' client imports redaction during module initialization.
    from .shared_shapes._keys import with_context

    if isinstance(result, dict):
        return with_context(result, {MASKED_FIELDS_KEY: list(dropped)})
    if isinstance(result, list):
        return [
            with_context(record, {MASKED_FIELDS_KEY: list(dropped)})
            if isinstance(record, dict)
            else record
            for record in result
        ]
    return {"result": result, MASKED_FIELDS_KEY: list(dropped)}


_WRAPPED_FLAG = "_unifi_redaction_wrapped"


def _make_redacting_fn(
    fn: Callable[..., Any], should_redact: Callable[[], bool]
) -> Callable[..., Any]:
    """Wrap a tool handler so its result is redacted when ``should_redact()`` is True.

    ``should_redact`` is evaluated at call time, so toggling the setting takes effect
    without re-installing. When it returns False the handler result is returned
    unchanged (identity) — no transform, byte-identical output.

    The wrapper also collects, per call, the body fields the client left out of a write
    because they held exactly :data:`REDACTION_MASK` (see :func:`drop_masked_fields`)
    and reports them on the result under :data:`MASKED_FIELDS_KEY`. A call that dropped
    nothing is returned unchanged.
    """
    if inspect.iscoroutinefunction(fn):

        @functools.wraps(fn)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            sink: list[str] = []
            token = _dropped_masked_fields.set(sink)
            try:
                with write_redaction_scope(should_redact()):
                    result = await fn(*args, **kwargs)
            finally:
                _dropped_masked_fields.reset(token)
            result = _with_dropped_report(result, sink)
            if should_redact():
                return redact_credentials(result)
            return result

        setattr(async_wrapper, _WRAPPED_FLAG, True)
        return async_wrapper

    @functools.wraps(fn)
    def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
        sink: list[str] = []
        token = _dropped_masked_fields.set(sink)
        try:
            with write_redaction_scope(should_redact()):
                result = fn(*args, **kwargs)
        finally:
            _dropped_masked_fields.reset(token)
        result = _with_dropped_report(result, sink)
        if should_redact():
            return redact_credentials(result)
        return result

    setattr(sync_wrapper, _WRAPPED_FLAG, True)
    return sync_wrapper


def install_response_redaction(mcp: Any, should_redact: Callable[[], bool]) -> int:
    """Install opt-in credential redaction at one shared point for EVERY tool.

    Wraps the handler of every registered tool so that, when ``should_redact()``
    returns True, the documented credential fields are masked in the response.
    Idempotent: a handler already wrapped is skipped. Returns the number of tool
    handlers wrapped. Relies only on the public ``fn`` attribute of each registered
    tool. If FastMCP internals change, an enabled redaction policy fails closed
    rather than silently leaving credentials visible.
    """
    try:
        from .local_components import tool_components

        components = tool_components(mcp)
    except AttributeError:
        if should_redact():
            raise RuntimeError(
                "UNIFI_REDACT_SECRETS is enabled but tool handlers are unavailable; "
                "credential redaction could not be installed."
            ) from None
        return 0
    wrapped = 0
    protected = 0
    for component in components:
        fn = getattr(component, "fn", None)
        if fn is None or not callable(fn):
            continue
        if getattr(fn, _WRAPPED_FLAG, False):
            protected += 1
            continue
        component.fn = _make_redacting_fn(fn, should_redact)
        wrapped += 1
    if not (wrapped or protected) and should_redact():
        raise RuntimeError(
            "UNIFI_REDACT_SECRETS is enabled but no tool handlers could be protected; "
            "credential redaction could not be installed."
        )
    return wrapped
