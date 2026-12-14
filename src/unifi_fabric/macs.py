"""The ONE MAC-address validator every tool uses (no per-module MAC rules).

A MAC selector is accepted in colon (``aa:bb:cc:dd:ee:ff``), dash (``aa-bb-cc-dd-ee-ff``),
bare (``aabbccddeeff``) or dotted (``aabb.ccdd.eeff``) form, any case, and nothing else:
a value with surrounding whitespace is NOT a MAC (the selector rule refuses padded
selectors everywhere, so ``" aa:bb:cc:dd:ee:ff"`` is rejected, never silently stripped
by one tool and refused by another). MACs read from upstream records may be normalized
freely; this module governs what a CALLER passes.
"""

from __future__ import annotations

import re

#: Every accepted form, anchored, bounded repeats only (no backtracking).
_MAC_RE = re.compile(
    r"^(?:[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}|[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5}"
    r"|[0-9A-Fa-f]{12}|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4})\Z"
)
#: A full MAC or MAC prefix in colon, dash, dotted, or bare (6-12 hex digits) form,
#: anchored, bounded repeats only (no backtracking, no surrounding whitespace).
_MAC_PREFIX_RE = re.compile(
    r"^(?:[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){1,4}(?::[0-9A-Fa-f]{0,2})?"
    r"|[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){1,4}(?:-[0-9A-Fa-f]{0,2})?"
    r"|[0-9A-Fa-f]{4}\.(?:[0-9A-Fa-f]{4}(?:\.[0-9A-Fa-f]{0,4})?|[0-9A-Fa-f]{0,4})"
    r"|[0-9A-Fa-f]{6,12})\Z"
)
_SEPARATORS = re.compile(r"[:.-]")

#: A separated MAC found INSIDE free text (the audit identifier pseudonymiser). The
#: separator is one of ``:``, ``-`` or ``%3A`` and is the same throughout, or the dotted
#: ``aabb.ccdd.eeff`` form; a neighbouring hex digit or ``:`` means a longer token (an IPv6
#: address, a hash) and is left alone. Every repeat is a bounded fixed count with no
#: nesting, so matching is linear in the input.
MAC_IN_TEXT_RE = re.compile(
    r"(?:(?<![0-9A-Fa-f:])|(?<=%3[Aa]))"
    r"(?:[0-9A-Fa-f]{2}(?P<sep>:|-|%3[Aa])(?:[0-9A-Fa-f]{2}(?P=sep)){4}[0-9A-Fa-f]{2}"
    r"|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4})"
    r"(?![0-9A-Fa-f:])"
)


def is_mac(value: object) -> bool:
    """True when ``value`` is a MAC in an accepted form (no surrounding whitespace)."""
    return isinstance(value, str) and _MAC_RE.match(value) is not None


def normalize_mac(mac: str) -> str:
    """``mac`` as 12 lowercase hex digits (separators removed)."""
    return _SEPARATORS.sub("", mac).lower()


def colon_mac(mac: str) -> str:
    """``mac`` in the controller's lowercase colon form (aa:bb:cc:dd:ee:ff)."""
    bare = normalize_mac(mac)
    return ":".join(bare[i : i + 2] for i in range(0, 12, 2))


def record_mac(value: object) -> str | None:
    """A MAC read from an UPSTREAM record, normalized; ``None`` when it is not one.

    Upstream data is matched leniently (surrounding whitespace ignored); a caller's
    selector is not (see :func:`is_mac`).
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    return normalize_mac(text) if is_mac(text) else None


def mac_prefix(value: object) -> str | None:
    """Normalized lowercase hex prefix when ``value`` is a MAC or MAC prefix, else ``None``.

    Accepts a full MAC (same forms as :func:`is_mac`) or a prefix in colon
    (``aa:bb:cc``), dash (``aa-bb-cc``), dotted (``aabb.ccdd``), or bare
    (6-12 hex digits, e.g. an OUI ``aabbcc``) form, any case, with no
    surrounding whitespace.
    """
    if not isinstance(value, str) or _MAC_PREFIX_RE.match(value) is None:
        return None
    return normalize_mac(value)
