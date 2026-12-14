"""Under UNIFI_REDACT_SECRETS the private-key masker also covers SSH2 four-dash keys,
X9.42 DH keys, PuTTY ``.ppk`` keys and a key split across JSON list items; with the
opt-in off every body passes through byte for byte.

The single masker (:func:`unifi_fabric.redaction.mask_private_key_blocks`) matched PEM
five-dash blocks with a dotless label only, and a key written one line per list item
left its body and END line in the items after the BEGIN item. Certificates, public keys
and certificate requests stay public and are never masked.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.test_r073_private_key_block_redaction import (
    _CERT,
    _PLAIN_ROUTE,
    _SSL_ROUTE,
    _VPN_ROUTE,
    NEWLINES,
    _block,
    _relay,
    _rendered,
)
from unifi_fabric import server
from unifi_fabric.config import Settings
from unifi_fabric.redaction import (
    REDACTION_MASK,
    holds_private_key_block,
    mask_error_text,
    mask_private_key_blocks,
    mask_private_key_blocks_in,
    redact_credentials,
    split_key_block_items,
)
from unifi_fabric.route_secrets import mask_response_body

_SENTINEL = "SYNTHETICKEYMATERIALSENTINEL"
_MASK = REDACTION_MASK


def _armor(edge: str, label: str) -> str:
    """A PEM armour line built at runtime, as ``_block`` builds whole blocks: no source line
    holds a literal private-key header for a secret scanner to match."""
    return f"-----{edge} {label}-----"


def _ssh2(label: str = "SSH2 ENCRYPTED PRIVATE KEY", nl: str = "\n", body: str = _SENTINEL) -> str:
    return (
        f'---- BEGIN {label} ----{nl}Comment: "rsa-key-20261122"{nl}{body}{nl}---- END {label} ----'
    )


def _ppk(nl: str = "\n", body: str = _SENTINEL, version: int = 3) -> str:
    return (
        f"PuTTY-User-Key-File-{version}: ssh-ed25519{nl}Encryption: none{nl}"
        f"Comment: eddsa-key-20261122{nl}Public-Lines: 2{nl}AAAAC3NzaC1lZDI1NTE5{nl}"
        f"AAAAIPUBLICHALF{nl}Private-Lines: 1{nl}{body}{nl}Private-MAC: 0f1e2d3c4b5a6978"
    )


#: The new private-key forms: every one masked under the opt-in.
NEW_KEYS = {
    "ssh2-encrypted": lambda nl, body: _ssh2(nl=nl, body=body),
    "ssh2-plain": lambda nl, body: _ssh2("SSH2 PRIVATE KEY", nl, body),
    "x9.42-dh": lambda nl, body: _block("X9.42 DH PRIVATE KEY", nl, body),
    "ppk-v2": lambda nl, body: _ppk(nl, body, 2),
    "ppk-v3": lambda nl, body: _ppk(nl, body, 3),
}

#: Public forms beside them: never masked.
PUBLIC_TEXTS = [
    '---- BEGIN SSH2 PUBLIC KEY ----\nComment: "k"\nAAAAB3NzaC1yc2E\n---- END SSH2 PUBLIC KEY ----',
    _block("X9.42 DH PARAMETERS", body="MIIBpublicparams"),
    _block("DH PARAMETERS", body="MIIBpublicparams"),
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPUBLIC user@host",
    _CERT,
    _block("CERTIFICATE REQUEST", body="MIICsr"),
    _block("PUBLIC KEY", body="MIIBpub"),
]

# --------------------------------------------------------------------------- items 1-3


@pytest.mark.parametrize("newline", NEWLINES)
@pytest.mark.parametrize("kind", sorted(NEW_KEYS))
def test_new_key_forms_are_masked_in_place(kind: str, newline: str) -> None:
    key = NEW_KEYS[kind](newline, _SENTINEL)
    text = f"before {newline}{key}{newline} after"
    assert holds_private_key_block(text)
    assert mask_private_key_blocks(text) == f"before {newline}{_MASK}{newline} after"
    assert redact_credentials({"anything": text}) == {
        "anything": f"before {newline}{_MASK}{newline} after"
    }
    assert _SENTINEL not in mask_error_text(f"upstream 500: {text}")


@pytest.mark.parametrize("kind", sorted(NEW_KEYS))
def test_new_key_forms_without_their_end_are_masked_to_the_end(kind: str) -> None:
    key = NEW_KEYS[kind]("\n", _SENTINEL)
    cut = key[: key.index(_SENTINEL) + len(_SENTINEL)]
    assert mask_private_key_blocks(f"a {cut}\nmore") == f"a {_MASK}"


def test_ssh2_and_ppk_match_whatever_their_case() -> None:
    assert mask_private_key_blocks(_ssh2().lower()) == _MASK
    assert mask_private_key_blocks(_ppk().replace("PuTTY", "putty")) == _MASK


@pytest.mark.parametrize("text", PUBLIC_TEXTS)
def test_public_forms_are_never_masked(text: str) -> None:
    wrapped = f"x\n{text}\ny"
    assert not holds_private_key_block(wrapped)
    assert mask_private_key_blocks(wrapped) is wrapped
    record = {"v": wrapped, "l": wrapped.split("\n")}
    assert mask_private_key_blocks_in(record) is record


def test_ppk_mac_ends_the_block_and_the_text_after_it_is_kept() -> None:
    assert mask_private_key_blocks(f"{_ppk()}\nnext line") == f"{_MASK}\nnext line"
    escaped = json.dumps({"ppk": _ppk(), "name": "office"})
    masked = mask_private_key_blocks(escaped)
    assert _SENTINEL not in masked
    assert json.loads(masked) == {"ppk": _MASK, "name": "office"}


# --------------------------------------------------------------------------- item 4

_PEM_LINES = [
    _armor("BEGIN", "RSA PRIVATE KEY"),
    f"MIIE{_SENTINEL}",
    f"AAAA{_SENTINEL}",
    _armor("END", "RSA PRIVATE KEY"),
]
SPLIT_KEYS = {
    "pem": _PEM_LINES,
    "pem-x9.42": _block("X9.42 DH PRIVATE KEY", "\n", f"{_SENTINEL}\nB{_SENTINEL}").split("\n"),
    "ssh2": _ssh2(body=f"{_SENTINEL}\nB{_SENTINEL}").split("\n"),
    "ppk": _ppk(body=f"{_SENTINEL}\nB{_SENTINEL}").split("\n"),
    "openvpn": _block("OpenVPN Static key V1", "\n", f"{_SENTINEL}\nB{_SENTINEL}").split("\n"),
}


@pytest.mark.parametrize("kind", sorted(SPLIT_KEYS))
def test_key_split_across_list_items_is_masked_through_its_end_item(kind: str) -> None:
    lines = SPLIT_KEYS[kind]
    items = ["before", *lines, "after", _CERT]
    expected = ["before", *([_MASK] * len(lines)), "after", _CERT]
    assert split_key_block_items(items) == frozenset(range(2, len(lines) + 1))
    assert mask_private_key_blocks_in(items) == expected
    assert mask_private_key_blocks_in(tuple(items)) == tuple(expected)
    assert redact_credentials({"lines": items}) == {"lines": expected}
    for route in (_PLAIN_ROUTE, _SSL_ROUTE, _VPN_ROUTE):
        masked = mask_response_body("GET", route, {"lines": items}, redact_secrets=True)
        assert masked == {"lines": expected}, route
        assert mask_response_body("GET", route, {"lines": items}, redact_secrets=False) == {
            "lines": items
        }


def test_split_key_without_an_end_item_runs_to_a_non_string_or_the_list_end() -> None:
    items = [_armor("BEGIN", "PRIVATE KEY"), _SENTINEL, _SENTINEL]
    assert mask_private_key_blocks_in(items) == [_MASK] * 3
    items_stop = [_armor("BEGIN", "PRIVATE KEY"), _SENTINEL, 7, "kept"]
    assert mask_private_key_blocks_in(items_stop) == [_MASK, _MASK, 7, "kept"]
    # A mismatched END line does not close the block: the run continues to the real END.
    mixed = [
        _armor("BEGIN", "RSA PRIVATE KEY"),
        _SENTINEL,
        _armor("END", "PRIVATE KEY"),
        _SENTINEL,
        _armor("END", "RSA PRIVATE KEY"),
        "after",
    ]
    assert mask_private_key_blocks_in(mixed) == [_MASK] * 5 + ["after"]


def test_an_end_item_that_opens_the_next_key_continues_the_run() -> None:
    items = [
        _armor("BEGIN", "EC PRIVATE KEY"),
        _SENTINEL,
        f"{_armor('END', 'EC PRIVATE KEY')} {_armor('BEGIN', 'PRIVATE KEY')}",
        _SENTINEL,
        _armor("END", "PRIVATE KEY"),
        "after",
    ]
    assert mask_private_key_blocks_in(items) == [_MASK] * 5 + ["after"]


def test_closed_blocks_and_public_lists_leave_later_items_alone() -> None:
    closed = [_block("PRIVATE KEY", body=_SENTINEL), "next", "items"]
    assert mask_private_key_blocks_in(closed) == [_MASK, "next", "items"]
    cert_lines = _CERT.split("\n") + ["tail"]
    assert split_key_block_items(cert_lines) == frozenset()
    assert mask_private_key_blocks_in(cert_lines) is cert_lines
    ssh2_pub = PUBLIC_TEXTS[0].split("\n")
    assert mask_private_key_blocks_in(ssh2_pub) is ssh2_pub


# --------------------------------------------------------------------------- properties

_FILLER = st.text(
    alphabet=st.characters(blacklist_categories=("Cs",), blacklist_characters="-"), max_size=40
).filter(lambda s: "putty-user-key-file-" not in s.lower())
_BASE64 = st.text(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")


@settings(max_examples=300, deadline=None)
@given(
    before=_FILLER,
    after=_FILLER,
    kind=st.sampled_from(sorted(NEW_KEYS)),
    newline=st.sampled_from(NEWLINES),
    body=_BASE64,
)
def test_property_new_key_forms_are_masked_and_their_surroundings_kept(
    before: str, after: str, kind: str, newline: str, body: str
) -> None:
    text = before + NEW_KEYS[kind](newline, _SENTINEL + body) + newline + after
    masked = mask_private_key_blocks(text)
    assert masked == before + _MASK + newline + after
    assert _SENTINEL not in masked
    assert redact_credentials({"anything": text}) == {"anything": masked}
    assert _SENTINEL not in mask_private_key_blocks(json.dumps({"v": text}))
    assert mask_private_key_blocks(masked) == masked


@settings(max_examples=300, deadline=None)
@given(
    before=st.lists(_FILLER, max_size=4),
    after=st.lists(_FILLER, max_size=4),
    kind=st.sampled_from(sorted(SPLIT_KEYS)),
)
def test_property_split_key_items_are_masked_and_other_items_kept(
    before: list[str], after: list[str], kind: str
) -> None:
    lines = SPLIT_KEYS[kind]
    items: list[Any] = [*before, *lines, *after]
    expected = [*before, *([_MASK] * len(lines)), *after]
    assert mask_private_key_blocks_in(items) == expected
    assert redact_credentials(items) == expected
    assert _SENTINEL not in json.dumps(
        mask_response_body("GET", _VPN_ROUTE, {"l": items}, redact_secrets=True)
    )


@settings(max_examples=300, deadline=None)
@given(
    before=_FILLER,
    after=_FILLER,
    text=st.sampled_from(PUBLIC_TEXTS),
)
def test_property_public_forms_are_untouched(before: str, after: str, text: str) -> None:
    whole = before + text + after
    assert mask_private_key_blocks(whole) is whole
    lines = whole.split("\n")
    assert mask_private_key_blocks_in(lines) is lines


# --------------------------------------------------------------------------- real tool path

_SPLIT_JSON = json.dumps({"data": [{"name": "k", "key_lines": _PEM_LINES, "id": "c1"}]}).encode()
#: (relay route, upstream body, content type)
RELAY_CASES = {
    "ssl-json-split-key": (_SSL_ROUTE, _SPLIT_JSON, "application/json"),
    "plain-json-split-key": (_PLAIN_ROUTE, _SPLIT_JSON, "application/json"),
    "plain-text-ssh2": (_PLAIN_ROUTE, f"{_CERT}\n{_ssh2()}\n".encode(), "text/plain"),
    "plain-text-ppk": (_PLAIN_ROUTE, f"{_CERT}\n{_ppk()}\n".encode(), "text/plain"),
    "ssl-text-x942": (
        _SSL_ROUTE,
        f"{_CERT}\n{_block('X9.42 DH PRIVATE KEY')}\n".encode(),
        "text/plain",
    ),
}


@pytest.mark.parametrize("case", sorted(RELAY_CASES))
async def test_relay_masks_the_new_forms_under_redaction(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    route, raw, content_type = RELAY_CASES[case]
    result = await _relay(monkeypatch, route, raw, content_type, redact=True)
    assert _SENTINEL not in json.dumps(result), result
    body = result["body"]
    if isinstance(body, str):
        assert body == f"{_CERT}\n{_MASK}\n"
    else:
        assert body == {"data": [{"name": "k", "key_lines": [_MASK] * 4, "id": "c1"}]}


@pytest.mark.parametrize("case", sorted(RELAY_CASES))
async def test_relay_body_is_byte_identical_without_redaction(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    route, raw, content_type = RELAY_CASES[case]
    result = await _relay(monkeypatch, route, raw, content_type, redact=False)
    expected = json.loads(raw) if "json" in content_type else raw.decode()
    assert (
        hashlib.sha256(_rendered(result["body"])).hexdigest()
        == hashlib.sha256(_rendered(expected)).hexdigest()
    )


@pytest.mark.parametrize("enabled", [False, True])
async def test_registered_tool_masks_a_split_key_and_new_forms(
    monkeypatch: pytest.MonkeyPatch, enabled: bool
) -> None:
    monkeypatch.setattr(server, "_require", lambda: (MagicMock(), MagicMock()))
    payload = {"data": [{"name": "Corp", "lines": _PEM_LINES, "ppk": _ppk(), "ca": _CERT}]}
    baseline = json.dumps(payload, sort_keys=True)
    monkeypatch.setattr(
        server.network_services_proxy,
        "get_wlan_config",
        AsyncMock(return_value=json.loads(baseline)),
    )
    monkeypatch.setattr(server, "_settings", Settings(redact_secrets=enabled))
    tool = await server.mcp.get_tool("get_wlan_config")
    result = await tool.run({"host": "h", "site": "s", "wlan_id": "w"})
    rendered = json.dumps(result.structured_content, sort_keys=True)
    if enabled:
        assert _SENTINEL not in rendered + "".join(getattr(b, "text", "") for b in result.content)
        assert result.structured_content == {
            "data": [{"name": "Corp", "lines": [_MASK] * 4, "ppk": _MASK, "ca": _CERT}]
        }
    else:
        assert (
            hashlib.sha256(rendered.encode()).hexdigest()
            == hashlib.sha256(baseline.encode()).hexdigest()
        )
