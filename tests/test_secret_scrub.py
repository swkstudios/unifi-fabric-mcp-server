"""Secret-scrubber regressions: configured secrets are replaced however they are spaced, escaped or
batched, the memo key is sound, and the scrub reaches a fixed point.
"""

from __future__ import annotations

import itertools
import subprocess
import sys
from unittest.mock import patch

import pytest

from unifi_fabric import secret_scrub
from unifi_fabric import secret_scrub as product
from unifi_fabric import secret_scrub as scrubber
from unifi_fabric.secret_scrub import configured_secrets, scrub, scrub_bytes

# ---- Folded from tests/test_r073_beta10_secret_scrub.py: OTLP header credentials are configured
#   secrets however the header list is spaced.
#
# ``OTEL_EXPORTER_OTLP_HEADERS`` is a comma-separated ``key=value`` list and the exporter
# ignores whitespace around each name. A vendor key header whose name carries no generic
# credential word (Honeycomb's team key, an Uptrace DSN, a ``*-key`` header) must be
# recognised with a space after the comma or before the ``=`` too.
SECRET = "synth-ot" + "lp-vendo" + "r-key-01" + "23456789"
TENANT = "lab-traces"

#: Header lists the exporter accepts, each with whitespace around the credential's name.
SPACED = [
    ("x-honeycomb-team", "x-honeycomb-dataset={tenant}, x-honeycomb-team={secret}"),
    ("x-honeycomb-team", "x-honeycomb-dataset={tenant},\tx-honeycomb-team={secret}"),
    ("x-honeycomb-team", "x-honeycomb-team ={secret},x-honeycomb-dataset={tenant}"),
    ("x-honeycomb-team", "x-honeycomb-dataset={tenant},%20x-honeycomb-team={secret}"),
    ("uptrace-dsn", "x-honeycomb-dataset={tenant}, uptrace-dsn={secret}"),
    ("uptrace-dsn", "uptrace-dsn ={secret}, x-honeycomb-dataset={tenant}"),
    ("signoz-ingestion-key", "signoz-ingestion-key ={secret},x-honeycomb-dataset={tenant}"),
]


@pytest.mark.parametrize(("header", "template"), SPACED)
@pytest.mark.parametrize(
    "variable", ["OTEL_EXPORTER_OTLP_HEADERS", "OTEL_EXPORTER_OTLP_TRACES_HEADERS"]
)
def test_a_spaced_vendor_key_header_is_a_configured_secret(
    monkeypatch: pytest.MonkeyPatch, header: str, template: str, variable: str
) -> None:
    monkeypatch.setenv(variable, template.format(secret=SECRET, tenant=TENANT))
    values = configured_secrets()
    assert SECRET in values, header
    assert TENANT not in values  # a tenant or dataset header never becomes a secret
    line = f"export failed: collector rejected key {SECRET} for dataset {TENANT}"
    scrubbed = scrub(line, values)
    assert SECRET not in scrubbed
    assert TENANT in scrubbed


@pytest.mark.parametrize(
    "pair",
    [
        "x-honeycomb-team={secret}",
        "uptrace-dsn={secret}",
        "signoz-ingestion-key={secret}",
        " DD-API-KEY\t= {secret}",  # a generic credential word matches anywhere in the name
        " authorization = Bearer%20{secret}",
    ],
)
def test_forms_that_were_already_recognised_still_are(
    monkeypatch: pytest.MonkeyPatch, pair: str
) -> None:
    monkeypatch.setenv(
        "OTEL_EXPORTER_OTLP_HEADERS",
        f"{pair.format(secret=SECRET)},x-honeycomb-dataset={TENANT}",
    )
    values = configured_secrets()
    assert SECRET in values and TENANT not in values


def test_a_spaced_non_credential_header_stays_out(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(
        "OTEL_EXPORTER_OTLP_HEADERS",
        f"x-scope-orgid=production-tenant, x-honeycomb-dataset={TENANT} , x-team =platform-group",
    )
    values = configured_secrets()
    assert not {"production-tenant", TENANT, "platform-group"} & set(values)


# ---- Folded from tests/test_secret_scrub_memo_key.py: Regression coverage for keyed memoization
#   of scrub outcomes.
def test_repeated_input_hits_memo():
    secret_scrub._memo_clear()
    text = "x" * 4096 + "synthetic-secret"
    with patch.object(secret_scrub, "_scrub_rounds", wraps=secret_scrub._scrub_rounds) as rounds:
        first = secret_scrub._scrub_outcome(text, ("synthetic-secret",), False)
        assert secret_scrub._scrub_outcome(text, ("synthetic-secret",), False) == first
        assert rounds.call_count == 1
    secret_scrub._memo_clear()


def test_memo_digest_differs_between_processes():
    command = [
        sys.executable,
        "-c",
        "from unifi_fabric.secret_scrub import _memo_key; "
        "print(_memo_key('synthetic', (), False)[2].hex())",
    ]
    digests = [
        subprocess.check_output(command, text=True).strip()  # noqa: S603 -- fixed synthetic input
        for _ in range(2)
    ]
    assert all(len(digest) == 64 and bytes.fromhex(digest) for digest in digests)
    assert digests[0] != digests[1]


# ---- Folded from tests/test_scrub_mixed_escape_layers.py
def _layer(text, kind):
    # Keep alphanumerics literal: the final boundary must depend on decoding every layer.
    return "".join(
        c
        if c.isalnum()
        else {"%": f"%{ord(c):02x}", "&": f"&#{ord(c)};", "\\": f"\\u{ord(c):04x}"}[kind]
        for c in text
    )


def test_mixed_layers_every_secret_position():
    for order in itertools.product("%&\\", repeat=5):
        prefix = "\\n"
        for kind in order:
            prefix = _layer(prefix, kind)
        for position in range(3):
            parts = [prefix + "safe!"] * 3
            parts[position] = prefix + "K!"
            text = " ".join(parts)
            expected = text.replace("K!", "***!")
            assert scrub(text, ["K"]) == expected, order
            assert scrub_bytes(text.encode(), ["K"]) == expected.encode(), order


@pytest.mark.parametrize("prefix", ["e&#38;&#35;37;09", "%2526%252337%253B5Cn"])
def test_reported_mixed_chain(prefix):
    assert scrub(prefix + "K!", ["K"]) == prefix + "***!"


# ---- Folded from tests/test_secret_scrub_fixed_point.py: G2 gap reuse and the conservative G4
#   fixed-point shortcut.
def test_repeated_gap_keeps_each_decoded_endpoint_decision(monkeypatch):
    # Same gap, but only the first pair of decoded endpoints can form the secret.
    text, values = "%41 %42 %43 %44", ("A B",)
    calls = []
    original = product._join_pairs

    def counted(forms, gap):
        calls.append(gap)
        return original(forms, gap)

    monkeypatch.setattr(product, "_join_pairs", counted)
    with product.secret_scope(values):
        assert product.scrub(text, values) == "*** %43 %44"
    # One region pass per G4 round; every identical gap shares its candidate scan.
    assert calls == [" ", " "]


@pytest.mark.parametrize("entries,gap_chars", [(1, 256), (256, 0)])
def test_join_memo_eviction_and_nonadmission_preserve_masking(monkeypatch, entries, gap_chars):
    monkeypatch.setattr(product, "_JOIN_CACHE_ENTRIES", entries)
    monkeypatch.setattr(product, "_JOIN_CACHE_GAP_CHARS", gap_chars)
    values = ("A B", "C:D")
    text = "%41 %42|%43:%44|%45 %46|%47:%48"
    with product.secret_scope(values):
        assert product.scrub(text, values) == "***|***|%45 %46|%47:%48"


LONG = "LongSyntheticSecret42"
ENCODED = "".join(f"%{ord(char):02X}" for char in LONG)


@pytest.mark.parametrize(
    "text,values,expected,rounds",
    [
        (f"prefix {LONG} suffix %41 %42", (LONG,), "prefix *** suffix %41 %42", 1),
        (f"%41|{ENCODED}|%42", (LONG,), "%41|***|%42", 1),
        (f"{LONG}%41", (LONG,), "***%41", 2),
        (f"%4{LONG}1", (LONG,), "%4***1", 2),
        ("%41 KEY", ("KEY",), "%41 ***", 2),
        ("Long*SyntheticSecret42 %41", ("Long*SyntheticSecret42",), "*** %41", 2),
    ],
)
def test_fixed_point_shortcut_and_fallback(text, values, expected, rounds, monkeypatch):
    original = product._spans
    calls = []

    def counted(*args, **kwargs):
        calls.append(None)
        return original(*args, **kwargs)

    monkeypatch.setattr(product, "_spans", counted)
    with product.secret_scope(values):
        assert product.scrub(text, values) == expected
    assert len(calls) == rounds

    # Exercise the complete loop independently of the optimized result/memo.
    monkeypatch.setattr(product, "_mask_stable_forms", lambda *_: False)
    for fn, body, result in (
        (product.scrub, text, expected),
        (product.scrub_bytes, text.encode(), expected.encode()),
        (product.contains_secret, text, True),
        (product.contains_secret, text.encode(), True),
    ):
        with product.secret_scope(values):
            assert fn(body, values) == result


# ---- Folded from tests/test_secret_scrub_batches.py: Whole-window batch bounds, source unions,
#   and exact first-match precedence.
def _forms(monkeypatch, forms, fragments=()):
    monkeypatch.setattr(scrubber, "_raw_forms", lambda *_: forms)
    monkeypatch.setattr(scrubber, "_long_forms", lambda *_: frozenset(forms))
    monkeypatch.setattr(scrubber, "_fragments", lambda *_: fragments)
    chars = frozenset("".join(forms))
    width = max(map(len, forms), default=0)
    shortest = min(map(len, (*forms, *fragments)), default=0)
    monkeypatch.setattr(scrubber, "_join_tables", lambda *_: ((), (), chars, width, shortest))


@pytest.mark.parametrize("chars,windows", [(1024, 1), (3, 1024), (3, 1)])
def test_batches_preserve_every_source_span_and_form_priority(monkeypatch, chars, windows):
    _forms(monkeypatch, ("B", "A"))
    monkeypatch.setattr(scrubber, "_DECODED_BATCH_CHARS", chars)
    monkeypatch.setattr(scrubber, "_DECODED_BATCH_WINDOWS", windows)
    text = "|".join(["%41", "%42"] * 8)
    values = ("controlled-batch-forms",)
    regions = scrubber._regions(text, values, False, {})
    batches = list(scrubber._decoded_batches(text, regions, values, False, []))
    assert len(batches) == 16
    assert all(len(corpus) <= chars and len(batch) == 1 for corpus, batch, _ in batches)
    expected = [(start, start + 3) for start in range(0, len(text), 4)]
    assert scrubber._decoded_spans(text, regions, values, False, False, []) == expected
    # Form B wins even though form A occurs in the first batch.
    assert scrubber._decoded_spans(text, regions, values, False, True, []) == [(4, 7)]


def test_batches_preserve_fragment_priority_across_windows(monkeypatch):
    _forms(monkeypatch, (), ("BB", "AA"))
    monkeypatch.setattr(scrubber, "_DECODED_BATCH_WINDOWS", 1)
    text = "%41%41 %42%42"
    values = ("controlled-batch-fragments",)
    regions = scrubber._regions(text, values, False, {})
    assert scrubber._decoded_spans(text, regions, values, False, False, []) == [
        (0, 6),
        (7, 13),
    ]
    assert scrubber._decoded_spans(text, regions, values, False, True, []) == [(7, 13)]


def test_oversized_window_is_kept_whole_and_alone(monkeypatch):
    _forms(monkeypatch, ("A",))
    monkeypatch.setattr(scrubber, "_DECODED_BATCH_CHARS", 8)
    text = "%41" * 100 + "|%41"
    values = ("controlled-batch-oversize",)
    regions = scrubber._regions(text, values, False, {})
    batches = list(scrubber._decoded_batches(text, regions, values, False, []))
    assert [len(batch) for _, batch, _ in batches] == [1, 1]
    assert len(batches[0][0]) > 8
    assert all(len(corpus) <= 8 or len(batch) == 1 for corpus, batch, _ in batches)
    assert scrubber._decoded_spans(text, regions, values, False, False, []) == [
        (0, 300),
        (301, 304),
    ]


def test_primary_and_secondary_bearer_tokens_are_scrubbed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from unifi_fabric.config import MCPTransportSettings

    primary = "primary-bearer-secret-value-0001"  # noqa: S105 -- test-only value
    secondary = "secondary-bearer-secret-value-02"  # noqa: S105 -- test-only value
    monkeypatch.setenv("FASTMCP_TRANSPORT", "streamable-http")
    monkeypatch.setenv("MCP_AUTH_MODE", "bearer")
    monkeypatch.setenv("MCP_BEARER_TOKEN", primary)
    monkeypatch.setenv("MCP_BEARER_TOKEN_SECONDARY", secondary)

    env_values = configured_secrets()
    assert primary in env_values
    assert secondary in env_values

    transport = MCPTransportSettings()
    monkeypatch.delenv("MCP_BEARER_TOKEN")
    monkeypatch.delenv("MCP_BEARER_TOKEN_SECONDARY")
    settings_values = configured_secrets(transport=transport)
    assert primary in settings_values
    assert secondary in settings_values

    scrubbed = scrub(f"leak {primary} and {secondary}", settings_values)
    assert primary not in scrubbed
    assert secondary not in scrubbed
    assert scrubbed == "leak *** and ***"
