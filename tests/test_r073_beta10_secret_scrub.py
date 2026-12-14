"""OTLP header credentials are configured secrets however the header list is spaced.

``OTEL_EXPORTER_OTLP_HEADERS`` is a comma-separated ``key=value`` list and the exporter
ignores whitespace around each name. A vendor key header whose name carries no generic
credential word (Honeycomb's team key, an Uptrace DSN, a ``*-key`` header) must be
recognised with a space after the comma or before the ``=`` too.
"""

from __future__ import annotations

import pytest

from unifi_fabric.secret_scrub import configured_secrets, scrub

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
