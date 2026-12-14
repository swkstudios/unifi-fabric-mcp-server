"""P15 regression checks."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from types import SimpleNamespace

import docs_claim_ledger as check


@pytest.mark.parametrize("default", ["discovery", ""])
@pytest.mark.parametrize("suffix", ["", " (default)"])
def test_stale_string_default(default, suffix):
    ledger = check.Ledger.__new__(check.Ledger)
    ledger.src = SimpleNamespace(
        fields={"UNIFI_TOOL_MODE": SimpleNamespace(default=default, annotation=str)},
        field_source=lambda _: "config.py",
    )
    ledger.records, ledger.findings, ledger._ids = [], [], {}
    ledger._config_row(
        "CONFIGURATION.md", 1, f"| `UNIFI_TOOL_MODE` | `retired`{suffix} | Mode. |", 0
    )
    assert len(ledger.findings) == 1
    assert "stale" in ledger.findings[0]["problem"]


def test_type_column_is_not_default():
    ledger = check.Ledger.__new__(check.Ledger)
    ledger.src = SimpleNamespace(
        fields={"UNIFI_TOOL_MODE": SimpleNamespace(default="discovery", annotation=str)},
        field_source=lambda _: "config.py",
    )
    ledger.records, ledger.findings, ledger._ids = [], [], {}
    ledger._config_row("CONFIGURATION.md", 1, "| `UNIFI_TOOL_MODE` | `string` | `discovery` |", 1)
    assert not ledger.findings
    assert len(ledger.records) == 1


@pytest.mark.parametrize("header,expected", [("Default", 1), ("Required when", 0), ("File", 0)])
def test_only_default_columns_make_default_claims(tmp_path, monkeypatch, header, expected):
    ledger = check.Ledger.__new__(check.Ledger)
    ledger.root = tmp_path
    ledger.src = SimpleNamespace(
        fields={"MCP_TLS_CA_CERTS": SimpleNamespace(default="", annotation=str)},
        field_source=lambda _: "config.py",
    )
    ledger.records, ledger.findings, ledger._ids = [], [], {}
    doc = tmp_path / "config.md"
    doc.write_text(
        f"| Variable | {header} | Purpose |\n|---|---|---|\n"
        "| `MCP_TLS_CA_CERTS` | `mtls` | CA bundle |\n"
    )
    monkeypatch.setattr(check, "_doc_files", lambda _: [doc])
    monkeypatch.setattr(
        ledger,
        "_line",
        lambda path, rel, number, text, context, column: ledger._config_row(
            rel, number, text, column
        ),
    )
    ledger.sweep()
    assert len(ledger.findings) == expected


@pytest.mark.parametrize("token", ['""', "''"])
def test_quoted_empty_string_matches_empty_default(token):
    ledger = check.Ledger.__new__(check.Ledger)
    ledger.src = SimpleNamespace(
        fields={"MCP_TLS_CA_CERTS": SimpleNamespace(default="", annotation=str)},
        field_source=lambda _: "config.py",
    )
    ledger.records, ledger.findings, ledger._ids = [], [], {}
    ledger._config_row("config.md", 1, f"| `MCP_TLS_CA_CERTS` | `{token}` | CA bundle |", 0)
    assert not ledger.findings
    assert len(ledger.records) == 1
