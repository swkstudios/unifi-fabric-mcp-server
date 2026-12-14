"""Client plugin and bundle manifests offer only modes they can start.

Code Mode (``UNIFI_TOOL_MODE=codemode``) refuses to start without ``UNIFI_AUDIT_HMAC_KEY``
(``Settings._code_mode_requires_audit_hmac_key``), so a surface that offers it must be able
to pass that key. A surface either forwards the variable itself (the Claude Desktop bundle
through a sensitive option, Codex through ``env_vars``) or inherits the environment of the
process that starts the client (Claude Code plugin, Antigravity); an inheriting surface must
say so wherever it offers Code Mode.
"""

from __future__ import annotations

import base64
import json
import os
import re
from pathlib import Path

import pytest
from pydantic import ValidationError

from unifi_fabric import policy
from unifi_fabric.config import Settings

ROOT = Path(__file__).resolve().parents[1]
DESKTOP_DIR = ROOT / "plugins/claude-desktop"
CLAUDE_DIR = ROOT / "plugins/claude"
CODEX_DIR = ROOT / "plugins/codex"
ANTIGRAVITY_DIR = ROOT / "plugins/antigravity"

HMAC = "UNIFI_AUDIT_HMAC_KEY"
PLACEHOLDER = re.compile(r"\$\{user_config\.([A-Za-z0-9_]+)\}")

#: surface -> files whose text can offer a tool mode or tell the user to set a variable.
SURFACES: dict[str, list[Path]] = {
    "claude-desktop": [DESKTOP_DIR / "manifest.json", DESKTOP_DIR / "README.md"],
    "claude-plugin": [CLAUDE_DIR / ".claude-plugin/plugin.json", CLAUDE_DIR / "README.md"],
    "codex": [
        CODEX_DIR / ".mcp.json",
        CODEX_DIR / ".codex-plugin/plugin.json",
        CODEX_DIR / "README.md",
    ],
    "antigravity": [
        ANTIGRAVITY_DIR / "mcp_config.json",
        ANTIGRAVITY_DIR / "plugin.json",
        ANTIGRAVITY_DIR / "README.md",
    ],
    "gemini": [ROOT / "gemini-extension.json"],
    "claude-marketplace": [ROOT / ".claude-plugin/marketplace.json"],
}

#: Surfaces that pass the environment of the starting process through to the server.
INHERITS_ENVIRONMENT = {"claude-plugin", "antigravity"}


def _load(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"))


def _strings(node: object) -> list[str]:
    """Every string value in a JSON document."""
    if isinstance(node, str):
        return [node]
    if isinstance(node, dict):
        return [s for value in node.values() for s in _strings(value)]
    if isinstance(node, list):
        return [s for value in node for s in _strings(value)]
    return []


def _units(path: Path) -> list[str]:
    """The texts one reader sees together: each JSON string, or each Markdown paragraph."""
    if path.suffix == ".json":
        return _strings(_load(path))
    return [p for p in re.split(r"\n\s*\n", path.read_text(encoding="utf-8")) if p.strip()]


def _desktop_env() -> dict[str, str]:
    return _load(DESKTOP_DIR / "manifest.json")["server"]["mcp_config"]["env"]  # type: ignore[index]


def _desktop_options() -> dict[str, dict]:
    return _load(DESKTOP_DIR / "manifest.json")["user_config"]  # type: ignore[index]


def _claude_env() -> dict[str, str]:
    plugin = _load(CLAUDE_DIR / ".claude-plugin/plugin.json")
    return plugin["mcpServers"]["unifi-fabric"]["env"]  # type: ignore[index]


def _codex_forwarded() -> list[str]:
    server = _load(CODEX_DIR / ".mcp.json")["mcpServers"]["unifi-fabric"]  # type: ignore[index]
    return list(server.get("env_vars", []))


def _forwarded(surface: str) -> set[str]:
    """Variables the surface itself hands to the server (fixed values excluded)."""
    if surface == "claude-desktop":
        return {k for k, v in _desktop_env().items() if PLACEHOLDER.search(v)}
    if surface == "claude-plugin":
        return {k for k, v in _claude_env().items() if PLACEHOLDER.search(v)}
    if surface == "codex":
        return set(_codex_forwarded())
    return set()


# --- CD-M1: every offer of codemode can supply the HMAC key ----------------------------------


@pytest.mark.parametrize("surface", sorted(SURFACES))
def test_every_offer_of_codemode_names_the_hmac_key_requirement(surface: str) -> None:
    for path in SURFACES[surface]:
        for unit in _units(path):
            if "codemode" in unit:
                assert HMAC in unit, (
                    f"{path.relative_to(ROOT)} offers codemode without saying it needs {HMAC}: "
                    f"{unit[:120]!r}"
                )


@pytest.mark.parametrize("surface", sorted(SURFACES))
def test_a_surface_that_offers_codemode_can_pass_the_hmac_key(surface: str) -> None:
    offers = any("codemode" in unit for path in SURFACES[surface] for unit in _units(path))
    if not offers:
        pytest.skip(f"{surface} does not offer codemode")
    if surface in INHERITS_ENVIRONMENT:
        assert HMAC not in _forwarded(surface)  # inherited, never mapped from a stored option
        return
    assert HMAC in _forwarded(surface), f"{surface} offers codemode but forwards no {HMAC}"


def test_codex_forwards_the_hmac_key_from_the_environment() -> None:
    assert HMAC in _codex_forwarded()


def test_desktop_hmac_option_is_a_sensitive_optional_blank_by_default() -> None:
    env = _desktop_env()
    assert env[HMAC] == "${user_config.audit_hmac_key}"
    option = _desktop_options()["audit_hmac_key"]
    assert option["type"] == "string"
    assert option["sensitive"] is True
    assert option["required"] is False
    # A blank option resolves to the empty string (the bundle tool applies a default of "").
    assert option["default"] == ""
    assert HMAC in option["description"] and "codemode" in option["description"]


# --- no literal placeholder can reach the server ----------------------------------------------
#
# The MCPB reference substitution (@anthropic-ai/mcpb dist/shared/config.js,
# getMcpConfigForManifest) merges each option default first, then the user values, and
# replaces ``${user_config.X}`` only for a key present in that merge: an optional option with
# no default stays the literal text ``${user_config.X}`` in the server environment.


def _options_and_env(surface: str) -> tuple[dict[str, dict], dict[str, str]]:
    if surface == "claude-desktop":
        return _desktop_options(), _desktop_env()
    plugin = _load(CLAUDE_DIR / ".claude-plugin/plugin.json")
    return plugin["userConfig"], _claude_env()  # type: ignore[index]


@pytest.mark.parametrize("surface", ["claude-desktop", "claude-plugin"])
def test_every_referenced_option_is_declared_and_optional_ones_have_a_default(
    surface: str,
) -> None:
    options, env = _options_and_env(surface)
    referenced = {name for value in env.values() for name in PLACEHOLDER.findall(value)}
    assert referenced <= set(options), (
        f"{surface}: undeclared option(s) {referenced - set(options)}"
    )
    for name in sorted(referenced):
        if not options[name].get("required", False):
            assert "default" in options[name], f"{surface}: optional {name} has no default"


def _resolve_with_defaults(env: dict[str, str], options: dict[str, dict], **user: str) -> dict:
    """The server environment the MCPB reference code builds: defaults, then user values."""
    values = {k: o["default"] for k, o in options.items() if "default" in o} | user
    return {
        key: PLACEHOLDER.sub(lambda m: str(values.get(m.group(1), m.group(0))), text)
        for key, text in env.items()
    }


def _hmac_key() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode()


def _apply(monkeypatch: pytest.MonkeyPatch, env: dict[str, str]) -> None:
    for key, value in env.items():
        monkeypatch.setenv(key, value)


@pytest.mark.parametrize("tool_mode", ["discovery", "full"])
def test_desktop_blank_hmac_option_starts_every_mode_but_codemode(
    monkeypatch: pytest.MonkeyPatch, tool_mode: str
) -> None:
    options, env = _options_and_env("claude-desktop")
    resolved = _resolve_with_defaults(
        env, options, unifi_api_key="test-key-not-real", tool_mode=tool_mode
    )
    assert not any("${" in value for value in resolved.values())
    assert resolved[HMAC] == ""
    _apply(monkeypatch, resolved)
    settings = Settings()
    assert settings.audit_hmac_key is None
    assert settings.tool_mode == tool_mode
    policy.operator_policy(resolved, None)


def test_desktop_codemode_with_blank_key_fails_naming_the_setting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    options, env = _options_and_env("claude-desktop")
    resolved = _resolve_with_defaults(
        env, options, unifi_api_key="test-key-not-real", tool_mode="codemode"
    )
    _apply(monkeypatch, resolved)
    with pytest.raises(ValidationError, match=HMAC):
        Settings()


def test_desktop_codemode_with_a_key_starts(monkeypatch: pytest.MonkeyPatch) -> None:
    options, env = _options_and_env("claude-desktop")
    key = _hmac_key()
    resolved = _resolve_with_defaults(
        env,
        options,
        unifi_api_key="test-key-not-real",
        tool_mode="codemode",
        audit_hmac_key=key,
    )
    _apply(monkeypatch, resolved)
    settings = Settings()
    assert settings.tool_mode == "codemode"
    assert settings.audit_hmac_key is not None
    assert settings.audit_hmac_key_bytes() is not None


def test_an_unexpanded_placeholder_is_never_accepted_as_the_hmac_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If a host ever left the literal text in place the server would refuse to start."""
    monkeypatch.setenv("UNIFI_API_KEY", "test-key-not-real")
    monkeypatch.setenv(HMAC, "${user_config.audit_hmac_key}")
    with pytest.raises(ValidationError, match=HMAC):
        Settings()


# --- every instruction to set UNIFI_EXCLUDE reaches the server ---------------------------------

EXCLUDE = "UNIFI_EXCLUDE"
DESKTOP_MANUAL_CONFIG = "docs/CLIENT-SETUP.md#use-with-claude-desktop"


def _paragraphs_naming(surface: str, name: str) -> list[tuple[Path, str]]:
    return [(path, unit) for path in SURFACES[surface] for unit in _units(path) if name in unit]


def test_codex_forwards_exclude_because_its_readme_tells_users_to_set_it() -> None:
    assert _paragraphs_naming("codex", EXCLUDE), "the Codex README no longer mentions the profile"
    assert EXCLUDE in _codex_forwarded()


def test_desktop_bundle_cannot_carry_exclude_and_points_to_the_manual_config() -> None:
    """An empty UNIFI_EXCLUDE stops the server, so an optional blank-by-default option cannot
    carry it; the bundle README must send users to the manual configuration instead."""
    with pytest.raises(policy.StartupRefusal, match=EXCLUDE):
        policy.operator_policy({EXCLUDE: ""}, None)
    assert EXCLUDE not in _desktop_env()
    found = _paragraphs_naming("claude-desktop", EXCLUDE)
    assert found, "the Claude Desktop README no longer mentions the profile"
    for path, unit in found:
        assert DESKTOP_MANUAL_CONFIG in unit, (
            f"{path.relative_to(ROOT)} mentions {EXCLUDE} without saying where it can be set: "
            f"{unit[:120]!r}"
        )


@pytest.mark.parametrize("surface", ["claude-desktop", "claude-plugin"])
def test_resolved_environment_passes_the_startup_policy_check(surface: str) -> None:
    """Every blank default must be a value the startup policy grammar accepts as unset."""
    options, env = _options_and_env(surface)
    resolved = _resolve_with_defaults(env, options, unifi_api_key="test-key-not-real")
    assert not any("${" in value for value in resolved.values())
    strict = (EXCLUDE, "UNIFI_FAMILY_ALLOW", "UNIFI_WRITE_EXCEPTIONS")
    blank = sorted(k for k in strict if resolved.get(k) == "")
    assert not blank, f"{surface} would send blank {blank}, which fails startup"
    policy.operator_policy(resolved, None)
