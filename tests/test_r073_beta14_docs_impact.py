from scripts import docs_impact


def test_settings_defaults_use_validation_alias_or_model_prefix():
    old = """from pydantic import Field
class MCPTransportSettings:
    model_config = {"env_prefix": "MCP_"}
    cache_ttl: int = Field(default=30, validation_alias="UNIFI_MCP_CACHE_TTL")
    bind: str = Field(default="127.0.0.2")
"""
    new = old.replace("default=30", "default=60").replace("127.0.0.2", "127.0.0.3")
    diff = """diff --git a/src/unifi_fabric/config.py b/src/unifi_fabric/config.py
--- a/src/unifi_fabric/config.py
+++ b/src/unifi_fabric/config.py
@@ -3,1 +3,1 @@
-    cache_ttl: int = Field(default=30, validation_alias="UNIFI_MCP_CACHE_TTL")
+    cache_ttl: int = Field(default=60, validation_alias="UNIFI_MCP_CACHE_TTL")
"""
    found = docs_impact.extract(diff, lambda side, _: old if side == "old" else new)
    names = {symbol.name for symbol in found.symbols if symbol.kind in {"env", "default"}}
    assert "UNIFI_MCP_CACHE_TTL" in names
    assert "MCP_BIND" in names
    assert "UNIFI_CACHE_TTL" not in names


def test_cli_uses_public_origin_main_default(monkeypatch, capsys):
    from subprocess import CompletedProcess

    commands = []

    def fake_git(*args):
        commands.append(args)
        return CompletedProcess(args, 0, stdout="", stderr="")

    monkeypatch.setattr(docs_impact, "git", fake_git)
    monkeypatch.setattr(docs_impact, "read_revision", lambda *_: lambda *_: None)
    monkeypatch.setattr(docs_impact, "load_docs", lambda *_: {})
    assert docs_impact.main([]) == 0
    assert ("diff", "--no-color", "-U0", "origin/main...HEAD") in commands


def test_actual_settings_schema_uses_canonical_environment_aliases():
    from pathlib import Path

    config = Path("src/unifi_fabric/config.py").read_text()
    fields = docs_impact._config_defaults(config)
    assert fields["cache_ttl"][0] == "UNIFI_MCP_CACHE_TTL"
    assert fields["bearer_token"][0] == "MCP_BEARER_TOKEN"
