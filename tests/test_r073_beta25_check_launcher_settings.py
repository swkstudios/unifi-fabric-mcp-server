"""Recording launcher support cannot turn an undated future record into a release."""

from scripts import check_launcher_settings as settings


def test_record_refuses_unpublished_current_version(tmp_path, monkeypatch, capsys):
    (tmp_path / "scripts").mkdir()
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "0.7.3"\n')
    (tmp_path / "CHANGELOG.md").write_text("## [0.7.3]\n\n## [0.7.2] - 2026-11-01\n")
    (tmp_path / "scripts/published-version.txt").write_text("0.7.3\n")
    monkeypatch.setattr(settings, "ROOT", tmp_path)
    monkeypatch.setattr(settings, "current_names", lambda root: frozenset({"UNIFI_HOST"}))
    assert settings.main(["--record"]) == 2
    assert "published release is 0.7.2" in capsys.readouterr().err
    assert not (tmp_path / settings.RECORD).exists()
