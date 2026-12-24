"""The xdist controller prepares only Hypothesis codec data before workers start."""

from types import SimpleNamespace

from tests import _hypothesis_cache, conftest


def test_controller_warms_codec_cache(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setenv("PYTEST_ADDOPTS", "--cov=src/unifi_fabric")
    monkeypatch.setenv("COVERAGE_FILE", str(tmp_path / "outer.coverage"))
    monkeypatch.setenv("COV_CORE_SOURCE", "src/unifi_fabric")
    monkeypatch.setenv("CI_COLLECT_DIR", str(tmp_path / "outer-collect"))
    monkeypatch.setattr(
        conftest.subprocess, "run", lambda *args, **kwargs: calls.append((args, kwargs))
    )
    config = SimpleNamespace(getoption=lambda *_args, **_kwargs: 2)
    conftest.pytest_sessionstart(SimpleNamespace(config=config))
    assert len(calls) == 1
    args, kwargs = calls[0]
    assert args[0] == [conftest.sys.executable, "-m", "tests._hypothesis_cache"]
    assert set(kwargs) == {"check", "env"}
    assert kwargs["check"] is True
    for forbidden in ("PYTEST_ADDOPTS", "COVERAGE_FILE", "COV_CORE_SOURCE", "CI_COLLECT_DIR"):
        assert forbidden not in kwargs["env"]


def test_hypothesis_cache_module_warms_utf8_codec(monkeypatch, tmp_path):
    warmed = []
    checked = []
    fake_cache = tmp_path / "codec-v2-utf-8"
    fake_cache.write_bytes(b"ok")
    monkeypatch.setattr(_hypothesis_cache, "intervals_from_codec", warmed.append)
    monkeypatch.setattr(
        _hypothesis_cache, "charmap_file", lambda name: checked.append(name) or fake_cache
    )
    _hypothesis_cache.main()
    assert warmed == ["utf-8"]
    assert checked == ["codec-v2-utf-8"]


def test_worker_and_serial_run_do_not_prewarm(monkeypatch):
    def unexpected(*_args, **_kwargs):
        raise AssertionError("only the xdist controller should prewarm")

    monkeypatch.setattr(conftest.subprocess, "run", unexpected)
    serial = SimpleNamespace(getoption=lambda *_args, **_kwargs: 0)
    worker = SimpleNamespace(workerinput={}, getoption=lambda *_args, **_kwargs: 2)
    conftest.pytest_sessionstart(SimpleNamespace(config=serial))
    conftest.pytest_sessionstart(SimpleNamespace(config=worker))
