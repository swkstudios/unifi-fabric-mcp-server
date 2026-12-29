"""scripts/gen_catalog_figures.py: peer failure and interruption handling, published pins."""

import contextlib
import importlib.util
import os
import re
import shutil
import signal
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path

import pytest

from scripts import gen_catalog_figures as gen

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    "child",
    [
        "import sys; sys.stderr.write('early diagnostic\\n'); sys.exit(3)",
        (
            "import os,sys; sys.stderr.write('EOF diagnostic\\n'); "
            "sys.stderr.flush(); os.close(1); sys.stdin.buffer.read()"
        ),
    ],
)
def test_failure_reports_context_and_stderr(monkeypatch, child, capsys):
    real = subprocess.Popen
    monkeypatch.setattr(
        gen.subprocess, "Popen", lambda *a, **kw: real([sys.executable, "-c", child], **kw)
    )
    with pytest.raises(RuntimeError) as exc:
        gen._tools_list(None)
    assert "request 1" in str(exc.value)
    assert "diagnostic" in str(exc.value)
    assert "catalog peer" in capsys.readouterr().err


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
def test_signal_reports_context_and_reaps_child(sig):
    code = """
import subprocess,sys
from scripts import gen_catalog_figures as gen
real = subprocess.Popen
def child(*a, **kw):
    child_code = (
        "import sys; sys.stderr.write('signal evidence' + chr(10)); sys.stderr.flush(); "
        "print('ready', flush=True); sys.stdin.buffer.read()"
    )
    proc = real([sys.executable, '-c', child_code], **kw)
    raw = proc.stdout
    class Reader:
        def readline(self):
            assert raw.readline() == b"ready" + bytes([10])
            print(f'entered read {proc.pid}', file=sys.stderr, flush=True)
            return raw.readline()
    proc.stdout = Reader()
    return proc
gen.subprocess.Popen = child
gen._tools_list(None)
"""
    proc = subprocess.Popen(  # noqa: S603 - fixed hermetic child code
        [sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    try:
        while True:
            line = proc.stderr.readline()
            match = re.search(r"entered read (\d+)", line)
            if match or not line:
                break
        assert match, line
        child_pid = int(match[1])
        proc.send_signal(sig)
        _, err = proc.communicate()
        assert proc.returncode != 0
        assert "request 1" in err
        assert "signal evidence" in err
        with pytest.raises(ProcessLookupError):
            os.kill(child_pid, 0)
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()


def test_stderr_shown_on_peer_failure(monkeypatch):
    real = subprocess.Popen
    child = "import sys; sys.stderr.write('catalog capture evidence\\n'); sys.exit(2)"
    monkeypatch.setattr(
        gen.subprocess,
        "Popen",
        lambda *args, **kwargs: real([sys.executable, "-c", child], **kwargs),
    )
    with pytest.raises(RuntimeError, match="catalog capture evidence"):
        gen._tools_list(None)


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
def test_signal_during_diagnostic_write_reaps_child(sig):
    code = r"""
import os,signal,subprocess,sys
from scripts import gen_catalog_figures as gen
real = subprocess.Popen
def child(*a, **kw):
    proc = real([sys.executable, '-c', 'import sys; sys.stdin.buffer.read()'], **kw)
    print(f'child {proc.pid}', flush=True)
    return proc
class InterruptingStderr:
    busy = False
    def write(self, text):
        if self.busy:
            raise RuntimeError('reentrant diagnostic write')
        self.busy = True
        try:
            if 'sending request 1 initialize' in text:
                os.kill(os.getpid(), SIGNAL)
            return sys.__stderr__.write(text)
        finally:
            self.busy = False
    def flush(self):
        sys.__stderr__.flush()
    def fileno(self):
        return 2
gen.subprocess.Popen = child
sys.stderr = InterruptingStderr()
gen._tools_list(None)
""".replace("SIGNAL", str(int(sig)))
    proc = subprocess.Popen(  # noqa: S603 - fixed hermetic child code
        [sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    out, err = proc.communicate()
    match = re.search(r"child (\d+)", out)
    assert match, (out, err)
    assert proc.returncode == 128 + int(sig)
    assert "request 1" in err
    assert "Traceback" not in err
    with pytest.raises(ProcessLookupError):
        os.kill(int(match[1]), 0)


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
def test_signal_before_peer_registration_reaps_child(sig):
    code = r"""
import inspect,os,signal,subprocess,sys
from scripts import gen_catalog_figures as gen
real = subprocess.Popen
children = []
def spawn(*args, **kwargs):
    child = real([sys.executable, "-c", "import sys; sys.stdin.buffer.read()"], **kwargs)
    children.append(child)
    print(f"child {child.pid}", flush=True)
    return child
gen.subprocess.Popen = spawn
lines, first = inspect.getsourcelines(gen._tools_list)
boundary = first + next(i for i,line in enumerate(lines) if "peer = getattr(proc," in line)
def trace(frame, event, arg):
    if frame.f_code is gen._tools_list.__code__ and event == "line" and frame.f_lineno == boundary:
        sys.settrace(None)
        os.kill(os.getpid(), SIGNAL)
    return trace
try:
    sys.settrace(trace)
    try:
        gen._tools_list(None)
    except SystemExit as exc:
        assert children[0].poll() is not None, "child is still alive after signal"
        raise
    raise AssertionError("signal did not interrupt measurement")
finally:
    sys.settrace(None)
    for child in children:
        if child.poll() is None:
            child.kill()
        child.wait()
""".replace("SIGNAL", str(int(sig)))
    proc = subprocess.Popen(  # noqa: S603 - fixed hermetic child code
        [sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    out, err = proc.communicate()
    match = re.search(r"child (\d+)", out)
    assert match, (out, err)
    assert proc.returncode == 128 + int(sig), err
    assert "request 1" in err
    assert "Traceback" not in err
    with pytest.raises(ProcessLookupError):
        os.kill(int(match[1]), 0)


def test_real_catalog_child_unblocks_signals_before_server_import(tmp_path, monkeypatch):
    package = tmp_path / "unifi_fabric"
    package.mkdir()
    (package / "__init__.py").write_text("")
    (package / "entrypoint.py").write_text(
        "import json,signal,sys\n"
        "blocked = sorted(signal.pthread_sigmask(signal.SIG_BLOCK, set()) & "
        "{signal.SIGINT, signal.SIGTERM})\n"
        "def main():\n"
        "    for line in sys.stdin:\n"
        "        msg = json.loads(line)\n"
        "        if 'id' in msg:\n"
        "            result = {'tools': [], 'blocked_signals': blocked}\n"
        "            print(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], "
        "'result': result}), flush=True)\n"
    )
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    before = signal.pthread_sigmask(signal.SIG_BLOCK, set())
    result, _ = gen._tools_list(None)
    assert signal.pthread_sigmask(signal.SIG_BLOCK, set()) == before
    assert result["blocked_signals"] == []


@contextlib.contextmanager
def _isolated_import_state():
    """Snapshot and restore ``sys.path`` and ``sys.modules`` around isolated script loads."""
    saved_path = sys.path[:]
    saved_modules = dict(sys.modules)
    try:
        yield
    finally:
        sys.path[:] = saved_path
        for key in list(sys.modules):
            if key not in saved_modules:
                sys.modules.pop(key, None)
            elif sys.modules[key] is not saved_modules[key]:
                sys.modules[key] = saved_modules[key]
        for key, module in saved_modules.items():
            if key not in sys.modules:
                sys.modules[key] = module


def _exec_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _references_under(root: Path) -> tuple[list[str], dict[str, list[str]]]:
    """Return any ``sys.path`` entries or ``sys.modules`` locations rooted under ``root``."""
    roots = (root, root.resolve())

    def _is_under(raw: str) -> bool:
        if not raw:
            return False
        candidate = Path(raw)
        return any(
            candidate.is_relative_to(base) or candidate.resolve().is_relative_to(base)
            for base in roots
        )

    leaked_paths = [entry for entry in sys.path if _is_under(entry)]
    leaked_modules: dict[str, list[str]] = {}
    for name, module in list(sys.modules.items()):
        locations: list[str] = []
        mod_file = getattr(module, "__file__", None)
        if isinstance(mod_file, str) and _is_under(mod_file):
            locations.append(mod_file)
        mod_path = getattr(module, "__path__", None)
        if isinstance(mod_path, Iterable) and not isinstance(mod_path, (str, bytes)):
            for entry in mod_path:
                if isinstance(entry, str) and _is_under(entry):
                    locations.append(entry)
        if locations:
            leaked_modules[name] = locations
    return leaked_paths, leaked_modules


def test_generator_uses_dated_baseline_for_unpublished_record(tmp_path):
    shutil.copytree(
        ROOT / "scripts", tmp_path / "scripts", ignore=shutil.ignore_patterns("__pycache__")
    )
    (tmp_path / "CHANGELOG.md").write_text("## [0.7.3]\n\n## [0.7.2] - 2026-11-01\n")
    (tmp_path / "scripts/published-version.txt").write_text("0.7.3\n")
    with _isolated_import_state():
        module = _exec_module("p25_generator_fixture", tmp_path / "scripts/gen_catalog_figures.py")
        assert module.PUBLISHED_VERSION == "0.7.2"
        assert (
            module.render_install_versions(
                "published 0.7.3 release; unifi-fabric-mcp-server==0.7.3", module.PUBLISHED_VERSION
            )
            == "published 0.7.2 release; unifi-fabric-mcp-server==0.7.2"
        )
        assert (tmp_path / "scripts/published-version.txt").read_text() == "0.7.3\n"
    assert _references_under(tmp_path) == ([], {})


def test_pin_regions_have_renderer_callbacks():
    from scripts import gen_catalog_figures as generator

    text = (
        "<!-- BEGIN GENERATED: install-pins-1 -->\n"
        "unifi-fabric-mcp-server==0.7.3\n"
        "<!-- END GENERATED -->\n"
    )
    callbacks = generator.install_pin_blocks(text, "0.7.2")
    assert set(callbacks) == {"install-pins-1"}
    assert callbacks["install-pins-1"]() == "unifi-fabric-mcp-server==0.7.2"


def test_pure_figure_helper_imports_without_release_helper(tmp_path):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    shutil.copy2(ROOT / "scripts/gen_catalog_figures.py", scripts)
    with _isolated_import_state():
        module = _exec_module(
            "p25_generator_without_release_helper", scripts / "gen_catalog_figures.py"
        )
        assert (
            module.mask_changelog_figures("## [0.7.3]\nHighlights: 7 tools\n")
            == "## [0.7.3]\nHighlights: # tools\n"
        )
    assert _references_under(tmp_path) == ([], {})


def test_published_version_override_reaches_readme_pin_renderer(monkeypatch):
    from scripts import gen_catalog_figures as generator

    text = (
        "<!-- BEGIN GENERATED: install-pins-1 -->\n"
        "unifi-fabric-mcp-server==0.7.2\n"
        "<!-- END GENERATED -->\n"
    )
    monkeypatch.setattr(generator, "PUBLISHED_VERSION", "9.9.9")
    monkeypatch.setattr(generator, "require_install_badges", lambda *_args: None)
    monkeypatch.setattr(generator, "readme_blocks", lambda _fig: {})
    monkeypatch.setattr(
        generator,
        "fill_blocks",
        lambda _path, _text, renderers: renderers["install-pins-1"](),
    )
    assert generator.render_readme(text, None) == "unifi-fabric-mcp-server==9.9.9"


def test_release_helper_cache_isolated_by_generator_location(tmp_path):
    prefix = "prepare_release_corpus"
    with _isolated_import_state():
        for key in [k for k in sys.modules if k.startswith(prefix)]:
            sys.modules.pop(key)
        for number in (1, 2):
            scripts = tmp_path / str(number) / "scripts"
            scripts.mkdir(parents=True)
            shutil.copy2(ROOT / "scripts/gen_catalog_figures.py", scripts)
            (scripts / "prepare_release.py").write_text(
                f'def published_version(root):\n    return "0.7.{number}"\n'
            )
            module = _exec_module(
                f"p25_location_generator_{number}", scripts / "gen_catalog_figures.py"
            )
            assert module.PUBLISHED_VERSION == f"0.7.{number}"
    assert _references_under(tmp_path) == ([], {})


def test_release_helper_code_location_is_independent_of_data_root(tmp_path, monkeypatch):
    with _isolated_import_state():
        module = _exec_module(
            "p25_generator_separate_data_root", ROOT / "scripts/gen_catalog_figures.py"
        )
        (tmp_path / "scripts").mkdir()
        (tmp_path / "scripts/published-version.txt").write_text("0.6.4\n")
        (tmp_path / "CHANGELOG.md").write_text("## [0.6.4] - 2026-01-01\n")
        monkeypatch.setattr(module, "ROOT", tmp_path)
        assert module.PUBLISHED_VERSION == "0.6.4"
    assert _references_under(tmp_path) == ([], {})


def test_pin_callbacks_use_fill_delimiter_without_accumulating_blank_lines(monkeypatch):
    from scripts import gen_catalog_figures as generator

    registry = generator._doc_blocks()
    monkeypatch.setattr(
        registry,
        "BLOCKS",
        (registry.Block("install-pins-1", "README.md", registry.CATALOG, "fixture"),),
    )
    monkeypatch.setattr(generator, "require_install_badges", lambda *_: None)
    monkeypatch.setattr(generator, "readme_blocks", lambda _: {})
    monkeypatch.setattr(generator, "PUBLISHED_VERSION", "0.7.2")
    for blank in ("", "\n"):
        text = (
            "<!-- BEGIN GENERATED: install-pins-1 -->\n"
            "unifi-fabric-mcp-server==0.7.3\n" + blank + "<!-- END GENERATED -->\n"
        )
        rendered = generator.render_readme(text, None)
        assert rendered == text.replace("==0.7.3", "==0.7.2")
        assert generator.render_readme(rendered, None) == rendered
