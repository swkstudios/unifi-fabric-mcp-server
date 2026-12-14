"""The derived write-tool audit follows deeper attribute chains and local imports.

``_read_only_audit.write_verbs_for`` walks the call graph from a tool's implementation.
A write reached through ``package.module.function(...)`` (more than one attribute), or
through a name the function imports in its own body, must be found: a tool whose write
the walk misses is annotated read-only and offered where only reads are allowed.
"""

from __future__ import annotations

import importlib
import sys
import textwrap
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType

import pytest

from unifi_fabric._read_only_audit import (
    derive_write_tools,
    is_destructive,
    reaches_upstream,
    write_verbs_for,
)

PACKAGE = "unifi_fabric_p10probe"

_FILES = {
    "__init__.py": "",
    "deep/__init__.py": "",
    "deep/writer.py": """
        def send(client):
            return client.post("/probe")

        def remove(client):
            return client.delete("/probe")

        def read(client):
            return client.get("/probe")
        """,
    "tools.py": f"""
        import {PACKAGE}.deep.writer
        from {PACKAGE} import deep
        from . import deep as nested


        def chain_tool(client):
            return deep.writer.send(client)


        def aliased_chain_tool(client):
            return nested.writer.remove(client)


        def dotted_chain_tool(client):
            return {PACKAGE}.deep.writer.send(client)


        def local_from_import_tool(client):
            from .deep.writer import send

            return send(client)


        def local_aliased_import_tool(client):
            from .deep.writer import remove as drop

            return drop(client)


        def local_module_import_tool(client):
            from .deep import writer

            return writer.send(client)


        def local_absolute_import_tool(client):
            from {PACKAGE}.deep.writer import send

            return send(client)


        def local_plain_import_tool(client):
            import {PACKAGE}.deep.writer as target

            return target.send(client)


        def local_dotted_import_tool(client):
            import {PACKAGE}.deep.writer

            return {PACKAGE}.deep.writer.remove(client)


        def nested_function_import_tool(client):
            def inner():
                from .deep.writer import send

                return send(client)

            return inner()


        def chain_read_tool(client):
            return deep.writer.read(client)


        def local_import_read_tool(client):
            from .deep.writer import read

            return read(client)


        class ImportedReader:
            def read(client):
                from .deep.writer import read
                return read(client)


        def unresolvable_tool(client):
            from .deep import missing_name

            return missing_name.anything(client).deeper.call()
        """,
}

#: tool -> the write verbs the walk must find.
WRITES = {
    "chain_tool": {"POST"},
    "aliased_chain_tool": {"DELETE"},
    "dotted_chain_tool": {"POST"},
    "local_from_import_tool": {"POST"},
    "local_aliased_import_tool": {"DELETE"},
    "local_module_import_tool": {"POST"},
    "local_absolute_import_tool": {"POST"},
    "local_plain_import_tool": {"POST"},
    "local_dotted_import_tool": {"DELETE"},
    "nested_function_import_tool": {"POST"},
}
READS = ("chain_read_tool", "local_import_read_tool")


@pytest.fixture(scope="module")
def probe(tmp_path_factory: pytest.TempPathFactory) -> Iterator[ModuleType]:
    root = tmp_path_factory.mktemp("audit_probe")
    for name, source in _FILES.items():
        path = Path(root, PACKAGE, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(source), encoding="utf-8")
    sys.path.insert(0, str(root))
    try:
        yield importlib.import_module(f"{PACKAGE}.tools")
    finally:
        sys.path.remove(str(root))
        for name in [m for m in sys.modules if m == PACKAGE or m.startswith(PACKAGE + ".")]:
            sys.modules.pop(name, None)


@pytest.mark.parametrize("tool", sorted(WRITES))
def test_a_write_behind_a_chain_or_a_local_import_is_found(probe: ModuleType, tool: str) -> None:
    assert write_verbs_for(getattr(probe, tool)) == WRITES[tool]


@pytest.mark.parametrize("tool", sorted(WRITES))
def test_such_a_tool_is_never_derived_read_only(probe: ModuleType, tool: str) -> None:
    class Tool:
        def __init__(self, name: str) -> None:
            self.name = name
            self.fn = getattr(probe, name)

    assert derive_write_tools([Tool(tool), Tool("chain_read_tool")]) == {tool}
    assert reaches_upstream(getattr(probe, tool))
    assert is_destructive(getattr(probe, tool)) == ("DELETE" in WRITES[tool])


@pytest.mark.parametrize("tool", READS)
def test_a_read_behind_a_chain_or_a_local_import_stays_a_read(probe: ModuleType, tool: str) -> None:
    assert write_verbs_for(getattr(probe, tool)) == set()
    assert reaches_upstream(getattr(probe, tool))
    assert not is_destructive(getattr(probe, tool))


def test_an_unresolved_imported_name_fails_closed(
    probe: ModuleType, caplog: pytest.LogCaptureFixture
) -> None:
    assert write_verbs_for(probe.unresolvable_tool)
    assert reaches_upstream(probe.unresolvable_tool)
    assert f"{PACKAGE}.deep.missing_name" in caplog.text


def test_a_local_import_is_followed_beside_a_module_global_of_the_same_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The local binding is the one that runs; the global is followed too, because an
    # import in a nested function shadows it only there. Either way no write is hidden.
    name = "unifi_fabric_p10shadow"
    Path(tmp_path, f"{name}.py").write_text(
        textwrap.dedent(
            f"""
            def send(client):
                return client.get("/probe")

            def writer(client):
                return client.put("/probe")

            def tool(client):
                from {name} import writer as send

                return send(client)

            def reader(client):
                return send(client)

            def outer(client):
                def inner():
                    from {name} import send as writer

                    return writer(client)

                inner()
                return writer(client)
            """
        ),
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    module = importlib.import_module(name)
    try:
        assert write_verbs_for(module.tool) == {"PUT"}
        assert write_verbs_for(module.reader) == set()
        # ``writer`` is the global (a PUT) in ``outer`` and a read only inside ``inner``.
        assert write_verbs_for(module.outer) == {"PUT"}
    finally:
        sys.modules.pop(name, None)


def test_loaded_local_writer_is_a_write_without_importing(
    probe: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    attempted = []
    monkeypatch.setattr(importlib, "import_module", lambda name: attempted.append(name))
    assert write_verbs_for(probe.local_from_import_tool) == {"POST"}
    assert reaches_upstream(probe.local_from_import_tool)
    assert attempted == []


@pytest.mark.parametrize("exists", [False, True], ids=["missing", "unloaded"])
def test_local_import_uses_source_or_fails_closed_without_importing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    exists: bool,
) -> None:
    name = "unifi_fabric_p10cold"
    tool_name = "unifi_fabric_p10coldtool"
    if exists:
        Path(tmp_path, f"{name}.py").write_text(
            "def send(client):\n    return writer(client)\n"
            'def writer(client):\n    return client.post("/probe")\n',
            encoding="utf-8",
        )
    Path(tmp_path, f"{tool_name}.py").write_text(
        f"def tool(client):\n    from {name} import send\n    return send(client)\n",
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    module = importlib.import_module(tool_name)
    attempted = []
    original_import = importlib.import_module

    def record_import(target: str) -> ModuleType:
        attempted.append(target)
        return original_import(target)

    monkeypatch.setattr(importlib, "import_module", record_import)
    try:
        assert name not in sys.modules
        verbs = write_verbs_for(module.tool)
        assert attempted == [], "the audit must not load even an importable helper"
        assert name not in sys.modules
        assert verbs, "unresolved imports must never derive read-only"
        assert reaches_upstream(module.tool)
        assert (f"{name}.send" in caplog.text) is (not exists)
        assert attempted == []
        assert name not in sys.modules
    finally:
        sys.modules.pop(tool_name, None)
        sys.modules.pop(name, None)


def test_unloaded_read_helper_is_analysed_without_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    name = "unifi_fabric_p10source"
    tool_name = name + "_tool"
    Path(tmp_path, f"{name}.py").write_text(
        'raise AssertionError("source must not execute")\n'
        'def send(client):\n    return client.get("/probe")\n',
        encoding="utf-8",
    )
    Path(tmp_path, f"{tool_name}.py").write_text(
        f"def tool(client):\n    from {name} import send\n    return send(client)\n",
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    module = importlib.import_module(tool_name)
    try:
        assert write_verbs_for(module.tool) == set()
        assert reaches_upstream(module.tool)
        assert name not in sys.modules
        assert "could not resolve" not in caplog.text
    finally:
        sys.modules.pop(tool_name, None)


def test_unloaded_parent_package_is_not_executed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    package = "unifi_fabric_p10staticparent"
    folder = tmp_path / package
    folder.mkdir()
    (folder / "__init__.py").write_text('raise AssertionError("no package execution")\n')
    (folder / "helper.py").write_text('def send(client):\n    return client.put("/probe")\n')
    tool_name = package + "_tool"
    (tmp_path / f"{tool_name}.py").write_text(
        f"def tool(client):\n    from {package}.helper import send\n    return send(client)\n"
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    module = importlib.import_module(tool_name)
    try:
        assert write_verbs_for(module.tool) == {"PUT"}
        assert reaches_upstream(module.tool)
        assert package not in sys.modules
        assert package + ".helper" not in sys.modules
    finally:
        sys.modules.pop(tool_name, None)


def test_loaded_class_resolves_relative_import_in_its_defining_package(probe: ModuleType) -> None:
    assert write_verbs_for(probe.ImportedReader) == set()
    assert reaches_upstream(probe.ImportedReader)


@pytest.mark.parametrize("kind", ["alias", "class"])
@pytest.mark.parametrize("verb", ["get", "put"])
def test_source_callable_bindings_keep_their_read_write_classification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str, verb: str
) -> None:
    name = f"unifi_fabric_p10bind_{kind}_{verb}"
    target = name + "_tool"
    source = (
        f'def send(client):\n    return client.{verb}("/probe")\nrun = send\n'
        if kind == "alias"
        else f'class Runner:\n    def run(client):\n        return client.{verb}("/probe")\n'
    )
    (tmp_path / f"{name}.py").write_text(source)
    binding = "run" if kind == "alias" else "Runner"
    call = "run" if kind == "alias" else "Runner.run"
    (tmp_path / f"{target}.py").write_text(
        f"def tool(client):\n    from {name} import {binding}\n    return {call}(client)\n"
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    tool = importlib.import_module(target)
    try:
        assert write_verbs_for(tool.tool) == (set() if verb == "get" else {"PUT"})
        assert reaches_upstream(tool.tool)
        assert name not in sys.modules
    finally:
        sys.modules.pop(target, None)


@pytest.mark.parametrize("entry", ["tool", "plain_read"])
def test_unknown_source_value_fails_closed_without_tainting_a_plain_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    entry: str,
) -> None:
    name = "unifi_fabric_p10unknown"
    target = name + "_tool"
    backend = name + "_backend"
    (tmp_path / f"{backend}.py").write_text(
        'class Store:\n    def save(self):\n        return self.client.post("/probe")\n'
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    store_module = importlib.import_module(backend)
    calls = []
    factory_module = ModuleType("p10_factory_lib")

    def factory():
        calls.append("executed")
        return store_module.Store()

    factory_module.factory = factory
    monkeypatch.setitem(sys.modules, factory_module.__name__, factory_module)
    (tmp_path / f"{name}.py").write_text(
        "from p10_factory_lib import factory\nX = factory()\n"
        "def tool():\n    return X.save()\n"
        'def plain_read():\n    return {"local": True}\n'
    )
    (tmp_path / f"{target}.py").write_text(
        f"def tool():\n    from {name} import {entry}\n    return {entry}()\n"
    )
    importlib.invalidate_caches()
    wrapper = importlib.import_module(target)
    try:
        expected = {"POST"} if entry == "tool" else set()
        assert write_verbs_for(wrapper.tool) == expected
        assert reaches_upstream(wrapper.tool) is (entry == "tool")
        assert (f"{name}.X.save" in caplog.text) is (entry == "tool")
        assert name not in sys.modules
        assert calls == [], "source analysis must never execute the factory"
        assert write_verbs_for(store_module.Store.save) == {"POST"}
    finally:
        sys.modules.pop(target, None)
        sys.modules.pop(backend, None)


@pytest.mark.parametrize("style", ["dotted", "aliased"])
@pytest.mark.parametrize("verb", ["get", "put"])
def test_unloaded_real_package_dotted_import_keeps_its_source_binding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, style: str, verb: str
) -> None:
    import unifi_fabric

    child = f"_p10cold_{style}_{verb}"
    package = f"unifi_fabric.{child}"
    writer = package + ".writer"
    folder = tmp_path / child
    folder.mkdir()
    (folder / "__init__.py").write_text('raise AssertionError("no package execution")\n')
    (folder / "writer.py").write_text(
        'raise AssertionError("no writer execution")\n'
        f'def send(client):\n    return client.{verb}("/probe")\n'
    )
    target = f"unifi_fabric_p10dotted_{style}_{verb}"
    binding = writer if style == "dotted" else "writer"
    statement = f"import {writer}" + (" as writer" if style == "aliased" else "")
    (tmp_path / f"{target}.py").write_text(
        f"def tool(client):\n    {statement}\n    return {binding}.send(client)\n"
    )
    monkeypatch.setattr(unifi_fabric, "__path__", [str(tmp_path), *unifi_fabric.__path__])
    monkeypatch.syspath_prepend(str(tmp_path))
    wrapper = importlib.import_module(target)
    try:
        assert package not in sys.modules and writer not in sys.modules
        assert write_verbs_for(wrapper.tool) == (set() if verb == "get" else {"PUT"})
        assert reaches_upstream(wrapper.tool)
        assert package not in sys.modules and writer not in sys.modules
        assert child not in vars(unifi_fabric), "audit must not attach source-only children"
    finally:
        sys.modules.pop(target, None)


@pytest.mark.parametrize("missing", ["child", "function"])
def test_unresolved_segment_of_a_plain_dotted_import_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    missing: str,
) -> None:
    import unifi_fabric

    child = f"_p10missing_{missing}"
    package = f"unifi_fabric.{child}"
    folder = tmp_path / child
    folder.mkdir()
    (folder / "__init__.py").write_text("")
    (folder / "reader.py").write_text('def read():\n    return "local"\n')
    path = package + (".absent.read" if missing == "child" else ".reader.absent")
    target = "unifi_fabric_p10missing_" + missing
    (tmp_path / f"{target}.py").write_text(
        f"def tool():\n    import {package}.reader\n    return {path}()\n"
    )
    monkeypatch.setattr(unifi_fabric, "__path__", [str(tmp_path), *unifi_fabric.__path__])
    monkeypatch.syspath_prepend(str(tmp_path))
    wrapper = importlib.import_module(target)
    try:
        assert write_verbs_for(wrapper.tool) == {"POST"}
        assert reaches_upstream(wrapper.tool)
        assert path.rsplit(".", 1)[0] in caplog.text
        assert package not in sys.modules and package + ".reader" not in sys.modules
    finally:
        sys.modules.pop(target, None)


@pytest.mark.parametrize("loaded", [False, True], ids=["unloaded", "loaded"])
@pytest.mark.parametrize("external", ["colorsys", "httpx"])
def test_external_local_import_classification_is_independent_of_import_order(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    loaded: bool,
    external: str,
) -> None:
    target = f"unifi_fabric_p10external_{external}_{loaded}"
    call = "colorsys.rgb_to_hsv(0, 0, 0)" if external == "colorsys" else 'httpx.post("/probe")'
    (tmp_path / f"{target}.py").write_text(
        f"def tool():\n    import {external}\n    return {call}\n"
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    wrapper = importlib.import_module(target)
    external_module = importlib.import_module(external)
    if loaded:
        monkeypatch.setitem(sys.modules, external, external_module)
    else:
        monkeypatch.delitem(sys.modules, external)
    try:
        assert write_verbs_for(wrapper.tool) == (set() if external == "colorsys" else {"POST"})
        if external == "colorsys":
            assert not reaches_upstream(wrapper.tool)
        assert "could not resolve" not in caplog.text
        assert (external in sys.modules) is loaded
    finally:
        sys.modules.pop(target, None)


@pytest.mark.parametrize("where", ["local", "source"])
@pytest.mark.parametrize("style", ["from", "module", "alias", "dotted"])
def test_loaded_external_reexport_of_a_package_writer_is_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str, style: str
) -> None:
    name = f"unifi_fabric_p10reexport_{where}_{style}"
    (tmp_path / f"{name}.py").write_text('def send(client):\n    return client.post("/probe")\n')
    statement, call = {
        "from": ("from p10_extshim import helper", "helper"),
        "module": ("import p10_extshim", "p10_extshim.helper"),
        "alias": ("import p10_extshim as shim", "shim.helper"),
        "dotted": ("import p10_extpkg.sub", "p10_extpkg.sub.helper"),
    }[style]
    source = (
        f"def tool(client):\n    {statement}\n    return {call}(client)\n"
        if where == "local"
        else f"{statement}\ndef tool(client):\n    return {call}(client)\n"
    )
    target = name + "_tool"
    cold = name + "_cold"
    (tmp_path / f"{cold}.py").write_text(source)
    (tmp_path / f"{target}.py").write_text(
        source
        if where == "local"
        else f"def tool(client):\n    from {cold} import tool\n    return tool(client)\n"
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    writer = importlib.import_module(name)
    shim = ModuleType("p10_extpkg.sub" if style == "dotted" else "p10_extshim")
    shim.helper = writer.send
    shim.__file__ = str(tmp_path / "p10_extshim.py")
    attempted = []
    shim.__getattr__ = lambda attr: attempted.append(attr)
    monkeypatch.setitem(sys.modules, shim.__name__, shim)
    if style == "dotted":
        root = ModuleType("p10_extpkg")
        root.__path__ = []
        root.__file__ = str(tmp_path / "p10_extpkg" / "__init__.py")
        root.sub = shim
        monkeypatch.setitem(sys.modules, root.__name__, root)
    wrapper = importlib.import_module(target)
    try:
        assert write_verbs_for(wrapper.tool) == {"POST"}
        assert reaches_upstream(wrapper.tool)
        assert cold not in sys.modules
        assert attempted == [], "module __getattr__ must never run"
    finally:
        sys.modules.pop(target, None)
        sys.modules.pop(name, None)


@pytest.mark.parametrize("entry", ["run", "plain_read"])
def test_unknown_callable_source_value_fails_closed_without_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    entry: str,
) -> None:
    import unifi_fabric

    name = "unifi_fabric._p10opaque_callable"
    (tmp_path / "_p10opaque_callable.py").write_text(
        "from p10_review_factory import factory\nX = factory()\n"
        "def run(client):\n    return X(client)\n"
        'def plain_read(client):\n    return {"local": True}\n'
    )
    target = "unifi_fabric_p10opaque_callable_tool"
    (tmp_path / f"{target}.py").write_text(
        f"def tool(client):\n    from {name} import {entry}\n    return {entry}(client)\n"
    )
    calls = []
    factory_module = ModuleType("p10_review_factory")

    def factory():
        calls.append("executed")
        return lambda client: client.put("/probe")

    factory_module.factory = factory
    monkeypatch.setitem(sys.modules, factory_module.__name__, factory_module)
    monkeypatch.setattr(unifi_fabric, "__path__", [str(tmp_path), *unifi_fabric.__path__])
    monkeypatch.syspath_prepend(str(tmp_path))
    wrapper = importlib.import_module(target)
    try:
        assert write_verbs_for(wrapper.tool) == ({"POST"} if entry == "run" else set())
        assert reaches_upstream(wrapper.tool) is (entry == "run")
        assert (f"{name}.X" in caplog.text) is (entry == "run")
        assert name not in sys.modules
        assert calls == [], "opaque callable factory must never execute"
    finally:
        sys.modules.pop(target, None)
