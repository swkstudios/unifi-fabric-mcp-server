"""Shared pytest fixtures for the auth / transport / TLS matrix test suite.

Re-exports the Phase 1 streamable-http auth harness so any test module can request
``auth_http_client`` as a fixture without importing it directly. Phase 1
(``test_auth_http.py``) deliberately built that factory as "the reusable substrate
later phases extend"; surfacing it through ``conftest`` is how pytest shares a fixture
across modules cleanly (a direct import would shadow the parameter name and trip F811).

The fixture itself still lives in ``test_auth_http.py`` next to the bearer tests that
first introduced it; this module only makes it importable suite-wide.

Multi-key MSP substrate
-----------------------
``multikey_client`` / ``multikey_registry`` model the production reality that a single
server instance is configured with *several* API keys (200+ sites across multiple keys).
They are the shared substrate for every multi-key test: with a single configured key
``UniFiClient._default_key()`` always returns the correct key, so ``request(key=None)``
and ``request(key=<correct>)`` are indistinguishable and the multi-key routing bug class
is *structurally unrepresentable*. Two keys owning **disjoint** host sets
(``MULTIKEY_HOSTS_BY_LABEL``) make wrong-key routing produce a visibly wrong result, so a
test can actually fail when a request rides the wrong key.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import weakref
from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from fastmcp.utilities.logging import configure_logging

from tests._reload_caches import clear_function_keyed_caches

if TYPE_CHECKING:
    from unifi_fabric.client import UniFiClient
    from unifi_fabric.registry import Registry

pytest_plugins = [
    "tests._global_state_guard",
    "tests._worker_diagnostics",
    "tests._report_retention",
    "tests._server_import_isolation",
    "tests._sharding",
]

# Tests that run repository scripts which call ``ruff format`` call the tools installed
# beside this interpreter by name. CI installs them on PATH; a venv run
# (``.venv/bin/python -m pytest``) does not
# activate the venv, so its bin directory goes first on PATH, as activation would put it.
_INTERPRETER_BIN = str(Path(sys.executable).parent)
if _INTERPRETER_BIN not in os.environ.get("PATH", "").split(os.pathsep):
    os.environ["PATH"] = os.pathsep.join(
        part for part in (_INTERPRETER_BIN, os.environ.get("PATH", "")) if part
    )

# Synthetic upstream probes deliberately exercise many errors. Rendering their
# tracebacks through Rich/Pygments dominates those tests; retain ordinary exception
# logging and pytest's failure tracebacks. Explicit Rich scrubber tests opt in on
# their own logger. Configure the existing handler too (FastMCP configures at import).
configure_logging(enable_rich_tracebacks=False)


@pytest.fixture
def auth_http_client(monkeypatch):
    """Lazily delegate to ``tests.test_auth_http.auth_http_client`` without eager import."""
    from tests.test_auth_http import auth_http_client as _auth_http_client

    return _auth_http_client.__wrapped__(monkeypatch)


@pytest.fixture(scope="session", autouse=True)
def _warm_tool_catalog() -> None:
    """Resolve the lazy async catalog (and deferred steps) only when unifi_fabric is loaded.

    Deferred tool loading (public #41) is no longer forced at root conftest import time so
    non-server test modules do not pay for importing the server or every tool family.
    When any collected test imports ``unifi_fabric``, warm the catalog before any test
    starts its event loop so ``tools()`` and registered ``fn`` attributes are ready.
    """
    if "unifi_fabric.server" not in sys.modules and "tests._tool_catalog" not in sys.modules:
        return
    from tests._tool_catalog import tools

    tools()


def _clone_json(value: Any) -> Any:
    """A private copy of a JSON-shaped body; several times cheaper than ``deepcopy``."""
    if isinstance(value, dict):
        return {key: _clone_json(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_clone_json(item) for item in value]
    return value


@pytest.fixture(scope="module")
def large_body_cache() -> Iterator[None]:
    """Reuse the latest immutable big responses without retaining every route."""
    from tests import upstream_harness as uh

    cached_items: dict[tuple[str, int], list[dict[str, Any]]] = {}
    cached_resolutions: dict[tuple[str, str], Any] = {}
    original_items = uh.FakeUpstream._items
    original_resolution = uh.FakeUpstream._big_resolution

    def items(self: Any, path: str, count: int) -> list[dict[str, Any]]:
        if self.mode != "big":
            return original_items(self, path, count)
        key = (path, count)
        if key not in cached_items:
            # Tool batches revisit a route, but the entire module visits hundreds.
            # Keep reuse local instead of retaining all large fixture bodies.
            cached_items.clear()
            cached_items[key] = original_items(self, path, count)
        return _clone_json(cached_items[key])

    def resolution(self: Any, path: str, body: Any) -> Any:
        key = (path, json.dumps(body, sort_keys=True, default=str))
        if key not in cached_resolutions:
            cached_resolutions.clear()
            cached_resolutions[key] = original_resolution(self, path, body)
        return _clone_json(cached_resolutions[key])

    uh.FakeUpstream._items = items
    uh.FakeUpstream._big_resolution = resolution
    try:
        yield
    finally:
        uh.FakeUpstream._items = original_items
        uh.FakeUpstream._big_resolution = original_resolution


@pytest.fixture(autouse=True)
def _hermetic_credentials_env(request, monkeypatch):
    """Unit tests MUST be hermetic — never read a live credential from the ambient env.

    A real ``UNIFI_API_KEY`` / ``UNIFI_API_KEYS`` / ``MCP_BEARER_TOKEN`` in the process
    environment is otherwise silently pulled into ``Settings()`` / ``MCPTransportSettings()``
    (init kwargs do NOT stop pydantic-settings from populating *unset* fields like ``api_keys``
    from the environment). On an assertion failure the value is then printed to the log — which
    is exactly how a live key once leaked to disk (a previously documented failure mode).
    Stripping the credential/config
    namespaces before every unit test makes it impossible for a unit test to read them,
    regardless of how or where the suite is invoked.

    Integration tests (``@pytest.mark.integration``) are the deliberate exception: they exist to
    talk to a live console and must keep the real environment intact.
    """
    if request.node.get_closest_marker("integration"):
        return
    for var in list(os.environ):
        if var.upper().startswith(("UNIFI_", "MCP_", "FASTMCP_")):
            monkeypatch.delenv(var, raising=False)


_PACING_IMPORT_HOOK: _PacingImportHook | None = None


class _PacingImportHook:
    """Install the instant clock as soon as ``unifi_fabric.pacing`` is first imported."""

    def find_spec(self, fullname: str, path: Any, target: Any = None) -> Any:
        if fullname != "unifi_fabric.pacing":
            return None
        try:
            idx = sys.meta_path.index(self)
        except ValueError:
            return None
        for finder in sys.meta_path[idx + 1 :]:
            spec = finder.find_spec(fullname, path, target)
            if spec is not None and spec.loader is not None:
                loader = spec.loader
                orig_exec = loader.exec_module

                def _exec(module: Any, _loader: Any = loader, _orig: Any = orig_exec) -> None:
                    _loader.exec_module = _orig
                    _orig(module)
                    _install_instant_pacing()

                loader.exec_module = _exec  # type: ignore[method-assign]
                sys.meta_path.remove(self)
                return spec
        return None


def _install_instant_pacing() -> None:
    """Put the connector pacer on a clock whose sleep advances it instantly.

    The pacer sleeps when a console has already seen its cap of sends in the trailing 60 s.
    Tests (and the parametrization that calls tools while pytest is still collecting) send
    hundreds of stubbed requests to one synthetic console; on the real clock the 96th would
    wait out a real minute. Installed for the whole session in ``pytest_configure``, so
    collection is covered too, and again for each test with empty send logs.
    """
    from unifi_fabric import pacing

    state = {"now": 1000.0}

    def clock() -> float:
        return state["now"]

    async def sleep(seconds: float) -> None:
        state["now"] += max(seconds, 0.0)

    pacing.reset_registry()
    pacing.set_time_source(clock, sleep)


@pytest.fixture(autouse=True)
def _instant_connector_pacing():
    """Each test starts with empty send logs on the instant clock; the pacer's own tests
    install their own time source over it."""
    if "unifi_fabric.pacing" in sys.modules:
        _install_instant_pacing()
    yield
    if "unifi_fabric.pacing" in sys.modules:
        _install_instant_pacing()  # never the real clock between tests: collection may still run


@pytest.fixture(autouse=True)
def _reset_credential_providers():
    """Forget keys resolved from a key file or helper command: they are per process
    (resolved once at startup), so every test starts with none."""
    mod = sys.modules.get("unifi_fabric.credential_providers")
    if mod is not None:
        mod.reset()
    yield
    mod = sys.modules.get("unifi_fabric.credential_providers")
    if mod is not None:
        mod.reset()


@pytest.fixture(autouse=True)
def _forget_test_settings_holders():
    """Stop scrubbing log records of the keys of clients a test created, once it ends.

    Every ``UniFiClient`` registers itself in the process-wide
    ``secret_scrub._live_settings_holders`` WeakSet, and log free text is scrubbed of the
    keys of every client still alive there (``scrub_log_text`` masks a secret embedded in
    a larger word, by design). A client a test leaves behind as cyclic garbage stays
    registered until the garbage collector happens to run, so the one-letter key of a
    ``Settings(api_key="k")`` client masked the ``k`` of ``key`` in a later test's log
    message on one xdist worker and not on another. Holders registered before the test
    starts (session- or module-scoped clients) are kept.
    """
    mod = sys.modules.get("unifi_fabric.secret_scrub")
    before = weakref.WeakSet(mod._live_settings_holders) if mod is not None else None
    yield
    mod = sys.modules.get("unifi_fabric.secret_scrub")
    if mod is not None:
        for holder in list(mod._live_settings_holders):
            if before is None or holder not in before:
                mod._live_settings_holders.discard(holder)


@pytest.fixture(autouse=True)
def _reset_policy_state():
    """Forget the startup policy, exclusions and catalog a test's server lifespan installed.

    ``policy.current()`` fails closed to the startup exposure when one is recorded, so a
    lifespan run by one test must not change what a later test's fail-closed policy is.
    """
    yield
    mod = sys.modules.get("unifi_fabric.policy")
    if mod is not None:
        mod.clear_exposure()


@pytest.fixture(autouse=True)
def _reset_server_singletons(_hermetic_credentials_env, monkeypatch):
    """Keep import-time transport/auth construction local to the test that reloads it.

    Bearer, auth HTTP, transport-security and FastMCP adoption tests reload server
    under temporary environment values. Clearing only the lazy Settings/client/
    registry leaves the rebuilt MCP auth provider and transport config behind.
    Restore the entire module namespace together: reload redefines middleware
    classes and handler functions as well as mcp. Restoring only mcp would pair
    old middleware instances with new class identities. Re-imports must also
    restore external callbacks and the original module in both Python import
    bindings so collected references and subsequent imports share one namespace.
    """
    server = sys.modules.get("unifi_fabric.server")
    if server is None:
        hc = sys.modules.get("unifi_fabric.header_credentials")
        process_key_mode = hc._header_mode_process if hc is not None else None
        yield
        monkeypatch.undo()
        hc_after = sys.modules.get("unifi_fabric.header_credentials")
        if hc_after is not None:
            hc_after._header_mode_process = process_key_mode
        server_after = sys.modules.get("unifi_fabric.server")
        if server_after is not None:
            for name in ("_settings", "_client", "_registry"):
                setattr(server_after, name, None)
        return

    import unifi_fabric
    from unifi_fabric import header_credentials, policy, secret_scrub

    record_listener = policy._record_listener
    secret_provider = secret_scrub._provider
    process_key_mode = header_credentials._header_mode_process
    import_state = vars(server).copy()
    for name in ("_settings", "_client", "_registry"):
        setattr(server, name, None)
    yield
    reloaded = sys.modules.get(server.__name__) is not server or vars(server).get(
        "mcp"
    ) is not import_state.get("mcp")
    # Undo test patches first, otherwise their finalizers can resurrect a dirty
    # binding after this fixture resets it. This also rolls back temporary env.
    monkeypatch.undo()
    header_credentials._header_mode_process = process_key_mode
    vars(server).clear()
    vars(server).update(import_state)
    sys.modules[server.__name__] = server
    unifi_fabric.server = server
    policy.set_record_listener(record_listener)
    secret_scrub.set_secret_provider(secret_provider)
    for name in ("_settings", "_client", "_registry"):
        setattr(server, name, None)
    # A reload or re-import leaves function-keyed caches holding the discarded
    # registrations; other tests keep their warm caches.
    if reloaded:
        clear_function_keyed_caches()


# Two API keys owning DISJOINT host sets. "alpha" is a personal key (first/default),
# "beta" is an organization key that owns a NON-FIRST host — the case a single-key
# fixture can never exercise. Host ids/hostnames/names are all synthetic.
MULTIKEY_HOSTS_BY_LABEL: dict[str, list[dict]] = {
    "alpha": [
        {
            "id": "console-alpha-1",
            "name": "Alpha-HQ",
            "reportedState": {"hostname": "alpha-hq.example"},
        }
    ],
    "beta": [
        {
            "id": "console-beta-1",
            "name": "Beta-Branch",
            "reportedState": {"hostname": "beta-branch.example"},
        }
    ],
}


@pytest.fixture
def multikey_client() -> UniFiClient:
    """Real ``UniFiClient`` configured with two distinct keys; HTTP layer mocked per test.

    ``alpha`` is a personal key (the first/default key); ``beta`` is an organization key
    that owns a non-first host. The keys and labels are distinct so a request that rides
    the wrong key is observable.
    """
    from unifi_fabric.client import UniFiClient
    from unifi_fabric.config import APIKeyConfig, Settings

    settings = Settings(
        api_keys=[
            APIKeyConfig(key="k-alpha", label="alpha", is_org_key=False),
            APIKeyConfig(key="k-beta", label="beta", is_org_key=True),
        ]
    )
    return UniFiClient(settings)


@pytest.fixture
def multikey_registry(multikey_client: UniFiClient) -> Registry:
    """Registry bound to the two-key ``multikey_client``."""
    from unifi_fabric.registry import Registry

    return Registry(multikey_client, ttl_seconds=900)


def pytest_configure(config):
    global _PACING_IMPORT_HOOK
    if "unifi_fabric.pacing" in sys.modules:
        _install_instant_pacing()
    elif _PACING_IMPORT_HOOK is None or _PACING_IMPORT_HOOK not in sys.meta_path:
        _PACING_IMPORT_HOOK = _PacingImportHook()
        sys.meta_path.insert(0, _PACING_IMPORT_HOOK)
    config.addinivalue_line(
        "markers",
        "lazy_parametrize(argnames, thunk, **kw): parametrize with values computed by "
        "thunk() at generate time (tests/_tool_catalog.lazy_parametrize).",
    )
    config.addinivalue_line(
        "markers",
        "tool_where(predicate): restrict the ``tool`` argument's catalog parametrization "
        "to tools for which predicate(tool) is true.",
    )


@pytest.hookimpl(tryfirst=True)
def pytest_sessionstart(session):
    # Hypothesis builds its UTF-8 codec table by enumerating every Unicode
    # code point. On a cold cache this briefly costs ~200 MiB per worker. Build
    # it once before local xdist workers start, in a short-lived process, so the
    # allocations do not persist in the controller. Hypothesis retains its own
    # fallback if its cache is unavailable (e.g. on remote workers).
    config = session.config
    if hasattr(config, "workerinput") or not config.getoption("numprocesses", default=0):
        return
    child_env = {
        k: v
        for k, v in os.environ.items()
        if k != "PYTEST_ADDOPTS"
        and not k.endswith("_COLLECT_DIR")
        and not k.startswith(("COVERAGE_", "COV_CORE_"))
    }
    subprocess.run(
        [sys.executable, "-m", "tests._hypothesis_cache"],
        env=child_env,
        check=True,
    )


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_setup(item):
    """Refuse an unauthorized live mutation before any of the item's fixtures run.

    Every ``@pytest.mark.mutating`` test in every module passes this one gate
    (``tests/_live_gates.py``); a class- or module-scoped fixture that creates live state
    is never set up for a refused item.
    """
    from tests import _live_gates

    _live_gates.authorize_live_mutation(item)


def _heavy_unit_weights() -> dict[str, float]:
    path = Path(__file__).with_name("shard_heavy_units.json")
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    units = data.get("units")
    if not isinstance(units, dict):
        return {}
    return {str(k): float(v) for k, v in units.items() if isinstance(v, (int, float)) and v > 0}


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config, items):
    """Under xdist, run known multi-minute heavy units first so they overlap the rest of the shard.

    Without longest-first ordering, alphabetical file order puts heavy files like
    ``tests/test_secret_scrub_oracle.py`` near the end of a shard, turning an
    11-minute parallel shard into a 25+ minute tail straggler. Ordering uses the committed
    ``tests/shard_heavy_units.json`` weights with ``(-weight, original_index)`` so every
    xdist worker sees the exact same deterministic order.
    """
    if not (hasattr(config, "workerinput") or config.getoption("numprocesses", default=0)):
        return
    weights = _heavy_unit_weights()
    if not weights:
        return

    def _weight(item: pytest.Item) -> float:
        mark = item.get_closest_marker("xdist_group")
        if mark is not None:
            group = mark.kwargs.get("name") or (mark.args[0] if mark.args else None)
            if isinstance(group, str) and group in weights:
                return weights[group]
        return weights.get(item.nodeid, 0.0)

    if any(_weight(item) > 0 for item in items):
        indexed = list(enumerate(items))
        indexed.sort(key=lambda pair: (-_weight(pair[1]), pair[0]))
        items[:] = [item for _, item in indexed]


def pytest_collection_finish(session):
    # Persist behaviour-derived selections for the next pytest process (xdist workers,
    # later steps and shards) and release the producer lock (tests/_selection_cache).
    from tests import _selection_cache

    _selection_cache.flush()


def pytest_unconfigure(config):
    global _PACING_IMPORT_HOOK
    if _PACING_IMPORT_HOOK is not None:
        if _PACING_IMPORT_HOOK in sys.meta_path:
            sys.meta_path.remove(_PACING_IMPORT_HOOK)
        _PACING_IMPORT_HOOK = None
    pacing = sys.modules.get("unifi_fabric.pacing")
    if pacing is not None:
        pacing.set_time_source()
    selection_cache = sys.modules.get("tests._selection_cache")
    if selection_cache is not None:
        selection_cache.flush()


def pytest_generate_tests(metafunc):
    """Lazy, catalog-derived parametrization.

    * ``lazy_parametrize`` marks are expanded here, in decorator order, with the same
      ``argnames`` / ``argvalues`` / keyword arguments ``parametrize`` would get, so ids and
      ordering are those of an eager ``@pytest.mark.parametrize``.
    * A test that requests a ``tool`` argument is parametrized over the whole catalog
      (sorted by name, ids = tool names), optionally narrowed by ``@pytest.mark.tool_where``.
    """
    marks = list(metafunc.definition.iter_markers(name="lazy_parametrize"))
    eager = {
        n.strip()
        for m in metafunc.definition.iter_markers(name="parametrize")
        for n in (m.args[0] if isinstance(m.args[0], str) else ",".join(m.args[0])).split(",")
    }
    eager |= {
        n.strip()
        for m in marks
        for n in (m.args[0] if isinstance(m.args[0], str) else ",".join(m.args[0])).split(",")
    }
    wants_tool = (
        "tool" in metafunc.fixturenames
        and "tool" not in eager
        and "tool" not in metafunc._arg2fixturedefs  # no fixture of that name defined
    )
    if not marks and not wants_tool:
        return
    if os.environ.get("COLLECT_GUARD_OUT"):
        # tests/test_collect_guard.py measures IMPORT-time catalog builds only; skip the
        # (intended, deferred) generate-time expansion to keep that collection cheap.
        for marker in marks:
            metafunc.parametrize(
                marker.args[0],
                [],
                **{k: v for k, v in marker.kwargs.items() if k != "ids"},
            )
        if wants_tool:
            metafunc.parametrize("tool", [])
        return
    from tests import _tool_catalog

    _install_instant_pacing()  # lazy parametrization calls tools before fixtures run
    _tool_catalog.GENERATING = True
    try:
        for marker in marks:
            argnames, thunk = marker.args
            kwargs = {
                k: (v.thunk() if isinstance(v, _tool_catalog.LazyIds) else v)
                for k, v in marker.kwargs.items()
            }
            metafunc.parametrize(argnames, thunk(), **kwargs)
        if wants_tool:
            catalog = sorted(_tool_catalog.tools(), key=lambda t: t.name)
            for pred in metafunc.definition.iter_markers(name="tool_where"):
                catalog = [t for t in catalog if pred.args[0](t)]
            metafunc.parametrize("tool", catalog, ids=[t.name for t in catalog])
    finally:
        _tool_catalog.GENERATING = False


def _surrogate_safe(text: str) -> str:
    """Return ``text`` with lone surrogates written as ``\\udXXX`` escapes."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return text.encode("utf-8", "backslashreplace").decode("utf-8")
    return text


def _sanitize_report(report: Any) -> None:
    report.sections = [
        (name, _surrogate_safe(body) if isinstance(body, str) else body)
        for name, body in report.sections
    ]
    if isinstance(report.longrepr, str):
        report.longrepr = _surrogate_safe(report.longrepr)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    """Keep captured output serializable: tests that exercise hostile text (lone
    surrogates) log it, and a report holding it cannot be sent between xdist workers."""
    outcome = yield
    report = outcome.get_result()
    _sanitize_report(report)
