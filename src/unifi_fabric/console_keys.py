"""Which configured API keys can serve a console, for the HTTP 403 key fallback."""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Any, NamedTuple

from cachetools import LRUCache

from .header_credentials import cache_label
from .pacing import console_id, normalize_console_id

if TYPE_CHECKING:
    from .config import APIKeyConfig

_MAX_ENTRIES = 1024


class HostOwner(NamedTuple):
    """A key that lists a console, with that key's own record of it."""

    key: APIKeyConfig
    record: dict[str, Any]


class Scope(NamedTuple):
    """One application (``network``, ``protect``, ...) of a console, read or written."""

    console: str
    app: str
    write: bool


def scope_of(path: str, *, write: bool) -> Scope | None:
    """The scope of a connector route, else ``None`` (no other key can serve it)."""
    console = console_id(path)
    if console is None:
        return None
    app = path.split("?", 1)[0].partition("/proxy/")[2].partition("/")[0].lower()
    return Scope(normalize_console_id(console), app, write)


def _identity(key: APIKeyConfig) -> str:
    return cache_label(key.label, key)


def _grants(record: dict[str, Any]) -> dict[str, Any]:
    """The host record's ``userData.permissions``: ``{"network.management": ["admin"]}``."""
    user = record.get("userData")
    grants = user.get("permissions") if isinstance(user, dict) else None
    return grants if isinstance(grants, dict) else {}


def _lacks_grant(grants: dict[str, Any], scope: Scope) -> bool:
    """Whether a key's grants leave ``scope`` out; a record without grants says nothing."""
    if not grants:
        return False
    roles = grants.get(f"{scope.app}.management")
    return not roles or (scope.write and isinstance(roles, list) and "admin" not in roles)


class ConsoleKeys:
    """The keys that see each console and the key that last worked after a 403.

    Every entry is held per set of configured (or, in header mode, request) keys, so one
    tenant's keys never order or serve another tenant's request.
    """

    def __init__(self, maxsize: int = _MAX_ENTRIES) -> None:
        self._owners: LRUCache[tuple[str, tuple[str, ...]], dict[str, dict[str, Any]]] = LRUCache(
            maxsize
        )
        self._working: LRUCache[tuple[Scope, tuple[str, ...]], str] = LRUCache(maxsize)

    def remember_owners(
        self, host_id: str, owners: Sequence[HostOwner], configs: Sequence[APIKeyConfig]
    ) -> None:
        """Record every key that sees ``host_id``, in configuration order."""
        entry = (normalize_console_id(host_id), tuple(map(_identity, configs)))
        if len(owners) > 1:
            self._owners[entry] = {_identity(owner.key): _grants(owner.record) for owner in owners}
        else:
            self._owners.pop(entry, None)

    def owners(self, host_id: str, configs: Sequence[APIKeyConfig]) -> tuple[str, ...]:
        """The cache labels of the keys known to share ``host_id``, else empty."""
        entry = (normalize_console_id(host_id), tuple(map(_identity, configs)))
        return tuple(self._owners.get(entry, ()))

    def candidates(
        self, scope: Scope, key: APIKeyConfig, configs: Sequence[APIKeyConfig]
    ) -> list[APIKeyConfig]:
        """The keys to try for ``scope``, best first; only ``key`` when no other sees it.

        The key that last worked leads, then ``key``, then the other owners, with a key
        whose record says it lacks the grant moved last.
        """
        tenant = tuple(map(_identity, configs))
        owners = self._owners.get((scope.console, tenant), {})
        if _identity(key) not in owners:
            return [key]
        working = self._working.get((scope, tenant))
        return sorted(
            (config for config in configs if _identity(config) in owners),
            key=lambda config: (
                _identity(config) != working,
                _lacks_grant(owners[_identity(config)], scope),
                _identity(config) != _identity(key),
            ),
        )

    def remember_working(
        self, scope: Scope, key: APIKeyConfig, configs: Sequence[APIKeyConfig]
    ) -> None:
        self._working[(scope, tuple(map(_identity, configs)))] = _identity(key)

    def forget_working(
        self, scope: Scope | None = None, configs: Sequence[APIKeyConfig] = ()
    ) -> None:
        """Forget the working key of ``scope``, or every one."""
        if scope is None:
            self._working.clear()
        else:
            self._working.pop((scope, tuple(map(_identity, configs))), None)
