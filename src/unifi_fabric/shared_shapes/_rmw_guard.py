"""Per-resource lock and pre-send conflict check for read-merge-write updates.

An update that reads a record, lays the caller's fields over it and writes the result back
would undo any edit made between its read and its write. :class:`RmwGuard` runs such updates
of one resource one at a time in this process, and hands the client a check that reads the
record again when another write to the console may have changed it (:meth:`UniFiClient.request`).
"""

from __future__ import annotations

import threading
from collections.abc import Awaitable, Callable
from contextlib import ExitStack
from typing import Any, Self
from weakref import WeakValueDictionary

from ..client import UniFiClient, WriteNotSentError, strip_additive_keys
from ..pacing import _MutationSequencer
from ._payload import strip_empty_list_values
from ._results import leaf_equal

#: Fields a controller restamps by itself; a change in one of them is not an edit.
_VOLATILE_FIELDS = frozenset(
    {"last_modified", "last_seen", "lastSeen", "lastUpdate", "updatedAt", "updated_at"}
)

# A lock lives while an update holds or awaits it.
_locks: WeakValueDictionary[str, _MutationSequencer] = WeakValueDictionary()
_locks_guard = threading.Lock()


def resource_lock(path: str) -> _MutationSequencer:
    """The process-wide lock of the resource written at ``path``."""
    with _locks_guard:
        return _locks.setdefault(path.casefold(), _MutationSequencer())


def _stable(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _stable(v) for k, v in value.items() if k not in _VOLATILE_FIELDS}
    if isinstance(value, list | tuple):
        return [_stable(v) for v in value]
    return value


def _snapshot(record: Any) -> Any:
    return strip_empty_list_values(strip_additive_keys(_stable(record)))


class RmwGuard:
    """Hold one resource from its read to its write: ``async with RmwGuard(client) as guard``.

    Pass ``**guard.send`` to the client write that follows :meth:`read`.
    """

    def __init__(self, client: UniFiClient) -> None:
        self._client = client
        self._lock: _MutationSequencer | None = None
        self._lease = ExitStack()
        self.send: dict[str, Any] = {}

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        self._lease.close()
        if self._lock is not None:
            self._lock.release()

    async def read[T](
        self,
        path: str,
        read: Callable[[], Awaitable[T]],
        view: Callable[[T], Any] = lambda record: record,
        reread: Callable[[], Awaitable[T]] | None = None,
    ) -> T:
        """``await read()`` under the lock of ``path``, as the state the write is based on.

        ``view`` selects the part of the read that the write sends back. The check reads
        with ``reread`` (default ``read``), which may send only GETs to the console of ``path``.
        """
        if self._lock is None:
            lock = resource_lock(path)
            await lock.acquire()
            self._lock = lock
        version = self._client.mutation_version(path, self._lease)
        record = await read()
        before = _snapshot(view(record))

        async def check() -> None:
            if not leaf_equal(before, _snapshot(view(await (reread or read)()))):
                raise WriteNotSentError(
                    "The record changed after it was read; no write was sent. Read it again "
                    "and repeat the update.",
                    reason="conflict",
                )

        self.send = {"before_send": check, "baseline_version": version}
        return record
