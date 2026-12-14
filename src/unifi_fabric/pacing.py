"""Per-console request pacing for the Fabric connector (100 requests/min per console).

The connector answers HTTP 429 above 100 requests per minute per console (Site Manager
spec, connector consoles routes; ``docs/RETRY.md``). This module keeps one sliding-window
send log per console id, process-wide, so every tool call to a console (typed tools, the
generic relay, parallel fan-out, a second client in the same process) draws on one budget.

Rules:

* A request is sent only while fewer than ``max_rpm`` sends sit in the trailing 60 s
  (default 95, ``UNIFI_CONNECTOR_MAX_RPM``, 1-100). There is no burst credit: an idle
  console starts every minute with the same cap.
* An admitted request holds a :class:`Reservation` until its headers leave: only then
  is it stamped into the window and counted. A pending reservation takes a place in
  the budget but never ages out of the window, and one cancelled or failed before it
  left gives its place back uncounted. The trailing count is therefore physical sends.
* A **write** (POST/PUT/PATCH/DELETE that is not a read-POST) is admitted only at or
  below ``max_rpm - 5`` sends in the trailing 60 s (90 by default) and only when the
  console had no 429 in the last 60 s. While a write waits, reads stop one place below
  the write's line (at 90 by default), so the write takes the next open place, cannot be
  starved, and its read-back still fits under the cap. At a cap of 5 or less that line
  is 0: reads wait until the waiting write has been admitted.
* Any 429 backs the console off: the cap drops to ``max(count_at_429 - 10, 60)`` and
  climbs 5 per minute back to ``max_rpm``.
* Writes are never retried here (the caller's rule, :mod:`unifi_fabric.client`); this
  module only decides *when* a send may start and how long a GET waits after a 429.

Connector routes use their per-console budget. Host discovery uses a separate Site Manager
budget, conservatively capped at the default when no upstream limit is documented.

The clock and sleep are injectable (:func:`set_time_source`) so the tests drive 1000
acquires on a fake clock. State is guarded by a thread lock, so one limiter is safe
across event loops and threads.
"""

from __future__ import annotations

import asyncio
import re
import threading
import time
from collections import deque
from collections.abc import Awaitable, Callable, Iterator
from concurrent.futures import Future
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Final
from urllib.parse import unquote

#: The connector's documented limit and the width of its window.
CONNECTOR_LIMIT_RPM: Final = 100
WINDOW_SECONDS: Final = 60.0
#: Default send cap per console per trailing 60 s (``UNIFI_CONNECTOR_MAX_RPM``).
DEFAULT_MAX_RPM: Final = 95
#: A write starts only this far below the cap, and reads stop here while one waits.
WRITE_RESERVE: Final = 5
#: A read waiting out a 429 sleeps until the trailing count is below this line.
READ_RETRY_LINE: Final = 90
#: Back-off after a 429: cap = max(count - 10, floor), climbing 5 per minute.
BACKOFF_DROP: Final = 10
BACKOFF_FLOOR: Final = 60
BACKOFF_CLIMB_PER_MINUTE: Final = 5
#: A GET waits at most this long per 429 when the connector sent no Retry-After, and this
#: long in total across one call. A Retry-After is honoured exactly (never shortened).
MAX_WAIT_PER_RETRY_SECONDS: Final = 64.0
MAX_WAIT_TOTAL_SECONDS: Final = 120.0
#: With no Retry-After a 429 means the console's window is full: wait one window.
NO_RETRY_AFTER_WAIT_SECONDS: Final = 60.0
#: A wait that only a pending reservation can end (it leaves, or is released) looks again
#: this often: a release frees its place at once, a send only one window after it left.
PENDING_POLL_SECONDS: Final = 1.0
#: Distinct ``X-UF-Lane`` labels one console's counters keep by name. A caller chooses
#: its label, so the table must not grow with every new one: a send under any further
#: label is counted under :data:`LANE_OVERFLOW` (never a label a caller can send:
#: ``lane.LANE_PATTERN`` has no ``<``). Totals stay exact; only the per-label split of
#: the late labels is merged.
MAX_LANE_LABELS: Final = 256
LANE_OVERFLOW: Final = "<other>"

_CONSOLE_RE = re.compile(r"^/v1/connector/consoles/([^/]+)/")

Clock = Callable[[], float]
Sleeper = Callable[[float], Awaitable[None]]

_clock: Clock = time.monotonic
_sleep: Sleeper = asyncio.sleep


def set_time_source(clock: Clock | None = None, sleep: Sleeper | None = None) -> None:
    """Replace the clock and the sleeper (tests); call with no arguments to restore."""
    global _clock, _sleep
    _clock = clock or time.monotonic
    _sleep = sleep or asyncio.sleep


def monotonic() -> float:
    return _clock()


async def sleep(delay: float) -> None:
    """Wait on the same clock used for admission."""
    await _sleep(delay)


def console_id(path: object) -> str | None:
    """The console id of a connector route, else ``None`` (not paced)."""
    if not isinstance(path, str):
        return None
    bare = path.split("?", 1)[0]
    # Preserve raw segment boundaries when available. Also recognize an encoded
    # route prefix, which the upstream can decode before routing.
    for _ in range(8):
        if match := _CONSOLE_RE.match(bare):
            return match.group(1)
        decoded = unquote(bare)
        if decoded == bare:
            break
        bare = decoded
    return None


def validate_max_rpm(value: object) -> int:
    """``value`` as a cap in 1-100, else ``ValueError`` naming the setting."""
    if isinstance(value, bool):
        raise ValueError("UNIFI_CONNECTOR_MAX_RPM must be an integer from 1 to 100")
    try:
        number = int(str(value).strip())
    except ValueError:
        raise ValueError("UNIFI_CONNECTOR_MAX_RPM must be an integer from 1 to 100") from None
    if not 1 <= number <= CONNECTOR_LIMIT_RPM:
        raise ValueError(
            "UNIFI_CONNECTOR_MAX_RPM must be an integer from 1 to 100 "
            f"(the connector limit is {CONNECTOR_LIMIT_RPM} requests per minute per console)"
        )
    return number


@dataclass
class Counters:
    """What one console's limiter has done since it was created (window accounting)."""

    sends: int = 0
    write_sends: int = 0
    throttled_429: int = 0
    waited_seconds: float = 0.0
    #: 429s that arrived while this process had sent fewer than 90 in the trailing 60 s:
    #: some sender this process cannot see filled the console.
    outside_sender_429: int = 0
    #: Sends per ``X-UF-Lane`` label: at most :data:`MAX_LANE_LABELS` labels by name and
    #: one :data:`LANE_OVERFLOW` entry for all the others (:meth:`count_lane`).
    by_lane: dict[str, int] = field(default_factory=dict)

    def count_lane(self, lane: str) -> None:
        """Count one send under ``lane``, or under the overflow entry once the table
        holds :data:`MAX_LANE_LABELS` other labels."""
        by_lane = self.by_lane
        if lane not in by_lane and len(by_lane) - (LANE_OVERFLOW in by_lane) >= MAX_LANE_LABELS:
            lane = LANE_OVERFLOW
        by_lane[lane] = by_lane.get(lane, 0) + 1


_PENDING: Final = "pending"
_SENT: Final = "sent"
_RELEASED: Final = "released"


class Reservation:
    """One admitted send that has not left yet.

    It holds one place in its console's budget from admission until :meth:`commit` (the
    request's headers left: the send is stamped and counted at that moment) or
    :meth:`release` (cancelled, or failed before it left: nothing is counted). A pending
    reservation never ages out of the trailing window, so it cannot lapse while the
    request waits for a concurrency slot or a connection and let a second send take its
    place. Settling twice is a no-op.
    """

    __slots__ = ("_limiter", "lane", "sent_at", "state", "write")

    def __init__(self, limiter: ConsoleLimiter, *, write: bool, lane: str | None) -> None:
        self._limiter = limiter
        self.write = write
        self.lane = lane
        self.state: str = _PENDING
        #: The send's stamp in the window once committed, else None.
        self.sent_at: float | None = None

    @property
    def pending(self) -> bool:
        """True until the reservation is committed or released."""
        return self.state == _PENDING

    def commit(self) -> bool:
        """The request left now: stamp and count it. False when already settled."""
        return self._limiter._commit(self)

    def release(self) -> bool:
        """Give the place back, counting no send. False when already settled."""
        return self._limiter._release(self)

    def still_admitted(self) -> bool:
        """Check again with a concurrency slot held; False releases the reservation.

        While the console is in 429 backoff the admission check runs again, so a
        reservation never carries a write past the 60 s hold or a read past the lowered
        cap: the caller gives the slot back and reserves again outside it.
        """
        return self._limiter._recheck(self)


class _MutationSequencer:
    """An async lock usable by SDK clients running on different event loops."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._released: Future[None] | None = None

    async def acquire(self) -> None:
        while True:
            with self._lock:
                released = self._released
                if released is None:
                    self._released = Future()
                    return
            # Cancelling a waiter cannot cancel the owner's release notification.
            await asyncio.shield(asyncio.wrap_future(released))

    def release(self) -> None:
        with self._lock:
            released, self._released = self._released, None
        if released is not None:
            released.set_result(None)


class ConsoleLimiter:
    """One console's sliding-window send log, pending reservations and back-off state."""

    def __init__(self, max_rpm: int = DEFAULT_MAX_RPM) -> None:
        self.max_rpm = validate_max_rpm(max_rpm)
        self._sends: deque[float] = deque()
        #: Admitted sends that have not left yet (:class:`Reservation`): they hold a place
        #: in the budget and are not in ``_sends`` until they commit.
        self._pending = 0
        self._lock = threading.Lock()
        self._writers_waiting = 0
        self._last_429: float | None = None
        self._backoff_cap: int | None = None
        self._backoff_start = 0.0
        self.counters = Counters()
        # The same normalized console identity also scopes guarded write evidence.
        self.mutation_sequencer = _MutationSequencer()
        self._mutation_version = 0
        self._mutations_in_flight = 0
        self._unreconciled_mutation = False

    @property
    def mutation_version(self) -> int:
        with self._lock:
            return self._mutation_version

    def mutation_evidence(self, *, own_mutation: bool = False) -> tuple[int, bool, bool]:
        with self._lock:
            return (
                self._mutation_version,
                self._mutations_in_flight > int(own_mutation),
                self._unreconciled_mutation,
            )

    def begin_mutation(self) -> None:
        with self._lock:
            self._mutations_in_flight += 1

    def settle_mutation(self, *, unsent: bool = False, uncertain: bool = False) -> None:
        with self._lock:
            self._mutations_in_flight -= 1
            if not unsent:
                self._mutation_version += 1
            self._unreconciled_mutation |= uncertain

    # -- state (call with the lock held, or from tests) ---------------------------------

    def _prune(self, now: float) -> None:
        horizon = now - WINDOW_SECONDS
        sends = self._sends
        while sends and sends[0] <= horizon:
            sends.popleft()

    def _cap(self, now: float) -> int:
        """The send cap right now: ``max_rpm``, or the climbing back-off cap after a 429."""
        if self._backoff_cap is None:
            return self.max_rpm
        climbed = self._backoff_cap + BACKOFF_CLIMB_PER_MINUTE * int(
            (now - self._backoff_start) // WINDOW_SECONDS
        )
        if climbed >= self.max_rpm:
            self._backoff_cap = None
            return self.max_rpm
        return min(climbed, self.max_rpm)

    def _read_line(self, now: float) -> int:
        """Reads may send while the count is below this. While a write waits it is one
        below the write's line, so the write takes the next open place: ``cap - 5``
        (90 by default), and 0 at a cap of 5 or less."""
        if self._writers_waiting:
            return self._write_line(now) - 1
        return self._cap(now)

    def _write_line(self, now: float) -> int:
        """A write may send while the count is below this (count <= max_rpm - 5)."""
        return max(self._cap(now) - WRITE_RESERVE, 0) + 1

    def count(self, now: float | None = None) -> int:
        """Sends in the trailing 60 s (sends that left; pending reservations excluded)."""
        with self._lock:
            now = _clock() if now is None else now
            self._prune(now)
            return len(self._sends)

    def seconds_until_below(self, line: int, now: float | None = None) -> float:
        """Seconds until the trailing count is below ``line`` (0 when it already is)."""
        with self._lock:
            now = _clock() if now is None else now
            self._prune(now)
            return self._until_below(line, now)

    def _until_below(self, line: int, now: float, pending: int = 0) -> float:
        """Seconds until the window plus ``pending`` reservations is below ``line``.

        Pending reservations never age out: when the window alone cannot free enough
        places, the answer is :data:`PENDING_POLL_SECONDS` (look again after one settles).
        """
        sends = self._sends
        excess = len(sends) + pending - line + 1
        if excess <= 0:
            return 0.0
        if excess > len(sends):
            return PENDING_POLL_SECONDS
        return max(sends[excess - 1] + WINDOW_SECONDS - now, 0.0)

    # -- admission -----------------------------------------------------------------------

    def _admission_wait(self, *, write: bool, now: float, held: int = 0) -> float:
        """0.0 when a send may go now, else how long to wait (records nothing).

        The count is the trailing window plus every pending reservation, less ``held``
        of the caller's own (a reservation checked again does not block itself).
        An existing reservation keeps its place unless 429 backoff requires rechecking it.
        """
        if held and not self._in_backoff(now):
            return 0.0
        self._prune(now)
        pending = self._pending - held
        count = len(self._sends) + pending
        if write:
            if self._last_429 is not None and now - self._last_429 < WINDOW_SECONDS:
                return max(self._last_429 + WINDOW_SECONDS - now, 0.001)
            line = self._write_line(now)
        else:
            line = self._read_line(now)
            if line <= 0:
                # A cap of 5 or less with a write waiting: the write takes the next open
                # place, so the read looks again once that write could have gone.
                return max(self._admission_wait(write=True, now=now, held=held), 0.001)
        if count >= line:
            return max(self._until_below(line, now, pending), 0.001)
        return 0.0

    def _in_backoff(self, now: float) -> bool:
        """True while a 429 holds writes (60 s) or its lowered cap has not climbed back."""
        held = self._last_429 is not None and now - self._last_429 < WINDOW_SECONDS
        return held or self._cap(now) < self.max_rpm

    async def acquire(self, *, write: bool = False, lane: str | None = None) -> float:
        """Wait until a send is allowed, record it as sent now, and return the seconds
        waited (for a caller whose request leaves at once)."""
        waited, reservation = await self._admit(write=write, lane=lane)
        reservation.commit()
        return waited

    async def reserve(
        self, *, write: bool = False, lane: str | None = None, waited: float = 0.0
    ) -> Reservation:
        """Wait until a send is allowed and hold its place: a pending :class:`Reservation`.

        The client reserves before it takes a global concurrency slot, so a pacing wait
        never holds one, commits the reservation when the request's headers leave and
        releases it when the request ends before that (cancelled, or failed unsent).
        """
        _waited, reservation = await self._admit(write=write, lane=lane, waited=waited)
        return reservation

    def _commit(self, reservation: Reservation) -> bool:
        with self._lock:
            if reservation.state != _PENDING:
                return False
            reservation.state = _SENT
            self._pending -= 1
            now = _clock()
            self._prune(now)
            sends = self._sends
            # Every stamp comes from one clock under this lock: the log stays sorted.
            stamp = max(now, sends[-1]) if sends else now
            sends.append(stamp)
            reservation.sent_at = stamp
            self.counters.sends += 1
            if reservation.write:
                self.counters.write_sends += 1
            if reservation.lane is not None:
                self.counters.count_lane(reservation.lane)
            return True

    def _release(self, reservation: Reservation) -> bool:
        with self._lock:
            if reservation.state != _PENDING:
                return False
            reservation.state = _RELEASED
            self._pending -= 1
            return True

    def _recheck(self, reservation: Reservation) -> bool:
        with self._lock:
            if reservation.state != _PENDING:
                return False
            if self._admission_wait(write=reservation.write, now=_clock(), held=1):
                reservation.state = _RELEASED
                self._pending -= 1
                return False
            return True

    @contextmanager
    def waiting_writer(self, *, write: bool) -> Iterator[Callable[[], None]]:
        """Keep writer priority until the admission decision or cancellation."""
        registered = write
        if registered:
            with self._lock:
                self._writers_waiting += 1

        def admitted() -> None:
            nonlocal registered
            if registered:
                with self._lock:
                    self._writers_waiting -= 1
                registered = False

        try:
            yield admitted
        finally:
            admitted()

    def admission_wait(self, *, write: bool) -> float:
        """Check local readiness without holding a place."""
        with self._lock:
            return self._admission_wait(write=write, now=_clock())

    def readmission_wait(self, *, write: bool) -> float:
        """Wait after losing admission, even if capacity reopened during cleanup."""
        return self.admission_wait(write=write) or PENDING_POLL_SECONDS

    def try_reserve(
        self,
        *,
        write: bool,
        lane: str | None,
        waited: float = 0.0,
        admit_shared: Callable[[], None] | None = None,
    ) -> tuple[float, Reservation | None]:
        """Reserve only when local admission and the optional shared admission succeed."""
        with self._lock:
            wait = self._admission_wait(write=write, now=_clock())
            if wait:
                return wait, None
            if admit_shared is not None:
                admit_shared()
            self._pending += 1
            self.counters.waited_seconds += waited
            return 0.0, Reservation(self, write=write, lane=lane)

    async def _admit(
        self, *, write: bool, lane: str | None, waited: float = 0.0
    ) -> tuple[float, Reservation]:
        """``(seconds waited, pending reservation)`` of one admitted send."""
        with self.waiting_writer(write=write):
            while True:
                wait, reservation = self.try_reserve(write=write, lane=lane, waited=waited)
                if reservation is not None:
                    return waited, reservation
                await _sleep(wait)
                waited += wait

    def note_429(self, now: float | None = None) -> None:
        """A 429 arrived: start the back-off (cap = max(count - 10, 60), +5 per minute)."""
        with self._lock:
            now = _clock() if now is None else now
            self._prune(now)
            self._last_429 = now
            if len(self._sends) < READ_RETRY_LINE:
                self.counters.outside_sender_429 += 1
            self._backoff_cap = max(len(self._sends) - BACKOFF_DROP, BACKOFF_FLOOR)
            self._backoff_start = now
            self.counters.throttled_429 += 1

    def read_retry_wait(
        self, retry_after: float | None, *, waited_total: float, attempt: int = 0
    ) -> float | None:
        """How long a GET sleeps after a 429, or ``None`` when it must stop (and not re-send).

        * A ``Retry-After`` is honoured exactly: the wait is that long, or longer when the
          trailing count needs more time to fall below 90. It is never capped or shortened,
          and a request is never re-sent before it. When it does not fit in what is left of
          the 120 s budget, the answer is ``None``: raise, do not sleep, do not re-send.
        * With no ``Retry-After`` the wait is at least one window (60 s), at least the
          documented exponential backoff for ``attempt``, and until the count is below 90;
          at most 64 s per wait.
        """
        now = _clock()
        until_below = self.seconds_until_below(READ_RETRY_LINE, now)
        if retry_after is not None:
            wait = max(retry_after, until_below)
        else:
            backoff = min(2.0**attempt, 32.0) * 2
            wait = max(NO_RETRY_AFTER_WAIT_SECONDS, backoff, until_below)
            wait = min(wait, MAX_WAIT_PER_RETRY_SECONDS)
        if waited_total + wait > MAX_WAIT_TOTAL_SECONDS:
            return None
        return wait


def attempts_on_unannounced_429() -> int:
    """Sends a GET makes on a connector route that keeps answering 429 with no Retry-After.

    Each wait is one 60 s window and a call waits 120 s in total, so the first send and two
    retries: 3 sends, then ``RateLimitError``.
    """
    return 1 + int(MAX_WAIT_TOTAL_SECONDS // NO_RETRY_AFTER_WAIT_SECONDS)


def console_key(console: str) -> str:
    """One key per console however its id is spelled (case, percent-encoding)."""
    for _ in range(8):
        decoded = unquote(console)
        if decoded == console:
            break
        console = decoded
    return console.strip().upper()


_registry: dict[str, ConsoleLimiter] = {}
_site_manager_registry: ConsoleLimiter | None = None
_registry_lock = threading.Lock()


def limiter_for(console: str, max_rpm: int = DEFAULT_MAX_RPM) -> ConsoleLimiter:
    """The process-wide limiter of ``console`` (created on first use at ``max_rpm``)."""
    with _registry_lock:
        key = console_key(console)
        existing = _registry.get(key)
        if existing is None:
            existing = _registry[key] = ConsoleLimiter(max_rpm)
        return existing


def site_manager_limiter() -> ConsoleLimiter:
    """Host discovery has an independent conservative Site Manager scope."""
    global _site_manager_registry
    with _registry_lock:
        if _site_manager_registry is None:
            _site_manager_registry = ConsoleLimiter(DEFAULT_MAX_RPM)
        return _site_manager_registry


def reset_registry() -> None:
    """Forget every limiter (tests)."""
    global _site_manager_registry
    with _registry_lock:
        _registry.clear()
        _site_manager_registry = None
