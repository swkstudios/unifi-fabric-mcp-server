"""Stage L send boundary for live write acceptance: the shared per-console send ceiling,
the stop latch, the mutation journal and the guarded-write admission records.

Private to :mod:`unifi_fabric.client`, which reaches it through one hook,
:func:`send_state_path`: with no Stage L send-state file named, none of this runs.
Moved verbatim out of ``client.py``; the logger keeps the client's name so the log lines
are unchanged.
"""

from __future__ import annotations

import asyncio
import errno
import hashlib
import json
import logging
import math
import os
import re
import stat
import threading
import time
from collections.abc import Awaitable, Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from contextvars import copy_context
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from typing import Any, Final
from urllib.parse import urlsplit

from . import pacing
from .lane import current_lane

_logger = logging.getLogger("unifi_fabric.client")


def send_state_path() -> str | None:
    """The Stage L send-state file this process sends under, or None outside Stage L."""
    return os.environ.get(_STAGEL_SEND_STATE_ENV)


def _stage_l_route_template(method: str, path: str) -> str:
    """Return only a validated policy constant; never return request path material."""
    try:
        table_path = os.environ.get("UNIFI_STAGEL_KNOWN_UPSTREAM")
        routes = load_stagel_known_upstream(table_path) if table_path else []
        clean_path = urlsplit(path).path
        matches = [
            row["path_regex"]
            for row in routes
            if row["method"] == method.upper() and re.fullmatch(row["path_regex"], clean_path)
        ]
        return matches[0] if len(matches) == 1 else "<unmatched-route>"
    except Exception:  # fail closed, including malformed path or policy
        return "<unmatched-route>"


# A send in one of these rate-limit buckets (pacing.bucket_for) is not a console send: it never
# enters the console's Stage L send windows or the harness's cap proofs, but a 429 or an
# unknown 5xx on it still latches the Stage L stop.
_STAGEL_UNCOUNTED_BUCKETS: Final = frozenset({pacing.V1, pacing.EA})


def _stage_l_observation(
    event: str,
    request_id: str,
    method: str,
    path: str,
    status=None,
    *,
    monotonic_at: float,
    bucket: str | None = None,
) -> None:
    """Record the actual send boundary and answer; never a tool or MCP status."""
    record = {
        "bucket": bucket or pacing.bucket_for(path) or "unpaced",
        "event": event,
        "id": request_id,
        "at": time.time(),
        "monotonic_at": monotonic_at,
        "method": method.upper(),
        "route_template": _stage_l_route_template(method, path),
        "lane": current_lane(),
        "status": status,
    }
    _logger.info("STAGEL_OBSERVATION %s", json.dumps(record, sort_keys=True))


# Stage L is an explicit, shared, aggregate ceiling. The file contains only a boot
# identity, send/response stamps, the first stop, and a digest of the journal's
# console mutation evidence; no query/body/credentials.
_STAGEL_SEND_STATE_ENV: Final = "UNIFI_STAGEL_SEND_STATE"
_STAGEL_DEFAULT_SEND_LIMIT: Final = 80
_STAGEL_MAX_SEND_LIMIT: Final = 95
_STAGEL_RESPONSE_CEILING: Final = 99


def _stagel_send_limit() -> int:
    """The Stage L send cap: the bound ``UNIFI_CONNECTOR_MAX_RPM`` (1-95), else 80.

    Each console has its own server and send-state file, so two consoles with different
    caps pace independently; the harness refuses a cap outside a console's own range
    before any send. A value outside 1-95 is an invalid Stage L posture and fails closed.
    """
    raw = os.environ.get("UNIFI_CONNECTOR_MAX_RPM", "").strip()
    if not raw:
        return _STAGEL_DEFAULT_SEND_LIMIT
    try:
        value = int(raw)
    except ValueError:
        raise ValueError("Stage L needs UNIFI_CONNECTOR_MAX_RPM from 1 to 95") from None
    if not 1 <= value <= _STAGEL_MAX_SEND_LIMIT:
        raise ValueError("Stage L needs UNIFI_CONNECTOR_MAX_RPM from 1 to 95")
    return value


def _stagel_physical_wait(actual: list[Any], moment: float) -> float:
    """Seconds until one more physical send fits both the cap and its burst sub-window."""
    limit = _stagel_send_limit()
    wait = 0.0
    for count, window in (
        (limit, _STAGEL_ADMISSION_WINDOW),
        (-(-limit // _STAGEL_BURST_PARTS), _STAGEL_BURST_WINDOW),
    ):
        if len(actual) >= count:
            wait = max(wait, actual[-count][0] + window - moment)
    return wait


def _stagel_response_limit() -> int:
    """The response count that latches a stop: ten above the send cap, below 100."""
    return min(_stagel_send_limit() + 10, _STAGEL_RESPONSE_CEILING)


_STAGEL_STATE_MAX: Final = 65536
_STAGEL_JOURNAL_MAX: Final = 16 * 1024 * 1024
_STAGEL_JOURNAL_COMPACT_AT: Final = _STAGEL_JOURNAL_MAX // 2
_STAGEL_JOURNAL_RECORD_MAX: Final = 8192
_STAGEL_JOURNAL_MARKER: Final = b"!"
_STAGEL_JOURNAL_ANCHOR_TAG: Final = b"\0"
_STAGEL_JOURNAL_EMPTY_BINDING: Final = bytes(32)
_STAGEL_JOURNAL_ANCHOR_SIZE: Final = 1 + 2 * len(_STAGEL_JOURNAL_EMPTY_BINDING)
_STAGEL_JOURNAL_COMMITMENT_MAX: Final = 512
_STAGEL_LEGACY_JOURNAL: Final = b"legacy"
_STAGEL_EVENT_REASONS = frozenset(
    {
        "send-window",
        "response-window",
        "binding-failure",
        "cleanup-failure",
        "restoration-failure",
        "residue",
    }
)
_STAGEL_SEND_WINDOW: Final = 60.0
# The connector counts a request when it arrives, not when it leaves, and arrival delay
# varies (0.1 to 3.7 s measured). Senders therefore keep the send cap over a longer
# window than the upstream's 60 s: any 60 s of arrivals then holds only sends from one
# admission window, as long as the delay varies by less than the difference.
_STAGEL_ADMISSION_WINDOW: Final = 65.0
# The connector also refuses a burst inside its minute (91 requests in 30 s drew a 429 under
# a 95 cap), so the cap is spread over the admission window: each fifth of it admits at most
# a fifth of the cap (19 sends per 13 s at 95, 16 at 80), and no 30 s holds over 57.
_STAGEL_BURST_PARTS: Final = 5
_STAGEL_BURST_WINDOW: Final = _STAGEL_ADMISSION_WINDOW / _STAGEL_BURST_PARTS
_STAGEL_LOCK_RETRY: Final = 0.01
_STAGEL_ACTIVE_BOUNDARIES: dict[str, int] = {}


def _stagel_boot_id() -> str:
    """Identify the monotonic-clock epoch shared by this host's worker processes."""
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as boot:
            return boot.read().strip()
    except OSError:
        # On hosts without a boot ID, future monotonic stamps fail closed below.
        return ""


def _stagel_private_file(path: str | os.PathLike[str], *, create: bool) -> tuple[int, bool]:
    """Open a private regular file without following a symlink."""
    flags = os.O_RDWR | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    created = False
    if create:
        try:
            fd = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)
            created = True
        except FileExistsError:
            fd = os.open(path, flags)
    else:
        fd = os.open(path, flags)
    info = os.fstat(fd)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o077
        or info.st_nlink != 1
    ):
        os.close(fd)
        raise ValueError("Stage L send state has unsafe ownership or permissions")
    return fd, created


class StageLStoppedError(RuntimeError):
    """The first hard-stop answer is latched until the operator archives the state."""

    def __init__(self, stop: dict[str, Any]) -> None:
        self.stop = dict(stop)
        if "reason_code" in stop:
            message = stop["reason_code"]
        else:
            message = f"{stop['method']} HTTP {stop['status']} {stop['path']}"
        super().__init__("Stage L stopped: " + message)


def load_stagel_known_upstream_snapshot(
    path: str | os.PathLike[str],
) -> tuple[list[dict[str, Any]], str]:
    """Read a bounded, strict harness table; never accept arbitrary regular expressions."""

    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate Stage L policy key")
            result[key] = value
        return result

    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Stage L policy must be a regular file")
        raw = os.read(fd, 32769)
    finally:
        os.close(fd)
    if len(raw) > 32768:
        raise ValueError("Stage L policy is oversized")
    try:
        policy = json.loads(raw, object_pairs_hook=unique)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise ValueError("invalid Stage L policy JSON") from error
    if (
        not isinstance(policy, dict)
        or set(policy) != {"version", "source", "routes"}
        or type(policy["version"]) is not int
        or policy["version"] != 1
        or not isinstance(policy["source"], str)
        or not policy["source"]
        or len(policy["source"]) > 512
        or not isinstance(policy["routes"], list)
        or len(policy["routes"]) > 64
    ):
        raise ValueError("invalid Stage L policy schema")
    seen = set()
    for row in policy["routes"]:
        if (
            not isinstance(row, dict)
            or set(row) != {"tool", "method", "status", "path_regex"}
            or row["method"] != "GET"
            or type(row["status"]) is not int
            or row["status"] != 500
            or not isinstance(row["tool"], str)
            or not re.fullmatch(r"[a-z][a-z0-9_]{0,127}", row["tool"])
            or not isinstance(row["path_regex"], str)
            or len(row["path_regex"]) > 512
        ):
            raise ValueError("invalid Stage L policy route")
        pattern = row["path_regex"]
        if (
            not pattern.startswith(r"\A/")
            or not pattern.endswith(r"\Z")
            or not re.fullmatch(r"/[A-Za-z0-9_/-]+", pattern[2:-2].replace("[^/]+", "segment"))
            or pattern in seen
        ):
            raise ValueError("invalid or duplicate Stage L policy pattern")
        seen.add(pattern)
    return policy["routes"], hashlib.sha256(raw).hexdigest()


def load_stagel_known_upstream(path: str | os.PathLike[str]) -> list[dict[str, Any]]:
    """Use the same strict snapshot parser as the driver preflight."""
    return load_stagel_known_upstream_snapshot(path)[0]


def match_stagel_known_upstream(routes, method: str, status: int, path: str) -> str | None:
    """The one exact matcher used by the SDK and private harness policy."""
    if method != "GET" or type(status) is not int or status != 500:
        return None
    if not isinstance(path, str) or "?" in path or "#" in path:
        return None
    return next((row["tool"] for row in routes if re.fullmatch(row["path_regex"], path)), None)


_STAGEL_PARTICIPANTS: dict[tuple[int, str], list[Any]] = {}


_STAGEL_PARTICIPANT_LOCKS: dict[tuple[int, str], tuple[str, int, int]] = {}


def _stagel_pin_lock(state_path, run_id, info):
    key = (os.getpid(), os.path.abspath(os.fspath(state_path)))
    identity = (run_id, info.st_dev, info.st_ino)
    original = _STAGEL_PARTICIPANT_LOCKS.setdefault(key, identity)
    if original != identity:
        raise StageLIdentityError("authority lock inode or run changed for live participant")


def _stagel_remember(state_path, run_id, generation=0, first_stop=None):
    key = (os.getpid(), os.path.abspath(os.fspath(state_path)))
    seen = _STAGEL_PARTICIPANTS.setdefault(key, [run_id, generation, None])
    if seen[0] != run_id:
        error = StageLIdentityError("run identity changed")
        error.authority_change = {
            "cause": "run-identity-changed",
            "expected_run_id": seen[0],
            "observed_run_id": run_id,
        }
        raise error
    if generation < seen[1]:
        error = StageLProgressError(
            {"generation": generation}, {"generation": seen[1], "stopped": seen[2]}
        )
        error.authority_change = {
            "cause": "state-progress-rollback",
            "expected_generation": seen[1],
            "observed_generation": generation,
            "run_id": run_id,
        }
        raise error
    if seen[2] is not None and first_stop != seen[2]:
        raise StageLProgressError(
            {"generation": generation},
            {"generation": seen[1], "stopped": seen[2]},
            "first participant stop missing",
        )
    seen[1] = max(seen[1], generation)
    if first_stop is not None:
        seen[2] = first_stop


class StageLIdentityError(ValueError):
    def __init__(self, reason="run identity mismatch") -> None:
        super().__init__("Stage L stopped: Stage L send state " + reason)
        #: What changed, when a caller records it; readers use getattr(..., None).
        self.authority_change: dict[str, Any] | None = None


def _stagel_valid_stop(stop):
    if isinstance(stop, dict) and set(stop) == {"reason_code"}:
        return stop["reason_code"] in _STAGEL_EVENT_REASONS
    return (
        isinstance(stop, dict)
        and set(stop) == {"method", "status", "path"}
        and isinstance(stop["method"], str)
        and stop["method"] in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
        and type(stop["status"]) is int
        and (stop["status"] == 429 or 500 <= stop["status"] <= 599)
        and isinstance(stop["path"], str)
        and len(stop["path"]) <= 512
        and "?" not in stop["path"]
        and "#" not in stop["path"]
    )


class StageLProgressError(ValueError):
    def __init__(self, state, witness, reason="state progress rolled back") -> None:
        super().__init__("Stage L stopped: " + reason)
        observed = state.get("generation") if isinstance(state, dict) else None
        self.authority_change = {
            "cause": "state-progress-rollback",
            "expected_generation": witness.get("generation"),
            "observed_generation": observed if type(observed) is int else None,
        }
        candidate_stop = witness.get("stopped")
        self.stop = candidate_stop if _stagel_valid_stop(candidate_stop) else None
        if self.stop is not None:
            self.authority_change["first_stop"] = self.stop


def _stagel_digest(state):
    return hashlib.sha256(
        json.dumps(state, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    ).hexdigest()


_STAGEL_JOURNAL_READ_LOCK = (os.getpid(), threading.Lock())


@contextmanager
def _stagel_journal_io(fd):
    """Serialize short journal IO separately from the asynchronous send flock."""
    import ctypes
    import fcntl

    class FileLock(ctypes.Structure):
        _fields_ = [
            ("kind", ctypes.c_short),
            ("whence", ctypes.c_short),
            ("start", ctypes.c_longlong),
            ("length", ctypes.c_longlong),
            ("pid", ctypes.c_int),
        ]

    if os.uname().sysname != "Linux":
        raise RuntimeError("Stage L journal requires Linux open-file-description locks")
    # Linux UAPI command 38; some Python builds omit the exported constant.
    command = getattr(fcntl, "F_OFD_SETLKW", 38)
    global _STAGEL_JOURNAL_READ_LOCK
    if _STAGEL_JOURNAL_READ_LOCK[0] != os.getpid():
        _STAGEL_JOURNAL_READ_LOCK = (os.getpid(), threading.Lock())
    with _STAGEL_JOURNAL_READ_LOCK[1]:
        lock = FileLock(fcntl.F_WRLCK, os.SEEK_SET, 0, 1, 0)
        fcntl.fcntl(fd, command, bytes(lock))
        try:
            yield
        finally:
            lock.kind = fcntl.F_UNLCK
            fcntl.fcntl(fd, command, bytes(lock))


def _stagel_mutation_digest(previous, generation, mutation):
    data = json.dumps([previous, generation, mutation], separators=(",", ":")).encode("ascii")
    return hashlib.sha256(data).hexdigest()


def _stagel_sync_directory(path):
    fd = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _stagel_set_journal_commitment(state_path, run_id, *roots: bytes):
    import tempfile

    fd, temporary = tempfile.mkstemp(prefix=".stagel-commitment-", dir=os.path.dirname(state_path))
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(b"\n".join((run_id.encode("ascii"), *roots)) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, os.fspath(state_path) + ".commit")
        _stagel_sync_directory(state_path)
    finally:
        if os.path.lexists(temporary):
            os.unlink(temporary)


def _stagel_journal_root(fd, digest):
    info = os.fstat(fd)
    return f"{info.st_dev}:{info.st_ino}:{digest}".encode("ascii")


def _stagel_write_lock(lock_fd, data, offset):
    import fcntl

    # Linux pwrite appends regardless of offset when O_APPEND is set.
    flags = fcntl.fcntl(lock_fd, fcntl.F_GETFL)
    if flags & os.O_APPEND:
        fcntl.fcntl(lock_fd, fcntl.F_SETFL, flags & ~os.O_APPEND)
    if os.pwrite(lock_fd, data, offset) != len(data):
        raise OSError("Stage L journal anchor write was incomplete")
    os.fsync(lock_fd)


def _stagel_root_binding(root):
    return hashlib.sha256(root).digest()


def _stagel_set_journal_anchor(lock_fd, offset, root, next_root=None):
    current = _stagel_root_binding(root)
    following = (
        _STAGEL_JOURNAL_EMPTY_BINDING if next_root is None else _stagel_root_binding(next_root)
    )
    _stagel_write_lock(lock_fd, _STAGEL_JOURNAL_ANCHOR_TAG + current + following, offset)


def _stagel_journal_anchor(lock_fd):
    # During the first migration the anchor follows the intact legacy JSONL.
    # A NUL cannot occur in valid JSONL. Later checkpoints reuse the same slot.
    offset = os.fstat(lock_fd).st_size - _STAGEL_JOURNAL_ANCHOR_SIZE
    if offset >= 65:
        raw = os.pread(lock_fd, _STAGEL_JOURNAL_ANCHOR_SIZE, offset)
        if len(raw) == _STAGEL_JOURNAL_ANCHOR_SIZE and raw.startswith(_STAGEL_JOURNAL_ANCHOR_TAG):
            split = 1 + len(_STAGEL_JOURNAL_EMPTY_BINDING)
            current, following = raw[1:split], raw[split:]
            return offset, (current,) if following == _STAGEL_JOURNAL_EMPTY_BINDING else (
                current,
                following,
            )
    return None, ()


def _stagel_journal_commitments(state_path, run_id, *, required):
    try:
        fd, _ = _stagel_private_file(os.fspath(state_path) + ".commit", create=False)
    except FileNotFoundError:
        if required:
            raise StageLProgressError({}, {}, "authority journal commitment missing") from None
        return [_STAGEL_LEGACY_JOURNAL]
    try:
        raw = os.read(fd, _STAGEL_JOURNAL_COMMITMENT_MAX + 1)
    finally:
        os.close(fd)
    identity, *roots = raw[:-1].split(b"\n")
    if (
        len(raw) > _STAGEL_JOURNAL_COMMITMENT_MAX
        or identity != run_id.encode("ascii")
        or not raw.endswith(b"\n")
        or not 1 <= len(roots) <= 2
        or len(set(roots)) != len(roots)
        or any(
            not re.fullmatch(rb"^[0-9]+:[0-9]+:[0-9a-f]{64}\Z", root)
            for root in roots
            if root != _STAGEL_LEGACY_JOURNAL
        )
    ):
        raise StageLProgressError({}, {}, "authority journal commitment invalid")
    return roots


def _stagel_finish_journal_selection(state_path, lock_fd, run_id, root, anchor_offset):
    # Persist the directory entry that selected the old or new journal before
    # narrowing eligibility on the stable inode. Only then retire the intent.
    _stagel_sync_directory(state_path)
    if root == _STAGEL_LEGACY_JOURNAL:
        if anchor_offset is not None:
            os.ftruncate(lock_fd, anchor_offset)
            os.fsync(lock_fd)
    else:
        _stagel_set_journal_anchor(lock_fd, anchor_offset, root)
        if os.pread(lock_fd, 1, 64) != _STAGEL_JOURNAL_MARKER:
            _stagel_write_lock(lock_fd, _STAGEL_JOURNAL_MARKER, 64)
    _stagel_set_journal_commitment(state_path, run_id, root)
    if root != _STAGEL_LEGACY_JOURNAL and anchor_offset > 65:
        # Leave the authoritative footer intact until its prefix copy is durable.
        _stagel_set_journal_anchor(lock_fd, 65, root)
        os.ftruncate(lock_fd, 65 + _STAGEL_JOURNAL_ANCHOR_SIZE)
        os.fsync(lock_fd)


@contextmanager
def _stagel_journal(state_path, lock_fd):
    """Hold the stable inode's short IO lock across selection and all journal IO."""
    journal_path = os.fspath(state_path) + ".journal"
    with _stagel_journal_io(lock_fd):
        run_id = _stagel_lock_identity(lock_fd)
        marked = os.pread(lock_fd, 1, 64) == _STAGEL_JOURNAL_MARKER
        anchor_offset, bindings = _stagel_journal_anchor(lock_fd)
        roots = _stagel_journal_commitments(
            state_path, run_id, required=marked or bool(bindings) or os.path.lexists(journal_path)
        )
        if marked and not bindings:
            raise StageLProgressError({}, {}, "authority journal anchor missing")
        if len(bindings) == 2:
            if tuple(map(_stagel_root_binding, roots)) != bindings:
                raise StageLProgressError({}, {}, "authority journal intent does not match lock")
            candidates = roots
        else:
            # A two-root commitment may be visible just before its intent is
            # anchored or just after selection. Only the anchored root qualifies.
            (binding,) = bindings or (_stagel_root_binding(_STAGEL_LEGACY_JOURNAL),)
            candidates = [root for root in roots if _stagel_root_binding(root) == binding]
        if not candidates:
            raise StageLProgressError({}, {}, "authority journal commitment does not match lock")

        journal_fd = lock_fd
        try:
            if marked or candidates != [_STAGEL_LEGACY_JOURNAL] or os.path.lexists(journal_path):
                try:
                    journal_fd, _ = _stagel_private_file(journal_path, create=False)
                except FileNotFoundError:
                    if marked or _STAGEL_LEGACY_JOURNAL not in candidates:
                        raise StageLProgressError({}, {}, "authority journal missing") from None
            if journal_fd == lock_fd:
                root = _STAGEL_LEGACY_JOURNAL
            else:
                info = os.fstat(journal_fd)
                prefix = f"{info.st_dev}:{info.st_ino}:".encode("ascii")
                root = next((root for root in candidates if root.startswith(prefix)), b"")
            if root not in candidates:
                raise StageLProgressError({}, {}, "authority journal was replaced")
            if len(roots) == 2 or (journal_fd != lock_fd and (not marked or anchor_offset != 65)):
                # Verify the selected base and tail before recovering publication.
                legacy_size = anchor_offset if journal_fd == lock_fd else None
                _stagel_authority_records(lock_fd, journal_fd, root, legacy_size=legacy_size)
                _stagel_finish_journal_selection(state_path, lock_fd, run_id, root, anchor_offset)
            yield journal_fd, root
        finally:
            if journal_fd != lock_fd:
                os.close(journal_fd)


def _stagel_encode_record(record):
    return (json.dumps(record, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def _stagel_is_identity(value, size):
    return isinstance(value, str) and len(value) == size and re.fullmatch(r"^[0-9a-f]+\Z", value)


def _stagel_progress_record(record):
    return (
        isinstance(record, dict)
        and {"generation", "digest", "stopped"} <= record.keys()
        and type(record["generation"]) is int
        and record["generation"] >= 0
        and _stagel_is_identity(record["digest"], 64)
        and (record["stopped"] is None or _stagel_valid_stop(record["stopped"]))
    )


@dataclass
class _StageLJournal:
    witness: dict[str, Any] | None = None
    receipts: dict[str, str] = dataclass_field(default_factory=dict)
    pending: set[tuple[str, str]] = dataclass_field(default_factory=set)
    unresolved: set[str] = dataclass_field(default_factory=set)
    versions: dict[str, int] = dataclass_field(default_factory=dict)

    def apply(self, record, run_id):
        if not isinstance(record, dict):
            raise ValueError("invalid authority record")
        if set(record) == {"response", "id", "run_id"}:
            identity, action = record["id"], record["response"]
            if (
                self.witness is None
                or record["run_id"] != run_id
                or not _stagel_is_identity(identity, 32)
                or action not in ("pending", "settled")
                or (action == "pending" and identity in self.receipts)
                or (action == "settled" and self.receipts.get(identity) != "pending")
            ):
                raise ValueError("invalid authority response chronology")
            self.receipts[identity] = action
            return

        if not _stagel_progress_record(record) or set(record) - {
            "generation",
            "digest",
            "stopped",
            "mutation",
        }:
            raise ValueError("invalid authority record")
        previous = self.witness or {"generation": -1, "stopped": None}
        generation = record["generation"]
        if generation != previous["generation"] + 1:
            raise ValueError("authority progress generation replay or gap")
        if previous["stopped"] is not None and record["stopped"] != previous["stopped"]:
            raise ValueError("authority first stop changed or disappeared")
        mutation_digest = previous.get("mutation_digest")
        if "mutation" in record:
            mutation = record["mutation"]
            if (
                not isinstance(mutation, list)
                or len(mutation) != 3
                or not all(_stagel_is_identity(identity, 32) for identity in mutation[:2])
                or mutation[2] not in ("started", "unsent", "settled", "unresolved")
            ):
                raise ValueError("invalid authority mutation record")
            console, identity, disposition = mutation
            if disposition == "started":
                self.pending.add((console, identity))
            else:
                self.pending.discard((console, identity))
                if disposition == "settled":
                    self.versions[console] = generation
                elif disposition == "unresolved":
                    self.unresolved.add(console)
            mutation_digest = _stagel_mutation_digest(mutation_digest, generation, mutation)
        self.witness = record
        record.pop("mutation", None)
        if mutation_digest is not None:
            record["mutation_digest"] = mutation_digest

    def copy(self) -> _StageLJournal:
        """An independent snapshot: no container is shared with this journal."""
        witness = None
        if self.witness is not None:
            witness = dict(self.witness)
            if isinstance(witness.get("stopped"), dict):
                witness["stopped"] = dict(witness["stopped"])
        return _StageLJournal(
            witness=witness,
            receipts=dict(self.receipts),
            pending=set(self.pending),
            unresolved=set(self.unresolved),
            versions=dict(self.versions),
        )

    def checkpoint(self):
        return {
            "nonce": os.urandom(16).hex(),
            "witness": self.witness,
            "receipts": sorted(
                receipt for receipt, action in self.receipts.items() if action == "pending"
            ),
            "pending": sorted(self.pending),
            "versions": self.versions,
            "unresolved": sorted(self.unresolved),
        }

    @classmethod
    def from_checkpoint(cls, record) -> _StageLJournal:
        if (
            not isinstance(record, dict)
            or set(record) != {"nonce", "witness", "receipts", "pending", "versions", "unresolved"}
            or not _stagel_is_identity(record["nonce"], 32)
        ):
            raise ValueError("invalid authority checkpoint")
        witness = record["witness"]
        if (
            not _stagel_progress_record(witness)
            or set(witness) - {"generation", "digest", "stopped", "mutation_digest"}
            or (
                "mutation_digest" in witness
                and not _stagel_is_identity(witness["mutation_digest"], 64)
            )
        ):
            raise ValueError("invalid authority checkpoint witness")
        receipts, pending = record["receipts"], record["pending"]
        versions, unresolved = record["versions"], record["unresolved"]
        if (
            not isinstance(receipts, list)
            or not all(_stagel_is_identity(receipt, 32) for receipt in receipts)
            or not isinstance(pending, list)
            or not all(
                isinstance(pair, list)
                and len(pair) == 2
                and all(_stagel_is_identity(identity, 32) for identity in pair)
                for pair in pending
            )
            or not isinstance(versions, dict)
            or not all(
                _stagel_is_identity(console, 32)
                and type(version) is int
                and 0 < version <= witness["generation"]
                for console, version in versions.items()
            )
            or not isinstance(unresolved, list)
            or not all(_stagel_is_identity(console, 32) for console in unresolved)
            or ("mutation_digest" not in witness and (pending or versions or unresolved))
        ):
            raise ValueError("invalid authority checkpoint evidence")
        return cls(
            witness=witness,
            receipts=dict.fromkeys(receipts, "pending"),
            pending={(console, identity) for console, identity in pending},
            versions=versions,
            unresolved=set(unresolved),
        )


@dataclass(frozen=True)
class _StageLJournalSeen:
    """One journal's validated prefix: what an incremental tail read extends."""

    root: bytes
    offset: int
    #: SHA-256 over journal[:offset]. Copied before it is advanced, never updated in place.
    hasher: Any
    digest: str
    #: (st_dev, st_ino, st_mtime_ns, st_ctime_ns) of the journal when this was recorded.
    stat: tuple[int, int, int, int]
    #: Replay of journal[:offset]. Callers only ever receive copies of it.
    journal: _StageLJournal


_STAGEL_JOURNAL_SEEN: dict[tuple[int, int, int, str], _StageLJournalSeen] = {}


def _stagel_authority_records(lock_fd, journal_fd, root, *, legacy_size=None):
    """Replay the checkpoint base (when present) and chronological tail.

    The first read of a journal, a read after its root changed (compaction) and a legacy-size
    recovery read validate the whole file and seed _STAGEL_JOURNAL_SEEN. A later read of
    the same root extends that validated snapshot: nothing is read when the file is unchanged,
    only the appended tail otherwise. A shrunk file or a prefix that no longer matches its
    recorded hash is a history rollback; the snapshot is replaced only by a fully validated one.
    """
    lock = os.fstat(lock_fd)
    info = os.fstat(journal_fd)
    size = info.st_size if legacy_size is None else legacy_size
    if size > _STAGEL_JOURNAL_MAX:
        raise StageLProgressError({}, {}, "authority journal oversized")
    run_id = _stagel_lock_identity(lock_fd)
    key = (os.getpid(), lock.st_dev, lock.st_ino, run_id)
    signature = (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns)
    seen = _STAGEL_JOURNAL_SEEN.get(key)
    if seen is not None and seen.root != root:
        seen = None
    if seen is not None and legacy_size is None:
        if size < seen.offset:
            raise StageLProgressError({}, {}, "authority journal history rollback")
        if size == seen.offset:
            if signature == seen.stat:
                return seen.journal.copy()
            # Same length but touched: only the prefix hash can say whether it is intact.
            raw = os.pread(journal_fd, size, 0)
            if len(raw) != size or hashlib.sha256(raw).hexdigest() != seen.digest:
                raise StageLProgressError({}, {}, "authority journal history rollback")
            _STAGEL_JOURNAL_SEEN[key] = _StageLJournalSeen(
                root, seen.offset, seen.hasher, seen.digest, signature, seen.journal
            )
            return seen.journal.copy()
        tail = os.pread(journal_fd, size - seen.offset, seen.offset)
        try:
            if len(tail) != size - seen.offset or not tail.endswith(b"\n"):
                raise ValueError("torn authority record")
            journal = seen.journal.copy()
            for line in tail.splitlines():
                if len(line) > _STAGEL_JOURNAL_RECORD_MAX:
                    raise ValueError("oversized authority record")
                journal.apply(json.loads(line), run_id)
        except (ValueError, IndexError, UnicodeError, RecursionError) as error:
            # An unreadable tail can be a rewritten prefix: that is a rollback, not a bad record.
            prefix = os.pread(journal_fd, seen.offset, 0)
            if len(prefix) != seen.offset or hashlib.sha256(prefix).hexdigest() != seen.digest:
                raise StageLProgressError({}, {}, "authority journal history rollback") from error
            raise StageLProgressError({}, {}, "authority progress witness invalid") from error
        hasher = seen.hasher.copy()
        hasher.update(tail)
        _STAGEL_JOURNAL_SEEN[key] = _StageLJournalSeen(
            root, size, hasher, hasher.hexdigest(), signature, journal
        )
        return journal.copy()

    raw = os.pread(journal_fd, size, 0)
    if seen is not None and (
        len(raw) < seen.offset or hashlib.sha256(raw[: seen.offset]).hexdigest() != seen.digest
    ):
        raise StageLProgressError({}, {}, "authority journal history rollback")
    try:
        if (
            len(raw) != size
            or not raw.startswith(run_id.encode("ascii") + b"\n")
            or not raw.endswith(b"\n")
        ):
            raise ValueError("torn authority record")
        tail = raw[65:]
        journal = _StageLJournal()
        if root != _STAGEL_LEGACY_JOURNAL:
            line, delimiter, tail = tail.partition(b"\n")
            digest = hashlib.sha256(line + delimiter).hexdigest()
            if _stagel_journal_root(journal_fd, digest) != root:
                raise ValueError("authority checkpoint commitment mismatch")
            journal = _StageLJournal.from_checkpoint(json.loads(line))
        for line in tail.splitlines():
            if len(line) > _STAGEL_JOURNAL_RECORD_MAX:
                raise ValueError("oversized authority record")
            journal.apply(json.loads(line), run_id)
    except (ValueError, IndexError, UnicodeError, RecursionError) as error:
        raise StageLProgressError({}, {}, "authority progress witness invalid") from error
    hasher = hashlib.sha256(raw)
    _STAGEL_JOURNAL_SEEN[key] = _StageLJournalSeen(
        root, len(raw), hasher, hasher.hexdigest(), signature, journal
    )
    return journal.copy()


def _stagel_witness(state_path, lock_fd):
    with _stagel_journal(state_path, lock_fd) as files:
        return _stagel_authority_records(lock_fd, *files).witness


def _stagel_append_record(fd, record):
    import fcntl

    data = _stagel_encode_record(record)
    if len(data) > _STAGEL_JOURNAL_RECORD_MAX:
        raise ValueError("Stage L authority record oversized")
    if os.fstat(fd).st_size + len(data) > _STAGEL_JOURNAL_MAX:
        raise StageLProgressError({}, {}, "authority journal oversized")
    fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) | os.O_APPEND)
    # One append syscall keeps concurrent receipt/witness records indivisible.
    if os.write(fd, data) != len(data):
        raise ValueError("Stage L authority append write made no progress")
    os.fsync(fd)


def _stagel_compact_journal(state_path, lock_fd):
    """Publish a checkpoint under both the Stage L flock and the short IO lock."""
    import tempfile

    with _stagel_journal(state_path, lock_fd) as files:
        journal_fd, root = files
        size = os.fstat(journal_fd).st_size
        if size <= _STAGEL_JOURNAL_COMPACT_AT:
            return
        journal = _stagel_authority_records(lock_fd, *files)
        line = _stagel_encode_record(journal.checkpoint())
        run_id = _stagel_lock_identity(lock_fd)
        header = run_id.encode("ascii") + b"\n"
        if len(header) + len(line) >= size:
            return
        fd, temporary = tempfile.mkstemp(prefix=".stagel-journal-", dir=os.path.dirname(state_path))
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(header)
                stream.write(line)
                stream.flush()
                os.fsync(stream.fileno())
                new_root = _stagel_journal_root(stream.fileno(), hashlib.sha256(line).hexdigest())
            # Stage both roots in the commitment, then bind the exact pair on
            # the lock inode before either journal can select the new root.
            anchor_offset = size if root == _STAGEL_LEGACY_JOURNAL else 65
            _stagel_set_journal_commitment(state_path, run_id, root, new_root)
            _stagel_set_journal_anchor(lock_fd, anchor_offset, root, new_root)
            os.replace(temporary, state_path + ".journal")
            _stagel_finish_journal_selection(state_path, lock_fd, run_id, new_root, anchor_offset)
        finally:
            if os.path.lexists(temporary):
                os.unlink(temporary)


def _stagel_append_witness(state_path, lock_fd, state, first_stop, *, mutation=None):
    record = {
        "generation": state["generation"],
        "digest": _stagel_digest(state),
        "stopped": first_stop,
    }
    if mutation is not None:
        record["mutation"] = list(mutation)
    with _stagel_journal(state_path, lock_fd) as (journal_fd, _):
        _stagel_append_record(journal_fd, record)
    record.pop("mutation", None)
    if "mutation_digest" in state:
        record["mutation_digest"] = state["mutation_digest"]
    return record


def _stagel_validate_progress(state, witness):
    if witness is None:
        raise StageLProgressError(state, {}, "authority witness missing")
    if (
        not isinstance(state, dict)
        or type(state.get("generation")) is not int
        or state["generation"] != witness["generation"]
        or state.get("stopped") != witness["stopped"]
        or state.get("mutation_digest") != witness.get("mutation_digest")
        or _stagel_digest(state) != witness["digest"]
    ):
        raise StageLProgressError(state, witness)


def _stagel_lock_identity(fd):
    raw = os.pread(fd, 65, 0)
    if not re.fullmatch(b"[0-9a-f]{64}", raw[:64]) or raw[64:] not in (
        b"\n",
        _STAGEL_JOURNAL_MARKER,
    ):
        raise StageLIdentityError("lock identity invalid")
    return raw[:64].decode("ascii")


def _stagel_match_identity(state, run_id):
    if not isinstance(state, dict) or state.get("run_id") != run_id:
        raise StageLIdentityError()


def _stagel_file_identity(path, run_id, *, initialize=False, witness=None):
    fd, _ = _stagel_private_file(path, create=False)
    try:
        raw = os.read(fd, _STAGEL_STATE_MAX + 1)
    finally:
        os.close(fd)
    if initialize and not raw:
        return
    try:
        state = json.loads(raw) if len(raw) <= _STAGEL_STATE_MAX else None
    except (ValueError, UnicodeError, RecursionError) as error:
        raise StageLIdentityError("publication identity invalid") from error
    _stagel_match_identity(state, run_id)
    if witness is not None:
        _stagel_validate_progress(state, witness)


def _stagel_atomic_write(
    state_name: str, state: dict[str, Any], *, initialize=False, mutation=None
) -> None:
    import tempfile

    lock_fd, _ = _stagel_private_file(state_name + ".lock", create=False)
    try:
        run_id = _stagel_lock_identity(lock_fd)
        _stagel_pin_lock(state_name, run_id, os.fstat(lock_fd))
        before = _stagel_witness(state_name, lock_fd)
    finally:
        os.close(lock_fd)
    if before is None:
        raise StageLProgressError(state, {}, "authority witness missing")
    if not initialize:
        _stagel_remember(state_name, run_id, before["generation"], before["stopped"])
    _stagel_match_identity(state, run_id)
    if type(state.get("generation")) is not int or state["generation"] != before["generation"]:
        raise StageLProgressError(state, before)
    _stagel_file_identity(state_name, run_id, initialize=initialize, witness=before)
    if before["stopped"] is not None and state.get("stopped") != before["stopped"]:
        raise StageLProgressError(state, before, "first authority stop missing")
    payload = dict(state)
    if not initialize:
        payload["generation"] += 1
    if mutation is not None:
        payload["mutation_digest"] = _stagel_mutation_digest(
            before.get("mutation_digest"), payload["generation"], mutation
        )
    first_stop = before["stopped"] or payload.get("stopped")
    data = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if len(data) > _STAGEL_STATE_MAX:
        raise ValueError("Stage L send state is oversized")
    fd, pending = tempfile.mkstemp(prefix=".stagel-", dir=os.path.dirname(state_name))
    try:
        while data:
            written = os.write(fd, data)
            if written <= 0:
                raise ValueError("Stage L send state write made no progress")
            data = data[written:]
        os.fsync(fd)
        # Write-ahead progress and first-stop witness: a crash before exchange is
        # incomplete work, never a license to read an older state as current.
        witness_fd, _ = _stagel_private_file(state_name + ".lock", create=False)
        try:
            if _stagel_lock_identity(witness_fd) != run_id:
                raise StageLIdentityError("run identity changed during publication")
            current_witness = _stagel_witness(state_name, witness_fd)
            if current_witness != before:
                raise StageLProgressError(state, current_witness or {})
            after = (
                before
                if initialize
                else _stagel_append_witness(
                    state_name, witness_fd, payload, first_stop, mutation=mutation
                )
            )
            if not initialize:
                _stagel_remember(state_name, run_id, after["generation"], first_stop)
        finally:
            os.close(witness_fd)
        # RENAME_EXCHANGE requires both entries to exist at the atomic commit.
        # A check followed by os.replace would still recreate a concurrently lost file.
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        exchange = getattr(libc, "renameat2", None)
        if exchange is None:
            raise RuntimeError("Stage L stopped: atomic no-create replacement unavailable")
        exchange.argtypes = [
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_uint,
        ]
        exchange.restype = ctypes.c_int
        if exchange(-100, os.fsencode(pending), -100, os.fsencode(state_name), 2) != 0:
            code = ctypes.get_errno()
            if code == errno.ENOENT:
                raise StageLAuthorityLostError()
            raise OSError(code, "Stage L stopped: atomic authority replacement failed")
        try:
            # Validate the displaced entry too: it may have been replaced after the
            # pre-publication check. Quarantine our installed output on mismatch.
            _stagel_file_identity(pending, run_id, initialize=initialize, witness=before)
            check_fd, _ = _stagel_private_file(state_name + ".lock", create=False)
            try:
                if _stagel_lock_identity(check_fd) != run_id:
                    raise StageLIdentityError("lock identity changed during publication")
                if _stagel_witness(state_name, check_fd) != after:
                    raise StageLProgressError(payload, _stagel_witness(state_name, check_fd) or {})
            finally:
                os.close(check_fd)
        except (StageLIdentityError, StageLProgressError):
            os.ftruncate(fd, 0)
            os.fsync(fd)
            raise
        os.unlink(pending)
        _stagel_sync_directory(state_name)
        state["generation"] = payload["generation"]
        if mutation is not None:
            state["mutation_digest"] = payload["mutation_digest"]
        if not initialize:
            _stagel_remember(state_name, run_id, payload["generation"], first_stop)
    finally:
        os.close(fd)
        if os.path.lexists(pending):
            os.unlink(pending)


class StageLAuthorityLostError(ValueError):
    def __init__(self) -> None:
        super().__init__(
            "Stage L stopped: Stage L send state missing; explicit provisioning required"
        )


def provision_stagel_state(state_path):
    """Operator-only initialization for a fresh run; never reset an existing authority."""
    if any(
        os.path.lexists(os.fspath(state_path) + suffix)
        for suffix in ("", ".lock", ".journal", ".commit")
    ):
        raise ValueError("Stage L provisioning requires a fresh archived authority path")
    fd = os.open(
        os.fspath(state_path) + ".lock", os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600
    )
    import secrets

    try:
        nonce = secrets.token_hex(32).encode("ascii") + b"\n"
        while nonce:
            written = os.write(fd, nonce)
            if written <= 0:
                raise ValueError("Stage L identity write made no progress")
            nonce = nonce[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
    with _stagel_state(state_path, create=True) as state:
        _stagel_atomic_write(os.fspath(state_path), state, initialize=True)
    return stagel_authority_evidence(state_path, remember=False)


def stagel_authority_evidence(
    state_path, *, remember=True, expected_run_id=None, minimum_generation=0
):
    """Read the provisioned authority under its lock; do not admit a synthetic send."""
    with _stagel_state(
        state_path,
        create=False,
        remember=remember,
        expected_run_id=expected_run_id,
        minimum_generation=minimum_generation,
    ) as state:
        info = os.stat(state_path, follow_symlinks=False)
        return {
            "path": os.fspath(state_path),
            "device": info.st_dev,
            "inode": info.st_ino,
            "boot_id": state["boot_id"],
            "run_id": state["run_id"],
            "generation": state["generation"],
        }


@contextmanager
def _stagel_state(
    state_path,
    *,
    blocking=True,
    create=False,
    remember=True,
    expected_run_id=None,
    expected_lock_identity=None,
    minimum_generation=0,
) -> Iterator[dict[str, Any] | None]:
    import fcntl

    if not hasattr(os, "O_NOFOLLOW"):
        raise RuntimeError("Stage L send state requires no-follow file opens")
    state_name = os.fspath(state_path)
    if not os.path.isabs(state_name):
        raise ValueError("Stage L send state path must be absolute")
    directory = os.stat(os.path.dirname(state_name), follow_symlinks=False)
    if (
        not stat.S_ISDIR(directory.st_mode)
        or directory.st_uid != os.geteuid()
        or directory.st_mode & 0o077
    ):
        raise ValueError("Stage L send state needs a private owner-only directory")
    if blocking and _STAGEL_ACTIVE_BOUNDARIES.get(state_name):
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            raise RuntimeError(
                "Stage L authority is owned by an asynchronous send; use an async event API"
            )
    lock_name = state_name + ".lock"
    lock_fd, _ = _stagel_private_file(lock_name, create=False)
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
        except BlockingIOError:
            yield None
            return
        locked_info = os.fstat(lock_fd)
        path_info = os.stat(lock_name, follow_symlinks=False)
        if (locked_info.st_dev, locked_info.st_ino) != (path_info.st_dev, path_info.st_ino):
            raise ValueError("Stage L send state lock was replaced")
        if (
            expected_lock_identity is not None
            and (locked_info.st_dev, locked_info.st_ino) != expected_lock_identity
        ):
            raise StageLIdentityError("authority lock inode changed")
        _stagel_pin_lock(state_name, _stagel_lock_identity(lock_fd), locked_info)
        authority = _stagel_witness(state_name, lock_fd)
        if remember and not create:
            if authority is None:
                raise StageLProgressError({}, {}, "authority witness missing")
            _stagel_remember(
                state_name,
                _stagel_lock_identity(lock_fd),
                authority["generation"],
                authority["stopped"],
            )
        try:
            state_fd, created = _stagel_private_file(state_name, create=create)
        except FileNotFoundError as error:
            if not blocking:
                raise StageLAuthorityLostError() from error
            raise
        if create and not created:
            os.close(state_fd)
            raise ValueError("Stage L provisioning cannot replace an existing authority")
        try:
            raw = os.read(state_fd, _STAGEL_STATE_MAX + 1)
        finally:
            os.close(state_fd)
        if len(raw) > _STAGEL_STATE_MAX or (not created and not raw):
            raise ValueError("Stage L send state is empty or oversized")
        if not raw:
            state = {
                "version": 1,
                "boot_id": _stagel_boot_id(),
                "sends": [],
                "run_id": _stagel_lock_identity(lock_fd),
                "generation": 0,
            }
        else:
            try:
                state = json.loads(raw)
            except (UnicodeError, ValueError, RecursionError) as error:
                raise ValueError("Stage L send state is corrupt") from error
        if (
            not isinstance(state, dict)
            or type(state.get("version")) is not int
            or state["version"] != 1
            or set(state)
            - {
                "version",
                "boot_id",
                "sends",
                "stopped",
                "run_id",
                "generation",
                "responses",
                "actual_sends",
                "pending_mutations",
                "mutation_versions",
                "mutation_digest",
            }
        ):
            raise ValueError("Stage L send state has an invalid version")
        if state.get("boot_id") != _stagel_boot_id():
            raise ValueError("Stage L send state belongs to a different boot")
        _stagel_match_identity(state, _stagel_lock_identity(lock_fd))
        # Shape checks use the authority ceiling, not this reader's own cap: one file
        # can be shared by a 95-rpm server and a reader or preview bound lower (or
        # unset, 80). Admission and trip thresholds stay on each process's own cap.
        recorded = state.get("sends")
        if (
            not isinstance(recorded, list)
            or len(recorded) > _STAGEL_MAX_SEND_LIMIT
            or any(
                isinstance(at, bool)
                or not isinstance(at, (int, float))
                or not math.isfinite(at)
                or at < 0
                for at in recorded
            )
            or recorded != sorted(recorded)
        ):
            raise ValueError("Stage L send state has invalid timestamps")
        for key, limit in (
            ("responses", 2 * _STAGEL_RESPONSE_CEILING),
            ("actual_sends", 2 * (_STAGEL_MAX_SEND_LIMIT + 1)),
        ):
            events = state.get(key, [])
            if not isinstance(events, list) or len(events) > limit:
                raise ValueError("Stage L event history is invalid")
            previous = -1.0
            identities = set()
            for event in events:
                if (
                    not isinstance(event, list)
                    or len(event) != 3
                    or isinstance(event[0], bool)
                    or not isinstance(event[0], (int, float))
                    or not math.isfinite(event[0])
                    or event[0] < previous
                    or not isinstance(event[1], str)
                    or not re.fullmatch(r"[0-9a-f]{32}", event[1])
                    or not isinstance(event[2], str)
                    or not re.fullmatch(r"[0-9a-f]{32}", event[2])
                    or event[1] in identities
                ):
                    raise ValueError("Stage L event history is invalid")
                previous = event[0]
                identities.add(event[1])
        if "stopped" in state and not _stagel_valid_stop(state["stopped"]):
            raise ValueError("Stage L send state has an invalid stop latch")
        witness = _stagel_witness(state_name, lock_fd)
        if create and created and witness is None:
            witness = _stagel_append_witness(state_name, lock_fd, state, None)
        _stagel_validate_progress(state, witness)
        pending = state.get("pending_mutations", {})
        if (
            not isinstance(pending, dict)
            or len(pending) > _STAGEL_MAX_SEND_LIMIT
            or any(
                not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{32}", value)
                for value in (*pending, *pending.values())
            )
        ):
            raise ValueError("Stage L has invalid pending mutations")
        versions = state.get("mutation_versions", {})
        if not isinstance(versions, dict) or any(
            not re.fullmatch(r"[0-9a-f]{32}", key)
            or type(version) is not int
            or not 0 < version <= state["generation"]
            for key, version in versions.items()
        ):
            raise ValueError("Stage L has invalid mutation versions")
        if expected_run_id is not None and state["run_id"] != expected_run_id:
            changed = StageLIdentityError("run identity changed")
            changed.authority_change = {
                "cause": "run-identity-changed",
                "expected_run_id": expected_run_id,
                "observed_run_id": state["run_id"],
            }
            raise changed
        if state["generation"] < minimum_generation:
            raise StageLProgressError(
                state, {"generation": minimum_generation, "stopped": witness["stopped"]}
            )
        if remember and not create:
            _stagel_remember(state_name, state["run_id"], state["generation"], state.get("stopped"))
        _stagel_compact_journal(state_name, lock_fd)
        yield state
    finally:
        os.close(lock_fd)


def read_stagel_stop(
    state_path: str | os.PathLike[str], *, required=False
) -> dict[str, Any] | None:
    """Read the latch; a missing file is allowed solely before the first completed call."""
    if not os.path.lexists(state_path):
        if required:
            raise FileNotFoundError("Stage L state missing after completed call")
        return None
    try:
        with _stagel_state(state_path, create=False) as state:
            if state is None:  # pragma: no cover - a blocking lock never yields None
                raise RuntimeError("Stage L state lock was not acquired")
            return dict(state["stopped"]) if "stopped" in state else None
    except FileNotFoundError:
        if required:
            raise
        return None


def raise_if_stagel_stopped(state_path=None, *, required=False) -> None:
    state_path = state_path if state_path is not None else send_state_path()
    if state_path is not None:
        stop = read_stagel_stop(state_path, required=required)
        if stop:
            raise StageLStoppedError(stop)


def _stagel_publish_event(state_path, state: dict[str, Any], *, mutation=None) -> None:
    """Poison only the validated original inode if publication cannot complete."""
    fd, _ = _stagel_private_file(state_path, create=False)
    try:
        original = json.loads(os.read(fd, _STAGEL_STATE_MAX + 1))
        _stagel_match_identity(original, state["run_id"])
        lock_fd, _ = _stagel_private_file(os.fspath(state_path) + ".lock", create=False)
        try:
            _stagel_match_identity(original, _stagel_lock_identity(lock_fd))
            _stagel_validate_progress(original, _stagel_witness(state_path, lock_fd))
        finally:
            os.close(lock_fd)
        try:
            _stagel_atomic_write(os.fspath(state_path), state, mutation=mutation)
        except Exception:
            # Never reopen the path on failure: it may now name another authority.
            # If exchange succeeded this descriptor is the displaced original inode;
            # the newly persisted latch remains intact.
            os.ftruncate(fd, 0)
            os.fsync(fd)
            raise
    finally:
        os.close(fd)


def trip_stagel_event(state_path, reason_code: str) -> dict[str, Any]:
    """Request an immutable non-HTTP stop from the run authority."""
    if type(reason_code) is not str or reason_code not in _STAGEL_EVENT_REASONS:
        raise ValueError("invalid Stage L stop reason")
    with _stagel_state(state_path) as state:
        if state is None:
            raise RuntimeError("Stage L state lock was not acquired")
        if "stopped" not in state:
            state["stopped"] = {"reason_code": reason_code}
            _stagel_publish_event(state_path, state)
        return dict(state["stopped"])


def _stagel_response_fence(state_path, run_id, *, lock_identity=None):
    """Append pending response to the existing authority before any async yield."""
    fd, _ = _stagel_private_file(os.fspath(state_path) + ".lock", create=False)
    try:
        info = os.fstat(fd)
        if _stagel_lock_identity(fd) != run_id or (
            lock_identity is not None and (info.st_dev, info.st_ino) != lock_identity
        ):
            raise StageLIdentityError("response belongs to a replaced authority")
        known = _STAGEL_PARTICIPANTS.get((os.getpid(), os.path.abspath(os.fspath(state_path))))
        if known is not None and known[0] != run_id:
            raise StageLIdentityError("response run identity changed")
        _stagel_pin_lock(state_path, run_id, info)
        receipt = os.urandom(16).hex()
        with _stagel_journal(state_path, fd) as files:
            _stagel_authority_records(fd, *files)
            try:
                _stagel_append_record(
                    files[0], {"response": "pending", "id": receipt, "run_id": run_id}
                )
                _stagel_authority_records(fd, *files)
            except Exception:
                state_fd, _ = _stagel_private_file(state_path, create=False)
                try:
                    original = json.loads(os.read(state_fd, _STAGEL_STATE_MAX + 1))
                    _stagel_match_identity(original, run_id)
                    os.ftruncate(state_fd, 0)
                    os.fsync(state_fd)
                finally:
                    os.close(state_fd)
                raise
        return info.st_dev, info.st_ino, run_id, receipt
    finally:
        os.close(fd)


def _stagel_mutation_evidence(state_path, state, console):
    """Read one console's evidence while holding the shared send authority."""
    version = state.get("mutation_versions", {}).get(console, 0)
    # Old authorities did not distinguish live handoffs from unresolved outcomes.
    unreconciled = console in state.get("pending_mutations", {}).values()
    if "mutation_digest" not in state:
        return version, False, unreconciled

    fd, _ = _stagel_private_file(os.fspath(state_path) + ".lock", create=False)
    try:
        _stagel_match_identity(state, _stagel_lock_identity(fd))
        with _stagel_journal(state_path, fd) as files:
            journal = _stagel_authority_records(fd, *files)
            _stagel_validate_progress(state, journal.witness)
    finally:
        os.close(fd)
    return (
        journal.versions.get(console, version),
        any(owner == console for owner, _ in journal.pending),
        unreconciled or console in journal.unresolved,
    )


def _stagel_pending_response(state_path, run_id, *, state=None, until_stop=False):
    """Report whether an observed response receipt of ``run_id`` is still pending.

    ``until_stop`` is for a hold-off made without the authority flock: a stop latched in the
    journal witness ends the hold, because a receipt whose publisher failed or stopped may
    never settle. The sender then takes the flock, where the latched stop is refused first.
    """
    fd, _ = _stagel_private_file(os.fspath(state_path) + ".lock", create=False)
    try:
        if _stagel_lock_identity(fd) != run_id:
            raise StageLIdentityError("response authority was replaced")
        with _stagel_journal(state_path, fd) as files:
            journal = _stagel_authority_records(fd, *files)
            if until_stop and journal.witness is not None and journal.witness["stopped"]:
                return False
            return "pending" in journal.receipts.values()
    finally:
        os.close(fd)


def _stagel_settle_response_fence(state_path, fence):
    device, inode, run_id, receipt = fence
    fd, _ = _stagel_private_file(os.fspath(state_path) + ".lock", create=False)
    try:
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) != (device, inode) or _stagel_lock_identity(fd) != run_id:
            raise StageLIdentityError("response authority was replaced")
        with _stagel_journal(state_path, fd) as files:
            journal = _stagel_authority_records(fd, *files)
            if journal.receipts.get(receipt) != "pending":
                raise StageLIdentityError("pending response receipt was lost or already settled")
            _stagel_append_record(
                files[0], {"response": "settled", "id": receipt, "run_id": run_id}
            )
    finally:
        os.close(fd)


async def _stagel_durable_call(function, *args: Any, **kwargs: Any):
    """Complete an observed authority event before delivering cancellation.

    Use an executor Future directly: a child Task could itself be cancelled at
    loop shutdown, cancelling queued work before its worker ever starts.
    """
    context = copy_context()
    future = asyncio.get_running_loop().run_in_executor(
        None, lambda: context.run(function, *args, **kwargs)
    )
    cancelled = None
    while True:
        try:
            result = await asyncio.shield(future)
            break
        except asyncio.CancelledError as error:
            if future.cancelled():
                raise RuntimeError("Stage L authority event worker was cancelled") from error
            if future.done():
                # Propagate a completed worker's exception, including CancelledError.
                future.result()
                raise
            cancelled = error
    if cancelled is not None:
        raise cancelled
    return result


async def trip_stagel_event_async(state_path, reason_code: str):
    """Publish a stop without blocking a loop that may own another send guard."""
    return await _stagel_durable_call(trip_stagel_event, state_path, reason_code)


async def read_stagel_stop_async(state_path, *, required=False):
    """Read the authority without blocking a loop that may own a send guard."""
    return await asyncio.to_thread(read_stagel_stop, state_path, required=required)


def _stagel_record_event(
    state_path,
    field,
    limit,
    reason,
    fingerprint,
    *,
    now,
    observation_id,
    http_stop=None,
    counted=True,
):
    moment = time.monotonic() if now is None else now
    if (
        isinstance(moment, bool)
        or not isinstance(moment, (int, float))
        or not math.isfinite(moment)
        or moment < 0
    ):
        raise ValueError("Stage L event clock is invalid")
    if not isinstance(observation_id, str) or not observation_id:
        raise ValueError("Stage L event identity is invalid")
    identity = hashlib.sha256(observation_id.encode()).hexdigest()[:32]
    fingerprint = hashlib.sha256(fingerprint.encode()).hexdigest()[:32]
    with _stagel_state(state_path) as state:
        if state is None:
            raise RuntimeError("Stage L state lock was not acquired")
        return _stagel_record_event_locked(
            state_path,
            state,
            field,
            limit,
            reason,
            fingerprint,
            moment=moment,
            identity=identity,
            http_stop=http_stop,
            counted=counted,
        )


def _stagel_record_event_locked(
    state_path,
    state,
    field,
    limit,
    reason,
    fingerprint,
    *,
    moment,
    identity,
    http_stop=None,
    counted=True,
):
    """Publish an observation while the caller owns the authority lock.

    An event that is not ``counted`` (a send outside the console buckets) joins no window;
    only its hard stop is latched.
    """
    if "stopped" in state:
        return dict(state["stopped"])
    if not counted:
        if http_stop is None:
            return None
        state["stopped"] = http_stop
        _stagel_publish_event(state_path, state)
        return dict(state["stopped"])
    if moment is None:
        moment = time.monotonic()
    events = state.get(field, [])
    latest = max(moment, events[-1][0] if events else moment)
    existing = next((event for event in events if event[1] == identity), None)
    if existing:
        if existing[2] == fingerprint:
            return None
        state["stopped"] = {"reason_code": "binding-failure"}
    elif moment < latest - _STAGEL_SEND_WINDOW:
        # A callback delayed beyond one window can overlap observations already
        # discarded. Refuse rather than claim an incomplete historical count.
        state["stopped"] = {"reason_code": "binding-failure"}
    else:
        # Preserve physical timestamps. Two windows retain the full neighborhood
        # of a callback arriving up to one window late, including historical peaks.
        recent = [event for event in events if event[0] > latest - 2 * _STAGEL_SEND_WINDOW]
        recent.append([moment, identity, fingerprint])
        recent.sort(key=lambda event: event[0])
        state[field] = recent
        if http_stop is not None:
            state["stopped"] = http_stop
        else:
            # Judge only the windows this observation joins (those ending at or after it
            # and within one window of it). Every other window is unchanged and was judged
            # when its last event was recorded; re-judging it at this process's own cap
            # would trip a lower-capped preview on a 95-rpm server's earlier burst.
            start = 0
            for end, event in enumerate(recent):
                while recent[start][0] <= event[0] - _STAGEL_SEND_WINDOW:
                    start += 1
                if not moment <= event[0] < moment + _STAGEL_SEND_WINDOW:
                    continue
                if end - start + 1 >= limit:
                    state["stopped"] = {"reason_code": reason}
                    break
    _stagel_publish_event(state_path, state)
    return dict(state["stopped"]) if "stopped" in state else None


def record_stagel_send(state_path, *, now=None, observation_id):
    """Record a distinct physical send, tripping at 81 in a rolling minute."""
    return _stagel_record_event(
        state_path,
        "actual_sends",
        _stagel_send_limit() + 1,
        "send-window",
        "send",
        now=now,
        observation_id=observation_id,
    )


def record_stagel_response(
    state_path,
    method: str,
    status: int,
    path: str,
    *,
    now=None,
    observation_id=None,
    _fence=None,
    counted=True,
):
    """Count a physical response once and latch the first hard stop."""
    method = method.upper()
    clean_path = urlsplit(path).path
    hard_stop = status == 429
    if 500 <= status <= 599:
        try:
            table_path = os.environ.get("UNIFI_STAGEL_KNOWN_UPSTREAM")
            routes = load_stagel_known_upstream(table_path) if table_path else []
        except (OSError, ValueError, TypeError):
            routes = []
        hard_stop = match_stagel_known_upstream(routes, method, status, clean_path) is None
    if observation_id is None:
        observation_id = f"legacy-{os.getpid()}-{time.monotonic_ns()}"
    http_stop = (
        {"method": method, "status": status, "path": _stage_l_route_template(method, clean_path)}
        if hard_stop
        else None
    )
    if _fence is None:
        fd, _ = _stagel_private_file(os.fspath(state_path) + ".lock", create=False)
        try:
            run_id = _stagel_lock_identity(fd)
        finally:
            os.close(fd)
        _fence = _stagel_response_fence(state_path, run_id)
    result = _stagel_record_event(
        state_path,
        "responses",
        _stagel_response_limit(),
        "response-window",
        f"{method}|{status}|{clean_path}",
        now=now,
        observation_id=observation_id,
        http_stop=http_stop,
        counted=counted,
    )
    _stagel_settle_response_fence(state_path, _fence)
    return result


class WriteNotSentError(ValueError):
    """A guarded write was refused before handing off any request bytes."""

    def __init__(self, message: str, *, reason: str = "authority") -> None:
        super().__init__(message)
        self.reason = reason


def _require_mutation_reconciliation(unreconciled):
    if unreconciled:
        raise WriteNotSentError(
            "Earlier console mutation requires reconciliation; no request sent",
            reason="mutation-unreconciled",
        )


class _WriteEvidenceChanged(Exception):
    """The guarded write must repeat its validation before it can be sent."""


class _MutationPending(Exception):
    """An overlapping mutation can still change the evidence."""


def _mutation_console_identity(console: str) -> str:
    # A lookup key, not a credential digest: the Stage L mutation journal files each record
    # under the SHA-256 of the console id (see pacing.normalize_console_id), and a restarted
    # process must derive the same key to find it. The digest therefore stays deterministic
    # and unsalted; changing it would orphan every existing journal record.
    return hashlib.sha256(pacing.normalize_console_id(console).encode()).hexdigest()[:32]


class _SendAdmissionChanged(Exception):
    """Capacity changed before handoff. Release the slot before waiting again.

    ``authority_retry`` marks a busy or response-pending Stage L authority. Its wait is
    real time spent on an OS lock held by another sender, never a pacing-clock wait.
    """

    def __init__(self, message: str, *, wait: float, authority_retry: bool = False) -> None:
        super().__init__(message)
        self.wait = wait
        self.authority_retry = authority_retry


class StageLSendNotReady(RuntimeError):
    """A send was refused before any bytes left; waiting and trying again is safe."""


class _StageLPendingResponseError(StageLSendNotReady):
    """Admission is held until an observed response is durably settled."""


class _StageLSendBoundary:
    """Own the authority from final send admission through header handoff.

    Native transports release on the matching completion/failure trace. The
    enclosing request always closes too, including cancellation during trace entry.
    """

    def __init__(
        self,
        state_path,
        observation_id,
        method=None,
        path=None,
        *,
        reserved=False,
        expected_mutation_version=None,
        guarded=False,
        console=None,
        mutation=False,
        retry_admission=False,
        admit=None,
        bucket=None,
    ) -> None:
        self.state_path = state_path
        self.observation_id = observation_id
        self.method = method
        self.path = path
        self.reserved = reserved
        self.expected_mutation_version = expected_mutation_version
        self.guarded = guarded
        self.mutation = mutation
        self.retry_admission = retry_admission
        self.admit = admit
        self.console = console
        self._bucket = bucket
        self.console_identity: str | None = None
        self.mutation_version = 0
        self.mutation_id = hashlib.sha256(observation_id.encode()).hexdigest()[:32]
        self._mutation_pending = False
        identity_fd, _ = _stagel_private_file(os.fspath(state_path) + ".lock", create=False)
        try:
            self.run_id = _stagel_lock_identity(identity_fd)
            info = os.fstat(identity_fd)
            self.lock_identity = (info.st_dev, info.st_ino)
            _stagel_pin_lock(state_path, self.run_id, info)
        finally:
            os.close(identity_fd)
        known = _STAGEL_PARTICIPANTS.get((os.getpid(), os.path.abspath(os.fspath(state_path))))
        if known is not None and known[0] != self.run_id:
            raise StageLIdentityError("run identity changed")
        self._context: AbstractContextManager[dict[str, Any] | None] | None = None
        self._state: dict[str, Any] | None = None
        self.seen_send = False
        self._send_recorded = False
        self._physical_wait_remaining = _STAGEL_ADMISSION_WINDOW
        self.response_observed = False
        self._response_status = None
        self._entry_lock = threading.Lock()
        self._entering = False
        self._cancelled = False

    @property
    def bucket(self) -> str | None:
        """The send's rate-limit bucket (``pacing.bucket_for``), ``None`` when unpaced."""
        if self._bucket is None:
            return pacing.CONNECTOR if self.console else pacing.bucket_for(self.path)
        return self._bucket

    @property
    def counted(self) -> bool:
        """False for a send in a non-console bucket: it is not part of the console's windows."""
        return self.bucket not in _STAGEL_UNCOUNTED_BUCKETS

    def _reject_repeated_send(self, state):
        if "stopped" not in state:
            state["stopped"] = {"reason_code": "binding-failure"}
            _stagel_publish_event(self.state_path, state)
        raise StageLStoppedError(state["stopped"])

    def enter(self, *, blocking: bool = True) -> float | None:
        if self._context is not None:
            try:
                self._reject_repeated_send(self._state)
            finally:
                self.close()
        context = _stagel_state(
            self.state_path,
            blocking=blocking,
            expected_run_id=self.run_id,
            expected_lock_identity=self.lock_identity,
        )
        state = context.__enter__()
        self._context, self._state = context, state
        name = os.fspath(self.state_path)
        _STAGEL_ACTIVE_BOUNDARIES[name] = _STAGEL_ACTIVE_BOUNDARIES.get(name, 0) + 1
        try:
            if state is None:
                raise _SendAdmissionChanged(
                    "Stage L send authority is busy; no request sent",
                    wait=_STAGEL_LOCK_RETRY,
                    authority_retry=True,
                )
            if self._cancelled:
                raise asyncio.CancelledError
            if "stopped" in state:
                raise StageLStoppedError(state["stopped"])
            if self.seen_send:
                self._reject_repeated_send(state)
            if _stagel_pending_response(self.state_path, self.run_id, state=state):
                if not blocking:
                    raise _SendAdmissionChanged(
                        "Stage L observed response is pending; no request sent",
                        wait=_STAGEL_LOCK_RETRY,
                        authority_retry=True,
                    )
                raise _StageLPendingResponseError(
                    "Stage L observed response is pending; no request sent"
                )
            if not self.reserved and self.counted:
                moment = time.monotonic()
                recent = [
                    stamp for stamp in state["sends"] if stamp > moment - _STAGEL_ADMISSION_WINDOW
                ]
                if recent and recent[-1] > moment:
                    raise ValueError("Stage L send state has invalid timestamps")
                if len(recent) >= _stagel_send_limit():
                    raise StageLSendNotReady("Stage L send budget unavailable; no request sent")
                state["sends"] = [*recent, moment]
                _stagel_atomic_write(os.fspath(self.state_path), state)
                self.reserved = True
            moment = time.monotonic()
            actual = state.get("actual_sends", [])
            console = self.console or pacing.console_id(self.path)
            if console is not None:
                self.console_identity = _mutation_console_identity(console)
                self.mutation_version, pending, unreconciled = _stagel_mutation_evidence(
                    self.state_path, state, self.console_identity
                )
                if self.guarded:
                    _require_mutation_reconciliation(unreconciled)
                    if pending:
                        raise _MutationPending
            if (
                self.expected_mutation_version is not None
                and self.expected_mutation_version != self.mutation_version
            ):
                raise _WriteEvidenceChanged("Stage L evidence was superseded; no request sent")
            if actual and actual[-1][0] > moment:
                raise ValueError("Stage L send state has invalid timestamps")
            wait = _stagel_physical_wait(actual, moment) if self.counted else 0.0
            if wait > 0:
                if not blocking:
                    raise _SendAdmissionChanged(
                        "Stage L physical send budget unavailable; no request sent",
                        wait=max(wait, _STAGEL_LOCK_RETRY),
                    )
                # The reservation window may already have room. Allow one
                # window of computed pacing waits for the physical handoff.
                remaining = self._physical_wait_remaining
                if remaining <= 0 or wait > remaining:
                    raise StageLSendNotReady(
                        "Stage L physical send budget unavailable; no request sent"
                    )
                wait = min(max(wait, _STAGEL_LOCK_RETRY), remaining)
                self._physical_wait_remaining -= wait
                self.close()
                return wait
            mutation = (
                (self.console_identity, self.mutation_id, "started")
                if self.mutation and self.console_identity is not None
                else None
            )
            if self.admit is not None:
                self.admit(state, moment, mutation)
            elif mutation is not None:
                _stagel_publish_event(self.state_path, state, mutation=mutation)
            self._mutation_pending = mutation is not None
            self.seen_send = True
        except BaseException:
            self.close()
            raise
        return None

    def confirm_send(self):
        """Record only a completed header handoff, while still owning its gate."""
        if self._send_recorded:
            return
        state = self._state
        if state is None or not self.seen_send:
            raise RuntimeError("Stage L send completion lacks its guarded handoff")
        # The gate stays locked through handoff, so each later sender sees this stamp.
        moment = time.monotonic()
        stop = _stagel_record_event_locked(
            self.state_path,
            state,
            "actual_sends",
            _stagel_send_limit() + 1,
            "send-window",
            hashlib.sha256(b"send").hexdigest()[:32],
            moment=moment,
            identity=hashlib.sha256(self.observation_id.encode()).hexdigest()[:32],
            counted=self.counted,
        )
        if stop:
            raise StageLStoppedError(stop)
        self._send_recorded = True
        if self.method is not None and self.path is not None:
            _stage_l_observation(
                "send",
                self.observation_id,
                self.method,
                self.path,
                monotonic_at=moment,
                bucket=self.bucket,
            )

    def _settle_mutation(self, state, disposition):
        if self._mutation_pending:
            _stagel_publish_event(
                self.state_path,
                state,
                mutation=(self.console_identity, self.mutation_id, disposition),
            )
            self._mutation_pending = False

    def abandon_mutation(self):
        if self._mutation_pending:
            with _stagel_state(
                self.state_path,
                expected_run_id=self.run_id,
                expected_lock_identity=self.lock_identity,
            ) as state:
                self._settle_mutation(state, "unresolved")

    def finish_send(self, *, failed=False, unsent=False):
        try:
            if unsent:
                if self._state is not None and not self._send_recorded:
                    self._settle_mutation(self._state, "unsent")
            elif failed:
                # A failed write may have handed off partial bytes. Its physical
                # count is unknown: stop without recording an invented send.
                if self._state is not None:
                    self._reject_repeated_send(self._state)
            else:
                self.confirm_send()
        finally:
            self.close()

    def _enter_worker(self) -> float | None:
        try:
            return self.enter()
        finally:
            # The worker, rather than the asyncio Future, owns late cleanup.
            # Cancelling an executor Future does not stop its running thread.
            with self._entry_lock:
                self._entering = False
                if self._cancelled:
                    self._close_now()

    async def aenter(self):
        while True:
            with self._entry_lock:
                self._entering = True
                self._cancelled = False
            task = asyncio.create_task(asyncio.to_thread(self._enter_worker))
            try:
                wait = await asyncio.shield(task)
            except _StageLPendingResponseError:
                # No flock is retained while a publisher needs it. Throttle the
                # executor probes while the same response receipt is still pending;
                # a latched stop ends the hold so the next entry refuses it.
                while await asyncio.to_thread(
                    _stagel_pending_response, self.state_path, self.run_id, until_stop=True
                ):
                    await asyncio.sleep(_STAGEL_LOCK_RETRY)
            except BaseException:
                self.close()

                def completed(result):
                    try:
                        result.result()
                    except BaseException:
                        return  # consume failure; worker owns descriptor cleanup

                task.add_done_callback(completed)
                raise
            else:
                if wait is None:
                    return
                await asyncio.sleep(wait)

    def close(self):
        with self._entry_lock:
            if self._entering:
                self._cancelled = True
                return
            self._close_now()

    def _close_now(self):
        context, self._context = self._context, None
        self._state = None
        if context is not None:
            name = os.fspath(self.state_path)
            remaining = _STAGEL_ACTIVE_BOUNDARIES.get(name, 1) - 1
            if remaining:
                _STAGEL_ACTIVE_BOUNDARIES[name] = remaining
            else:
                _STAGEL_ACTIVE_BOUNDARIES.pop(name, None)
            context.__exit__(None, None, None)

    def _bind(self, info):
        request = info.get("request")
        if request is None:
            if self.method is None or self.path is None:
                raise ValueError("Stage L send trace lacks request binding")
            return
        method = request.method
        if self.method is None:
            self.method = method.decode("ascii") if isinstance(method, bytes) else method
        url = request.url
        target = getattr(url, "target", None)
        if target is None:
            target = getattr(url, "raw_path", None)
        if self.path is None:
            self.path = target.decode("ascii") if isinstance(target, bytes) else str(url)

    def record_response(self, status, *, now=None, fence=None):
        if self.response_observed:
            if status != self._response_status:
                stop = trip_stagel_event(self.state_path, "binding-failure")
                raise StageLStoppedError(stop)
            if fence is not None:
                _stagel_settle_response_fence(self.state_path, fence)
            return
        self.response_observed = True
        self._response_status = status
        moment = time.monotonic() if now is None else now
        stop = record_stagel_response(
            self.state_path,
            self.method,
            status,
            self.path,
            observation_id=self.observation_id,
            now=moment,
            _fence=fence,
            counted=self.counted,
        )
        if self._mutation_pending:
            with _stagel_state(
                self.state_path,
                expected_run_id=self.run_id,
                expected_lock_identity=self.lock_identity,
            ) as state:
                self._settle_mutation(
                    state, "settled" if _definite_mutation_response(status) else "unresolved"
                )
        _stage_l_observation(
            "response",
            self.observation_id,
            self.method,
            self.path,
            status,
            monotonic_at=moment,
            bucket=self.bucket,
        )
        return stop

    def _response(self, info, *, now=None, fence=None):
        result = info.get("return_value")
        if not isinstance(result, tuple) or len(result) not in (2, 4):
            return
        status = result[1] if len(result) == 4 else result[0]
        if type(status) is not int or self.method is None or self.path is None:
            raise ValueError("Stage L response trace lacks request binding")
        return self.record_response(status, now=now, fence=fence)

    def observe_trace_response(self, info, *, now, fence=None):
        return self._response(info, now=now, fence=fence)

    def __call__(self, event, info) -> None:
        if event.endswith("send_request_headers.started"):
            self._bind(info)
            while (wait := self.enter()) is not None:
                time.sleep(wait)
        elif event.endswith("send_request_headers.complete"):
            self.finish_send()
        elif event.endswith("send_request_headers.failed"):
            self.finish_send(failed=True)
        elif event.endswith("receive_response_headers.complete"):
            moment = time.monotonic()
            fence = _stagel_response_fence(
                self.state_path, self.run_id, lock_identity=self.lock_identity
            )
            self._response(info, now=moment, fence=fence)

    async def trace(self, event, info):
        if event.endswith("send_request_headers.started"):
            self._bind(info)
            if self.retry_admission:
                self.enter(blocking=False)
            else:
                await self.aenter()
        elif event.endswith("send_request_headers.complete"):
            self.finish_send()
        elif event.endswith("send_request_headers.failed"):
            self.finish_send(failed=True)
        elif event.endswith("receive_response_headers.complete"):
            moment = time.monotonic()
            fence = _stagel_response_fence(
                self.state_path, self.run_id, lock_identity=self.lock_identity
            )
            # The owner never queues release behind workers waiting for its gate.
            if self._state is not None:
                self.finish_send()
            await _stagel_durable_call(self.observe_trace_response, info, now=moment, fence=fence)


def stagel_sync_trace(state_path, observation_id):
    """Return a synchronous httpcore send guard; close it in the request's finally."""
    return _StageLSendBoundary(state_path, observation_id)


def _stagel_logical_window(state: dict[str, Any], moment: float) -> tuple[list[float], float]:
    if (
        isinstance(moment, bool)
        or not isinstance(moment, (int, float))
        or not math.isfinite(moment)
        or moment < 0
    ):
        raise ValueError("Stage L send state clock is invalid")
    recorded = state["sends"]
    if recorded and recorded[-1] > moment:
        raise ValueError("Stage L send state has invalid timestamps")
    recent = [stamp for stamp in recorded if stamp > moment - _STAGEL_ADMISSION_WINDOW]
    if len(recent) >= _stagel_send_limit():
        return recent, max(recent[0] + _STAGEL_ADMISSION_WINDOW - moment, _STAGEL_LOCK_RETRY)
    return recent, 0.0


class _StageLAuthorityRetry(float):
    """The real-time retry of a busy or response-pending Stage L authority.

    It is the plain float ``_STAGEL_LOCK_RETRY`` to every caller of
    ``_try_stagel_send_slot``; ``acquire_stagel_send_slot`` recognizes it and waits for the
    authority itself (``_stagel_authority_retry``) rather than on a budget sleeper.
    ``pending_run_id`` names the run whose observed response is not yet settled.
    """

    pending_run_id: str | None

    def __new__(cls, pending_run_id: str | None = None) -> _StageLAuthorityRetry:
        retry = super().__new__(cls, _STAGEL_LOCK_RETRY)
        retry.pending_run_id = pending_run_id
        return retry


def _try_stagel_send_slot(
    state_path: str | os.PathLike[str],
    *,
    now: float | None = None,
    _clock: Callable[[], float] = time.monotonic,
    probe: Callable[[], float] | None = None,
    counted: bool = True,
) -> float:
    """Check both windows for an SDK probe, or charge the legacy logical slot.

    A send that is not ``counted`` (outside the console buckets) joins neither window, but
    still waits for the authority and is refused once a stop is latched.
    """
    with _stagel_state(state_path, blocking=False) as state:
        if state is None:
            return _StageLAuthorityRetry()
        if "stopped" in state:
            raise StageLStoppedError(state["stopped"])
        if _stagel_pending_response(state_path, state["run_id"], state=state):
            return _StageLAuthorityRetry(state["run_id"])
        if not counted:
            return probe() if probe is not None else 0.0
        moment = _clock() if now is None else now
        recent, wait = _stagel_logical_window(state, moment)
        if probe is not None:
            wait = max(wait, _stagel_physical_wait(state.get("actual_sends", []), moment))
            return max(wait, probe())
        if wait == 0.0:
            state["sends"] = [*recent, moment]
            _stagel_atomic_write(os.fspath(state_path), state)
        return wait


async def _stagel_authority_retry(
    state_path,
    pending_run_id: str | None,
    checkpoint: Callable[[float], Awaitable[None]],
) -> float:
    """Wait for the Stage L authority itself, in real time; return the seconds spent.

    The authority is an OS lock and a durable journal shared with other processes, so this
    wait always suspends on the event loop's real clock. A virtual or instant pacing
    sleeper must never stand in for it: a coroutine of this process may own the flock and
    can only release it once this task yields. While an observed response is pending, the
    flock is left free for its publisher, which settles the receipt under it; polling the
    flock would compete with that publisher without being able to admit anything. A stop
    latched meanwhile ends that hold, so the caller's next attempt refuses it under the flock.
    ``checkpoint(0.0)`` after each step adds no wait; it lets the caller's own sleeper
    apply its deadline (a guarded write's capacity guard) exactly as before.
    """
    started = time.monotonic()
    await asyncio.sleep(_STAGEL_LOCK_RETRY)
    await checkpoint(0.0)
    if pending_run_id is not None:
        while _stagel_pending_response(state_path, pending_run_id, until_stop=True):
            await asyncio.sleep(_STAGEL_LOCK_RETRY)
            await checkpoint(0.0)
    return time.monotonic() - started


async def acquire_stagel_send_slot(
    state_path: str | os.PathLike[str],
    *,
    _clock: Callable[[], float] = time.monotonic,
    _sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    probe: Callable[[], float] | None = None,
    counted: bool = True,
) -> float | None:
    """Wait outside the SDK semaphore; a probe holds neither budget.

    ``_sleep`` paces budget windows only. Authority retries (busy flock, pending response)
    always wait in real time (``_stagel_authority_retry``).
    """
    waited = 0.0
    while True:
        wait = _try_stagel_send_slot(state_path, _clock=_clock, probe=probe, counted=counted)
        if wait == 0.0:
            return waited if probe is not None else None
        if isinstance(wait, _StageLAuthorityRetry):
            waited += await _stagel_authority_retry(state_path, wait.pending_run_id, _sleep)
            continue
        await _sleep(wait)
        waited += wait


#: Gateway statuses after which a sent write may or may not have been applied. 408 is the
#: Fabric connector terminating a proxied request that it had already forwarded (the Site
#: Manager ``/v1/connector/consoles/{id}/*path`` routes document 408 for a request that
#: does not finish within the connector's per-request limit): the console may have applied
#: the change, so a 408 on a write is outcome unknown, like a gateway status.
UNKNOWN_OUTCOME_STATUSES = frozenset({408, 502, 503, 504})


def _definite_mutation_response(status: int) -> bool:
    return status != 202 and status not in UNKNOWN_OUTCOME_STATUSES
