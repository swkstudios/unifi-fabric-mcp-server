"""Dispositions of a guarded console write: the refusals and signals the send path raises,
and which upstream statuses leave a write's outcome unknown."""

from __future__ import annotations

#: Gateway statuses after which a sent write may or may not have been applied. 408 is the
#: Fabric connector terminating a proxied request that it had already forwarded (the Site
#: Manager ``/v1/connector/consoles/{id}/*path`` routes document 408 for a request that
#: does not finish within the connector's per-request limit): the console may have applied
#: the change, so a 408 on a write is outcome unknown, like a gateway status.
UNKNOWN_OUTCOME_STATUSES = frozenset({408, 502, 503, 504})


def _definite_mutation_response(status: int) -> bool:
    return status != 202 and status not in UNKNOWN_OUTCOME_STATUSES


class WriteNotSentError(ValueError):
    """A guarded write was refused before handing off any request bytes."""

    def __init__(self, message: str, *, reason: str = "authority") -> None:
        super().__init__(message)
        self.reason = reason


class _WriteEvidenceChanged(Exception):
    """The guarded write must repeat its validation before it can be sent."""


class _MutationPending(Exception):
    """An overlapping mutation can still change the evidence."""


class _SendAdmissionChanged(Exception):
    """Capacity changed before handoff. Release the slot before waiting again.

    ``authority_retry`` marks a busy or response-pending Stage L authority. Its wait is
    real time spent on an OS lock held by another sender, never a pacing-clock wait.
    """

    def __init__(self, message: str, *, wait: float, authority_retry: bool = False) -> None:
        super().__init__(message)
        self.wait = wait
        self.authority_retry = authority_retry


class _SendStoppedError(RuntimeError):
    """The shared send authority latched a stop. Raised only by its Stage L subclass."""


def _require_mutation_reconciliation(unreconciled: bool) -> None:
    if unreconciled:
        raise WriteNotSentError(
            "Earlier console mutation requires reconciliation; no request sent. Confirm on the "
            "console that it finished or cannot still apply, stop every participant of this "
            "Stage L run, then start a new run with UNIFI_STAGEL_SEND_STATE naming a freshly "
            "provisioned state file.",
            reason="mutation-unreconciled",
        )
