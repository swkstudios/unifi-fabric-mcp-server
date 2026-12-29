"""Optional hooks into the live-test harness of a source checkout.

The package ships no harness code. Only an acceptance-run variable (``UNIFI_STAGEL_SEND_STATE``
or ``UNIFI_B15_OBSERVE_HANDOFF=1``) loads ``tools/harness`` from the checkout this module runs
in, on first use; an installed package has none, so a send under such a variable is refused.
"""

from __future__ import annotations

import importlib
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final

STAGEL_SEND_STATE_ENV: Final = "UNIFI_STAGEL_SEND_STATE"
B15_OBSERVE_ENV: Final = "UNIFI_B15_OBSERVE_HANDOFF"
_CHECKOUT = Path(__file__).resolve().parents[2]


class HarnessUnavailableError(ValueError):
    """An acceptance-run variable is set where the harness it needs is absent."""


def _load(name: str, setting: str, load: Callable[[], Any]) -> Any:
    module = f"tools.harness.{name}"
    if module in sys.modules:
        return sys.modules[module]
    unavailable = (
        f"{setting} needs the live-test harness of a source checkout (tools/harness), which an "
        f"installed package does not contain. Unset {setting} or run the server from a checkout."
    )
    if not (_CHECKOUT / "tools" / "harness" / f"{name}.py").is_file():
        raise HarnessUnavailableError(unavailable)
    if str(_CHECKOUT) not in sys.path:
        sys.path.append(str(_CHECKOUT))
    try:
        return load()
    except ImportError as exc:
        raise HarnessUnavailableError(unavailable) from exc


def send_state_path() -> str | None:
    """The Stage L send-state file this process sends under, or None outside Stage L."""
    return os.environ.get(STAGEL_SEND_STATE_ENV)


def stagel() -> Any:
    """The Stage L send authority. Call it only while :func:`send_state_path` is set."""
    return _load(
        "_stagel",
        STAGEL_SEND_STATE_ENV,
        lambda: importlib.import_module("tools.harness._stagel"),
    )


def observing_handoff() -> bool:
    """Whether the opt-in transport handoff observer is on."""
    return os.environ.get(B15_OBSERVE_ENV) == "1"


def handoff_observer() -> Any:
    """The transport handoff observer. Call it only while :func:`observing_handoff`."""
    return _load(
        "_b15_handoff",
        B15_OBSERVE_ENV,
        lambda: importlib.import_module("tools.harness._b15_handoff"),
    )


def note_policy_audit_loss() -> None:
    """Tell an active observer that a policy record was lost; never raises for its absence."""
    if observing_handoff():
        try:
            handoff_observer().note_policy_audit_loss()
        except HarnessUnavailableError:
            pass  # no observer, so no evidence stream to mark incomplete
