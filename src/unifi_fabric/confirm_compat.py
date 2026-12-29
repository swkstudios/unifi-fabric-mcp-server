"""The one place the top-level ``confirm`` argument is read: no tool declares it.

:class:`ConfirmIgnoredMiddleware` strips ``confirm`` from every call, a discovery dispatcher
and the tool it names alike, before argument validation. The effective write policy of the
call then decides what it meant (:func:`gate`, called by the request-policy middleware):

* ``allow``: ``confirm=true`` is ignored (v0.6 clients send it); ``confirm=false`` is
  refused, because a caller sending it expects no change and the write would run.
* ``confirm``: without ``confirm=true`` the write runs as the dry-run preview, nothing is
  sent upstream, and the result carries :data:`CONFIRMATION_KEY`. With it, the write runs.
* ``dry-run`` and ``deny``: ``confirm`` changes nothing.

The server keeps no state between the two calls: it cannot prove that an operator saw the
preview, only that the caller said so.
"""

from __future__ import annotations

from collections.abc import Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any

from fastmcp.exceptions import ToolError
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools.base import ToolResult
from mcp.types import TextContent

from .policy import strictest

#: The additive result key (and the audit ``reason``) of a write that awaits confirmation.
CONFIRMATION_KEY = "_confirmation"
CONFIRM_PREVIEW = "confirm_preview"
CONFIRMATION = {
    "status": "confirmation_required",
    "message": (
        "Nothing was changed: this is a preview of the write. Show the operator what would "
        "change. Only after they approve, repeat the same call with confirm=true to run it."
    ),
}
CONFIRM_FALSE_REFUSED = (
    "confirm=false refused: the write policy is allow, so this write would have run (any "
    "confirm but true counts as false). No "
    "request was sent. Omit confirm to run the write. For a preview first, the operator sets "
    "UNIFI_WRITE_POLICY=confirm (runs once repeated with confirm=true) or "
    "UNIFI_WRITE_POLICY=dry-run (never runs)."
)
#: The schema property a write tool lists while a call of it can await confirmation.
CONFIRM_PROPERTY = {
    "type": "boolean",
    "description": "Omit first. If the result asks for confirmation, repeat the call with true "
    "once the operator approved the preview.",
}


@dataclass
class _Call:
    confirm: bool | None
    #: The strictest write mode applied to a write of this call.
    mode: str = "allow"


_CALL: ContextVar[_Call | None] = ContextVar("unifi_confirm_call", default=None)


def previews(mode: str, *, note: bool = True) -> bool:
    """Whether a write under ``mode`` is previewed instead of sent: always under
    ``dry-run``, and under ``confirm`` until the call is confirmed. ``note`` records the
    mode on the call; a mere question about the policy passes False."""
    call = _CALL.get()
    if note and call is not None:
        call.mode = strictest(call.mode, mode)
    return mode == "dry-run" or (mode == "confirm" and not (call and call.confirm))


def confirmed() -> bool:
    """True when this call was sent with ``confirm=true``."""
    call = _CALL.get()
    return call is not None and call.confirm is True


def awaiting() -> bool:
    """True when a write of this call was previewed only for want of ``confirm=true``."""
    call = _CALL.get()
    return call is not None and call.mode == "confirm" and not call.confirm


def preview_reason(*, dry_run: bool = False) -> str | None:
    """The audit ``reason`` of a previewed write; ``dry_run`` is the tool's own argument,
    a preview the caller asked for, which awaits nothing."""
    return CONFIRM_PREVIEW if awaiting() and not dry_run else None


def gate(mode: str) -> bool:
    """Apply ``confirm`` to a write tool call: refuse a false one under ``allow``, leave a
    ``deny`` to the guard that refuses it with its own reason, else :func:`previews`."""
    if mode == "deny":
        return False
    call = _CALL.get()
    if mode == "allow" and call is not None and call.confirm is False:
        raise ToolError(CONFIRM_FALSE_REFUSED)
    return previews(mode)


def advertise(tool: Any) -> Any:
    """A copy of ``tool`` whose input schema lists the optional ``confirm``."""
    schema = dict(tool.parameters)
    schema["properties"] = {**schema.get("properties", {}), "confirm": CONFIRM_PROPERTY}
    return tool.model_copy(update={"parameters": schema})


def _parse(arguments: Mapping[str, Any]) -> bool | None:
    """None when absent or null, True for ``true`` (or its string), else False: anything
    looser is not a confirmation."""
    value = arguments.get("confirm")
    if value is None:
        return None
    return value is True or (isinstance(value, str) and value.lower() == "true")


def _with_notice(result: Any) -> Any:
    """``result`` with the confirmation notice, structured and as a last text block."""
    if not isinstance(result, ToolResult) or result.is_error:
        return result
    structured = result.structured_content
    if structured is not None:
        structured = {**structured, CONFIRMATION_KEY: CONFIRMATION}
    notice = TextContent(type="text", text=CONFIRMATION["message"])
    return result.model_copy(
        update={"content": [*result.content, notice], "structured_content": structured}
    )


class ConfirmIgnoredMiddleware(Middleware):
    """Strip ``confirm`` before argument validation and mark a preview that awaits it."""

    async def on_call_tool(
        self, context: MiddlewareContext[Any], call_next: CallNext[Any, Any]
    ) -> Any:
        arguments = getattr(context.message, "arguments", None)
        given = None
        if isinstance(arguments, dict) and "confirm" in arguments:
            given = _parse(arguments)
            message = context.message.model_copy(
                update={
                    "arguments": {
                        key: value for key, value in arguments.items() if key != "confirm"
                    }
                }
            )
            context = context.copy(message=message)
        # A dispatched call inherits its dispatcher's confirm; a false on either wins.
        outer = _CALL.get()
        if outer is not None and outer.confirm is not None and given is not False:
            given = outer.confirm
        token = _CALL.set(_Call(given))
        try:
            result = await call_next(context)
            return _with_notice(result) if awaiting() else result
        finally:
            _CALL.reset(token)
