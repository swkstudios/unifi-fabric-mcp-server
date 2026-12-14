from __future__ import annotations

import json
from contextvars import ContextVar
from typing import Any

from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools.base import ToolResult

PROTECT_PATCH_META = "unifi/protectPatch"
PROTECT_READ_META = "unifi/protectRead"
_PROTECT_READ_TOOLS = frozenset(
    {"get_sensor", "get_camera", "get_sensor_private", "get_camera_private", "fabric_connector_get"}
)
_read_provenance: ContextVar[dict[str, str] | None] = ContextVar(
    "protect_read_provenance", default=None
)
PROTECT_PATCH_TOOLS = frozenset({"update_protect_user", "update_protect_user_group"})
_provenance: ContextVar[dict[str, Any] | None] = ContextVar(
    "protect_patch_provenance", default=None
)


def record_protect_patch(
    result: dict[str, Any],
    path: str,
    *,
    outcome: str,
    before: dict[str, Any] | None = None,
    guard: str | None = None,
) -> None:
    receipt = _provenance.get()
    if receipt is None:
        return
    receipt.update(path=path, outcome=outcome)
    if guard is not None:
        receipt["guard"] = guard
    if outcome == "sent":
        # with_context appends its collision bucket. Identity distinguishes it from
        # upstream buckets; JSON equality distinguishes booleans from numbers.
        last = next(reversed(result))
        bucket = result[last]
        if result["_before"] is before:
            receipt["before"] = ["_before"]
        elif isinstance(bucket, dict) and bucket.get("_before") is before:
            receipt["before"] = [last, "_before"]
        elif json.dumps(result["_before"], sort_keys=True) == json.dumps(before, sort_keys=True):
            receipt["before"] = ["_before"]


def record_protect_read(path: str) -> None:
    receipt = _read_provenance.get()
    if receipt is not None:
        receipt["path"] = path


class ProtectPatchProvenanceMiddleware(Middleware):
    async def on_call_tool(
        self, context: MiddlewareContext[Any], call_next: CallNext[Any, Any]
    ) -> Any:
        if context.message.name in _PROTECT_READ_TOOLS:
            read_receipt: dict[str, str] = {}
            read_token = _read_provenance.set(read_receipt)
            try:
                result = await call_next(context)
            finally:
                _read_provenance.reset(read_token)
            if read_receipt and isinstance(result, ToolResult) and not result.is_error:
                return self._with_receipt(result, PROTECT_READ_META, read_receipt)
            return result
        if context.message.name not in PROTECT_PATCH_TOOLS:
            return await call_next(context)
        receipt: dict[str, Any] = {}
        token = _provenance.set(receipt)
        try:
            result = await call_next(context)
        finally:
            _provenance.reset(token)
        if (
            not receipt
            or not isinstance(result, ToolResult)
            or (result.is_error and receipt.get("outcome") != "refused")
        ):
            return result
        return self._with_receipt(result, PROTECT_PATCH_META, receipt)

    @staticmethod
    def _with_receipt(result: ToolResult, key: str, receipt: dict[str, Any]) -> ToolResult:
        return ToolResult(
            content=result.content,
            structured_content=result.structured_content,
            is_error=result.is_error,
            meta={**(result.meta or {}), key: receipt},
        )
