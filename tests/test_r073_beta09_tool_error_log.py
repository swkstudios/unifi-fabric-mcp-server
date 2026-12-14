"""No upstream error body reaches a log line, whichever logger writes it.

docs/CONFIGURATION.md (``UNIFI_LOG_LEVEL``): request and response bodies are never
logged. A failed upstream call is reported to the caller with its complete body. FastMCP
logs a failed tool call or resource read on its own logger, which does not propagate to
the root logger, and attaches the traceback when the error is not an HTTP status error:
the last line of a traceback is the exception text, and for the tools that gather several
upstream answers that text holds the body. These tests capture the root logger and the
``fastmcp`` logger tree at DEBUG and look for a sentinel body in every record.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import pytest
from fastmcp import Client, FastMCP
from fastmcp.exceptions import ToolError

from tests import test_cross_tool_invariants as cti
from tests import upstream_harness as uh
from tests._tool_classes import class_axis
from unifi_fabric import server

BODY_SENTINEL = "upstream-error-body-sentinel-p09-51c2"
ERROR_BODY = json.dumps({"code": "server_error", "message": BODY_SENTINEL})

#: The tool and failing-mode pairs whose error text is not an HTTP status error and holds
#: the upstream body: the ones a traceback in the log exposed.
BODY_IN_A_TRACEBACK = (
    ("adopt_protect_device", "tool-requests"),
    ("clear_sensor_tamper", "every-request"),
    ("compare_site_performance", "every-request"),
    ("compare_site_performance", "tool-requests"),
    ("list_all_clients", "tool-requests"),
    ("reboot_protect_device", "every-request"),
    ("search_across_sites", "tool-requests"),
    ("unadopt_protect_device", "every-request"),
)


class _Capture(logging.Handler):
    """Every record as a handler prints it: the message, then any exception text."""

    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.lines: list[str] = []
        self.setFormatter(logging.Formatter("%(levelname)s %(name)s %(message)s"))

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(self.format(record))


@pytest.fixture
def every_log():
    """The root logger and the ``fastmcp`` tree (which does not propagate), at DEBUG."""
    handler = _Capture()
    loggers = [logging.getLogger(), logging.getLogger("fastmcp")]
    levels = [logger.level for logger in loggers]
    for logger in loggers:
        logger.addHandler(handler)
        logger.setLevel(logging.DEBUG)
    try:
        yield handler
    finally:
        for logger, level in zip(loggers, levels, strict=True):
            logger.removeHandler(handler)
            logger.setLevel(level)


def _error_upstream(every_request: bool) -> uh.FakeUpstream:
    return uh.FakeUpstream(
        mode="error", error_status=500, error_body=ERROR_BODY, error_resolution=every_request
    )


async def _drive(monkeypatch: pytest.MonkeyPatch, name: str, failing: str) -> str:
    """The tool's result or error text, as the caller receives it."""
    try:
        res = await cti._call(monkeypatch, name, _error_upstream(failing == "every-request"))
    except ToolError as exc:
        return str(exc)
    return json.dumps(uh.result_payload(res), default=str)


@class_axis(
    "name", lambda: sorted(cti._lz_TOOLS()), failing=lambda: ["every-request", "tool-requests"]
)
async def test_no_tool_logs_an_upstream_error_body(monkeypatch, every_log, name, failing):
    every_log.lines.clear()  # the handler is shared by every tool of a batch
    await _drive(monkeypatch, name, failing)
    leaked = [line for line in every_log.lines if BODY_SENTINEL in line]
    assert leaked == [], f"{name} [{failing}]: upstream error body logged: {leaked[:1]}"


@pytest.mark.parametrize(("name", "failing"), BODY_IN_A_TRACEBACK)
async def test_the_caller_keeps_the_body_and_the_log_keeps_where_it_failed(
    monkeypatch, every_log, name, failing
):
    """The pass-through rule holds (the caller gets the complete body) and the log still
    says which call failed, with what kind of error and where, without the error text."""
    text = await _drive(monkeypatch, name, failing)
    assert BODY_SENTINEL in text, f"{name} [{failing}]: the caller lost the upstream body"
    assert [line for line in every_log.lines if BODY_SENTINEL in line] == []
    records = [line for line in every_log.lines if f"Error calling tool '{name}'" in line]
    assert len(records) == 1, records
    assert "exception text withheld" in records[0]
    assert "Error" in records[0].split("exception text withheld", 1)[1]  # an exception type
    assert ".py:" in records[0]  # a frame: file and line


async def test_a_chained_error_logs_types_and_frames_but_no_text(every_log) -> None:
    """Every exception of a chain is named by type and frame; none of their texts is."""
    app = server.FabricMCP("p09-tool-error-log")

    @app.tool
    def gather() -> dict[str, Any]:
        """Fail the way a multi-request tool does."""
        try:
            raise ValueError(f"HTTP 500 from GET /v1/hosts: {ERROR_BODY}")
        except ValueError as exc:
            raise RuntimeError(f"No key could serve this request (alpha: {exc})") from exc

    async with Client(app) as client:
        with pytest.raises(ToolError) as caught:
            await client.call_tool("gather", {})
    assert BODY_SENTINEL in str(caught.value)
    assert [line for line in every_log.lines if BODY_SENTINEL in line] == []
    (record,) = [line for line in every_log.lines if "Error calling tool 'gather'" in line]
    assert "RuntimeError" in record and "ValueError" in record
    assert "in gather" in record
    assert "No key could serve" not in record


async def test_the_filter_sits_on_the_logger_fastmcp_writes_tool_errors_to() -> None:
    import fastmcp.server.server as fastmcp_server

    installed = [
        f for f in fastmcp_server.logger.filters if isinstance(f, server.ErrorTextLogFilter)
    ]
    assert len(installed) == 1


def test_records_without_exception_info_pass_unchanged() -> None:
    record = logging.LogRecord(
        "fastmcp.server.server", logging.ERROR, __file__, 1, "x %s", ("y",), None
    )
    assert server.ErrorTextLogFilter().filter(record) is True
    assert record.getMessage() == "x y"
    assert record.exc_info is None and record.exc_text is None


async def test_a_plain_fastmcp_app_shows_the_defect_the_filter_closes(every_log) -> None:
    """The control: with the filter taken off, the same failure logs the body. This is
    what makes the tests above meaningful rather than vacuous."""
    import fastmcp.server.server as fastmcp_server

    app = FastMCP("p09-control")

    @app.tool
    def gather() -> dict[str, Any]:
        """Fail with the body in the error text."""
        raise RuntimeError(f"upstream said: {ERROR_BODY}")

    removed = [f for f in fastmcp_server.logger.filters if isinstance(f, server.ErrorTextLogFilter)]
    for item in removed:
        fastmcp_server.logger.removeFilter(item)
    try:
        async with Client(app) as client:
            with pytest.raises(ToolError):
                await client.call_tool("gather", {})
    finally:
        for item in removed:
            fastmcp_server.logger.addFilter(item)
    assert [line for line in every_log.lines if BODY_SENTINEL in line] != []
