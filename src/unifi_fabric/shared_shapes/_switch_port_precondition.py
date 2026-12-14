"""Optional state preconditions shared by switch-port mutations."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field

from ..macs import is_mac, normalize_mac, record_mac
from ._collection_completeness import complete_classic_rows

REFUSAL = "Switch port precondition failed before send"
_JSON = dict[str, Any]
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def ordered_digest(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
    ).hexdigest()


def require_complete_switch_read(response: Any) -> None:
    try:
        complete_classic_rows(response)
    except ValueError as error:
        raise ValueError(REFUSAL + ": incomplete switch read") from error


def port_is_down(record: _JSON, port: int) -> bool:
    table = record.get("port_table")
    if not isinstance(table, list) or not all(isinstance(row, dict) for row in table):
        return False
    matches = [row for row in table if type(row.get("port_idx")) is int and row["port_idx"] == port]
    return len(matches) == 1 and matches[0].get("up") is False


class SwitchPortPrecondition(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    console_id: Annotated[
        str, Field(min_length=1, description="Canonical console ID from the switch read.")
    ]
    site_slug: Annotated[
        str, Field(min_length=1, description="Classic site slug from the switch read.")
    ]
    switch_id: Annotated[
        str, Field(min_length=1, description="Classic switch _id from the switch read.")
    ]
    mac: Annotated[
        str,
        Field(pattern=r"^[0-9a-f]{12}$", description="Lowercase switch MAC without separators."),
    ]
    port_idx: Annotated[int, Field(gt=0, description="One-based physical switch port.")]

    def require_scope(self, host_id: str, site_slug: str) -> None:
        if (host_id, site_slug) != (self.console_id, self.site_slug):
            raise ValueError(REFUSAL + ": console or site changed")

    def require_selector(self, device: str) -> None:
        if not is_mac(device) or normalize_mac(device) != self.mac:
            raise ValueError(REFUSAL + ": device selector does not identify the admitted MAC")

    def select_record(self, records: list[_JSON], *, down: bool) -> _JSON:
        matches = [
            row
            for row in records
            if row.get("_id") == self.switch_id or record_mac(row.get("mac")) == self.mac
        ]
        if len(matches) != 1:
            raise ValueError(REFUSAL + ": switch identity is ambiguous or missing")
        self.require_record(matches[0], down=down)
        return matches[0]

    def require_record(self, record: _JSON, *, down: bool) -> None:
        if record.get("_id") != self.switch_id or record_mac(record.get("mac")) != self.mac:
            raise ValueError(REFUSAL + ": switch identity changed")
        if down and not port_is_down(record, self.port_idx):
            raise ValueError(REFUSAL + ": port is missing, occupied or its state is unproven")


class OverridePortPrecondition(SwitchPortPrecondition):
    before_digest: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")] | None = Field(
        default=None,
        description="Ordered JSON SHA-256 of the prior port overrides.",
    )
    probe_name: str | None = Field(
        default=None, description="Exact name of the override to remove."
    )

    def require_request(self, updates: dict[int, _JSON], removed: list[int]) -> None:
        port = self.port_idx
        if self.before_digest is not None and self.probe_name is None:
            if (
                not removed
                and set(updates) == {port}
                and set(updates[port]) == {"name"}
                and isinstance(updates[port]["name"], str)
            ):
                return
        elif self.before_digest is None and self.probe_name is not None:
            if not updates and removed == [port]:
                return
        raise ValueError(REFUSAL + ": request differs from the admitted port operation")

    @staticmethod
    def is_probe_row(row: _JSON, port: int, name: str | None) -> bool:
        """The submitted name-only override, bare or with the controller's defaults.

        Network 11.1.65 stores a new override with ``forward: "all"`` and the port's
        ``native_networkconf_id`` added. Any other key or value is a different entry.
        """
        extra = {key: value for key, value in row.items() if key not in ("port_idx", "name")}
        return (
            type(row.get("port_idx")) is int
            and row["port_idx"] == port
            and isinstance(name, str)
            and row.get("name") == name
            and (
                not extra
                or set(extra) == {"forward", "native_networkconf_id"}
                and extra["forward"] == "all"
                and isinstance(network := extra["native_networkconf_id"], str)
                and _UUID.fullmatch(network) is not None
            )
        )

    def require_overrides(self, rows: list[_JSON]) -> None:
        target = [row for row in rows if row["port_idx"] == self.port_idx]
        if self.before_digest is not None:
            if not target and ordered_digest(rows) == self.before_digest:
                return
        elif len(target) == 1 and self.is_probe_row(target[0], self.port_idx, self.probe_name):
            return
        raise ValueError(REFUSAL + ": port override state changed")
