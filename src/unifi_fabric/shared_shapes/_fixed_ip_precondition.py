"""Exact Classic reservation identity and address admission evidence."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field

from ..macs import record_mac

FIXED_IP_LAN_PURPOSES = frozenset({"corporate", "guest", "vlan-only"})


def validate_fixed_ip_lan(addr: ipaddress.IPv4Address, network: dict) -> None:
    if network.get("purpose") not in FIXED_IP_LAN_PURPOSES:
        raise ValueError("reserved address network is not a verified LAN")
    subnet = ipaddress.IPv4Network(network["ip_subnet"], strict=False)
    gateway = ipaddress.IPv4Interface(network["ip_subnet"]).ip
    if addr not in subnet or addr in {
        subnet.network_address,
        subnet.broadcast_address,
        gateway,
    }:
        raise ValueError("reserved address must be a usable non-gateway address")
    if network.get("dhcpd_enabled") is True:
        start = ipaddress.IPv4Address(network["dhcpd_start"])
        stop = ipaddress.IPv4Address(network["dhcpd_stop"])
        if start > stop or start not in subnet or stop not in subnet:
            raise ValueError("DHCP pool bounds are unproven")
        if start <= addr <= stop:
            raise ValueError("reserved address must be outside the DHCP pool")
    elif network.get("dhcpd_enabled") is not False:
        raise ValueError("DHCP pool bounds are unproven")


_CLIENT_ADDRESSES = ("ip", "fixed_ip", "ipAddress", "ipv4Address")
FIXED_IP_SCANS = {
    "list_users": _CLIENT_ADDRESSES,
    "list_clients": _CLIENT_ADDRESSES,
    "list_known_clients": ("last_ip", *_CLIENT_ADDRESSES),
}


def require_free_fixed_ip(address, rows, source, *, user_id=None, mac=None):
    target_mac = record_mac(mac) if mac is not None else None
    for row in rows:
        row_id = row.get("_id")
        row_mac = record_mac(row.get("mac")) or record_mac(row.get("macAddress"))
        if (
            user_id is not None
            and target_mac is not None
            and (row_id == user_id or row_mac == target_mac)
        ):
            continue
        for key in FIXED_IP_SCANS[source]:
            value = row.get(key)
            if value is None or value == "":
                continue
            try:
                observed = ipaddress.ip_address(value) if isinstance(value, str) else None
            except ValueError:
                observed = None
            if observed is None:
                raise ValueError("client conflict scan returned an invalid address field")
            if str(observed) == address:
                raise ValueError("reserved address conflicts with an existing client")


def fixed_ip_network_digest(network: dict[str, Any]) -> str:
    fields = ("purpose", "ip_subnet", "dhcpd_enabled", "dhcpd_start", "dhcpd_stop")
    return hashlib.sha256(
        json.dumps([network.get(field) for field in fields], allow_nan=False).encode()
    ).hexdigest()


def _same_optional_text(record: Any, requested: str | None) -> bool:
    if requested in (None, ""):
        return record is None or record == ""
    return record == requested


class ClassicClientOwnership(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    console_id: Annotated[
        str, Field(min_length=1, description="Canonical console ID returned by the Classic list.")
    ]
    site_slug: Annotated[
        str, Field(min_length=1, description="Classic site slug returned by the Classic list.")
    ]
    user_id: Annotated[
        str, Field(min_length=1, description="Classic user _id from the admitted record.")
    ]
    mac: Annotated[
        str,
        Field(pattern=r"^[0-9a-f]{12}$", description="Lowercase client MAC without separators."),
    ]
    name: Annotated[
        str | None,
        Field(
            description=(
                "Exact name from the admitted Classic record; omit or use empty when absent."
            )
        ),
    ] = None
    note: Annotated[
        str | None,
        Field(
            description=(
                "Exact note from the admitted Classic record; omit or use empty when absent."
            )
        ),
    ] = None

    def select(self, rows: list[dict[str, Any]], *, allow_absent: bool = False) -> dict | None:
        matches = [
            row
            for row in rows
            if row.get("_id") == self.user_id or record_mac(row.get("mac")) == self.mac
        ]
        if not matches and allow_absent:
            return None
        if (
            len(matches) != 1
            or matches[0].get("_id") != self.user_id
            or record_mac(matches[0].get("mac")) != self.mac
            or not _same_optional_text(matches[0].get("name"), self.name)
            or not _same_optional_text(matches[0].get("note"), self.note)
        ):
            raise ValueError("Classic client ownership is unproven")
        return matches[0]


class FixedIPPrecondition(ClassicClientOwnership):
    site_id: Annotated[
        str, Field(min_length=1, description="Network Integration site UUID for the Classic site.")
    ]
    network_id: Annotated[
        str, Field(min_length=1, description="Classic LAN _id from the admitted network.")
    ]
    fixed_ip: Annotated[
        str, Field(min_length=1, description="IPv4 address reserved on the admitted network.")
    ]
    network_digest: Annotated[
        str,
        Field(
            pattern=r"^[0-9a-f]{64}$",
            description=(
                "SHA-256 of the JSON array [purpose, ip_subnet, dhcpd_enabled, dhcpd_start, "
                "dhcpd_stop], using Python json.dumps defaults (separators ', ' and ': ', "
                "ensure_ascii=True); missing fields are null."
            ),
        ),
    ]
