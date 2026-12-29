"""Typed device configuration (AP radios, outdoor mode, management IP, LED) via Classic REST.

There is no pinned Integration write schema for radio_table. Capabilities come from
stat/device, not a guessed model list. Never PUT a partial radio_table: controllers
can reorder its radios and reprovision the AP when presented with partial tables.
"""

from __future__ import annotations

import re
from copy import deepcopy
from dataclasses import dataclass
from typing import Any

from ...client import (
    UniFiClient,
    UniFiConnectionError,
    object_records,
    upstream_error_text,
    upstream_error_value,
    validate_id,
    validate_selector,
)
from ...config import APIKeyConfig
from ...macs import colon_mac, is_mac
from ...read_only import ReadOnlyModeError, guard_action, mark_write_denied
from ...registry import Registry
from ...shared_shapes._classic_objects import classic_rest, resolve_site_slug
from ...shared_shapes._keys import with_context
from ...shared_shapes._results import leaf_equal
from ...shared_shapes._rmw_guard import RmwGuard
from ...shared_shapes._switch_port_precondition import REFUSAL
from ...switches import connector_writes_enabled
from ..connector.connector import CONNECTOR_WRITE_ENV, connector_write_refusal
from ..statistics.statistics import _classic_stat, _select_one_record, _stat_records
from ._device_config import require_classic_success, update_device_config
from .schemas import (  # the family's shapes (family-owned layout)
    DeviceNetworkConfig,
    RadioChanges,
)


def _radio_rows(record: dict[str, Any], field: str) -> list[dict[str, Any]]:
    if field not in record:
        ident = record.get("_id") or record.get("mac") or "unknown"
        raise UniFiConnectionError(
            f"Unexpected /stat/device: missing {field} in device {upstream_error_text(ident)}"
        )
    return object_records(record[field], f"/stat/device {field}")


def _ambiguous(band: Any) -> ValueError:
    return ValueError(
        f"Ambiguous radio band {upstream_error_text(band)}: several radios share the band "
        "and their interface names do not tell them apart"
    )


def _radios_by_band(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Each radio under its band, or under its interface name when radios share a band."""
    bands = [row.get("radio") for row in rows]
    radios: dict[str, dict[str, Any]] = {}
    for band, row in zip(bands, rows, strict=True):
        if not isinstance(band, str):
            raise UniFiConnectionError("Unexpected /stat/device radio row without a radio band")
        key = band if bands.count(band) == 1 else row.get("name")
        if not isinstance(key, str) or not key or key in radios:
            raise _ambiguous(band)
        radios[key] = row
    return radios


def _stats_by_key(
    radios: dict[str, dict[str, Any]], stats: list[dict[str, Any]]
) -> dict[str, list[dict[str, Any]]]:
    """The radio_table_stats rows of each radio: by interface name, else by an unshared band."""
    names = [row.get("name") for row in radios.values()]
    joined: dict[str, list[dict[str, Any]]] = {key: [] for key in radios}
    for stat in stats:
        name, band = stat.get("name"), stat.get("radio")
        if name and names.count(name) == 1:
            joined[list(radios)[names.index(name)]].append(stat)
        elif isinstance(band, str) and band in joined:
            joined[band].append(stat)
        elif any(row["radio"] == band for row in radios.values()):
            raise _ambiguous(band)
    return joined


async def _read_device(
    client: UniFiClient,
    host_id: str,
    site_slug: str,
    device: str,
    key: APIKeyConfig | None,
    exact: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    # MAC addresses are validated and canonicalised before interpolation. Classic ids
    # are resolved in the collection, never used as an Integration id or a GET rest id.
    if is_mac(device):
        path = _classic_stat(host_id, site_slug, f"/device/{colon_mac(device)}")
    else:
        path = _classic_stat(host_id, site_slug, "/device")
    response = await client.get(path, key=key)
    require_classic_success(response, path)
    records = _stat_records(response, "/stat/device")
    if exact and len(records) != 1:
        raise ValueError(REFUSAL + ": item read is ambiguous or missing")
    try:
        record = _select_one_record(records, device, "device", "/stat/device")
    except ValueError:
        if exact or not is_mac(device):
            raise
        # The item route can answer [] for an unknown MAC. List the complete set of
        # choices using the same selector rules as get_device_port_state.
        choices = await client.get(_classic_stat(host_id, site_slug, "/device"), key=key)
        require_classic_success(choices, "/stat/device")
        return choices, _select_one_record(
            _stat_records(choices, "/stat/device"), device, "device", "/stat/device"
        )
    return response, record


def _channel_valid(band: str, channel: int) -> bool:
    if band == "ng":
        return 1 <= channel <= 14
    if band == "na":
        return channel in {
            *range(32, 65, 4),
            *range(100, 145, 4),
            34,
            38,
            42,
            46,
            *range(149, 178, 4),
        }
    if band == "6e":
        return channel == 2 or channel in range(1, 234, 4)
    return False


def _validate_channel(band: str, fields: dict[str, Any]) -> None:
    """Band/channel syntax is intrinsic: validate before any resolution GET."""
    if "channel" in fields:
        channel = fields["channel"]
        if channel != "auto":
            if isinstance(channel, str) and channel.isascii() and channel.isdecimal():
                channel = int(channel)
            if (
                not isinstance(channel, int)
                or isinstance(channel, bool)
                or not _channel_valid(band, channel)
            ):
                valid = [n for n in range(1, 234) if _channel_valid(band, n)]
                raise ValueError(
                    f"Invalid channel {fields['channel']!r} for radio band {band!r}; "
                    f"valid channels: auto or {valid}"
                )
            fields["channel"] = str(channel)


def _validated_changes(band: str, row: dict[str, Any], change: RadioChanges) -> dict[str, Any]:
    fields = change.model_dump(exclude_unset=True)
    _validate_channel(band, fields)
    if "ht" in fields:
        widths = {20, 40}
        if band == "6e" or (
            band == "na" and any(row.get(k) for k in ("is_11ac", "is_11ax", "is_11be"))
        ):
            widths.add(80)
        for width, capability in ((160, "has_ht160"), (240, "has_eht240"), (320, "has_eht320")):
            if row.get(capability) is True:
                widths.add(width)
        # A reported configured width is itself evidence the device supports it.
        if isinstance(row.get("ht"), int):
            widths.add(row["ht"])
        if fields["ht"] not in widths:
            raise ValueError(
                f"Invalid ht {fields['ht']!r} for {band}: "
                f"device radio_table supports {sorted(widths)} MHz"
            )
    if "tx_power" in fields:
        power = fields["tx_power"]
        for capability, too_far in (
            ("min_txpower", lambda bound: power < bound),
            ("max_txpower", lambda bound: power > bound),
        ):
            bound = row.get(capability)
            if isinstance(bound, (int, float)) and not isinstance(bound, bool) and too_far(bound):
                raise ValueError(
                    f"tx_power {power} for {band} is outside the device's "
                    f"{capability}={upstream_error_value(bound)}"
                )
    return fields


def _field_diff(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    return {
        field: {"before": left.get(field), "after": right.get(field)}
        for field in dict.fromkeys([*left, *right])
        if (field in left) != (field in right) or not leaf_equal(left.get(field), right.get(field))
    }


def _diff(before: list[dict[str, Any]], after: list[dict[str, Any]]) -> dict[str, Any]:
    old = _radios_by_band(before)
    new = _radios_by_band(after)
    changed: dict[str, Any] = {}
    for key in dict.fromkeys([*old, *new]):
        fields = _field_diff(old.get(key, {}), new.get(key, {}))
        if fields:
            changed[key] = fields
    return changed


async def _get_device_radios(
    client: UniFiClient, registry: Registry, host: str, site: str, device: str
) -> dict[str, Any]:
    validate_selector(device, "device")
    key, host_id, site_slug = await resolve_site_slug(registry, host, site)
    response = await client.get(_classic_stat(host_id, site_slug, "/device"), key=key)
    require_classic_success(response, "/stat/device")
    record = _select_one_record(
        _stat_records(response, "/stat/device"), device, "device", "/stat/device"
    )
    table = _radio_rows(record, "radio_table")
    stats = _radio_rows(record, "radio_table_stats")
    radios = _radios_by_band(table)
    joined = _stats_by_key(radios, stats)
    # Keep the entire upstream device and envelope; projections are additive only, and a
    # colliding upstream key keeps its value (the projection goes in _wrapperFields).
    return with_context(
        response,
        {
            "_device": record,
            "_radio_table": table,
            "_radio_table_stats": stats,
            "_radios": {
                key: {"radio_table": row, "radio_table_stats": joined[key]}
                for key, row in radios.items()
            },
        },
    )


def _guard_device_write(client: UniFiClient, tool: str) -> None:
    """The operator write switches, checked before any argument or request."""
    try:
        guard_action("PUT")
    except ReadOnlyModeError:
        client.audit_refusal(tool=tool, reason="UNIFI_WRITE_POLICY")
        raise
    if not connector_writes_enabled():
        client.audit_refusal(tool=tool, reason=CONNECTOR_WRITE_ENV)
        raise mark_write_denied(PermissionError(connector_write_refusal(tool)))


@dataclass(frozen=True)
class _WritableDevice:
    """A device resolved for a rest/device write, with the reads that resolved it."""

    client: UniFiClient
    key: APIKeyConfig | None
    host_id: str
    site_slug: str
    mac: str
    classic_id: str
    record: dict[str, Any]
    lookup: Any
    before_response: Any

    @property
    def path(self) -> str:
        return classic_rest(self.host_id, self.site_slug, f"/device/{self.classic_id}")

    async def read_after(self) -> tuple[dict[str, Any], dict[str, Any]]:
        response, record = await _read_device(
            self.client, self.host_id, self.site_slug, self.mac, self.key
        )
        if record.get("_id") != self.classic_id:
            raise UniFiConnectionError(
                "Device identity changed on read-after; read back before retrying"
            )
        return response, record

    def with_reads(self, result: dict[str, Any]) -> dict[str, Any]:
        return with_context(
            result, {"_readBeforeResponse": self.before_response, "_lookupResponse": self.lookup}
        )


async def _writable_device(
    client: UniFiClient,
    registry: Registry,
    host: str,
    site: str,
    device: str,
    guard: RmwGuard | None = None,
    field: str = "",
) -> _WritableDevice:
    key, host_id, site_slug = await resolve_site_slug(registry, host, site)
    lookup = await client.get(_classic_stat(host_id, site_slug, "/device"), key=key)
    require_classic_success(lookup, "/stat/device")
    resolved = _select_one_record(
        _stat_records(lookup, "/stat/device"), device, "device", "/stat/device"
    )
    mac, classic_id = resolved.get("mac"), resolved.get("_id")
    if not isinstance(mac, str) or not is_mac(mac) or not isinstance(classic_id, str):
        raise UniFiConnectionError(
            f"Unexpected /stat/device: a device write needs mac and Classic _id, got "
            f"{upstream_error_text(resolved, client)}"
        )
    # Even when selecting a Classic id, capture the full current record from the MAC
    # item route immediately before constructing the write (rest/device has no GET).
    validate_id(classic_id, "Classic device _id")

    async def read() -> tuple[dict[str, Any], dict[str, Any]]:
        return await _read_device(client, host_id, site_slug, mac, key)

    before_response, record = await (
        read()
        if guard is None
        else guard.read(
            classic_rest(host_id, site_slug, f"/device/{classic_id}"),
            read,
            lambda item: (item[1].get("_id"), item[1].get(field)),
        )
    )
    if record.get("_id") != classic_id:
        raise ValueError(
            f"Device identity changed during resolution; read back before retrying "
            f"({upstream_error_value(classic_id, client)!r} -> "
            f"{upstream_error_text(record.get('_id'), client)})"
        )
    return _WritableDevice(
        client, key, host_id, site_slug, mac, classic_id, record, lookup, before_response
    )


async def _update_device_radio(
    client: UniFiClient,
    registry: Registry,
    host: str,
    site: str,
    device: str,
    radios: dict[str, RadioChanges | dict[str, Any]],
    /,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    _guard_device_write(client, "update_device_radio")
    validate_selector(device, "device")
    if not radios:
        raise ValueError("No fields provided in radios: supply at least one radio field to update")
    parsed = {
        band: values if isinstance(values, RadioChanges) else RadioChanges.model_validate(values)
        for band, values in radios.items()
    }
    for band, change in parsed.items():
        if band not in ("ng", "na", "6e"):
            raise ValueError(f"Unknown radio band {band!r}; valid bands: ng, na, 6e")
        _validate_channel(band, change.model_dump(exclude_unset=True))
    if not any(change.model_fields_set for change in parsed.values()):
        raise ValueError("No fields provided in radios: supply at least one radio field to update")
    async with RmwGuard(client) as guard:
        target = await _writable_device(client, registry, host, site, device, guard, "radio_table")
        before = _radio_rows(target.record, "radio_table")
        bands = _radios_by_band(before)
        desired = deepcopy(before)
        desired_bands = _radios_by_band(desired)
        for band, change in parsed.items():
            sharing = [row.get("name") for row in before if row["radio"] == band]
            if len(sharing) > 1:
                raise ValueError(
                    f"Ambiguous radio band {band}: this device has several radios on it "
                    f"({upstream_error_text(sharing, client)}); change them in the UniFi "
                    "Network application"
                )
            if band not in ("ng", "na", "6e") or band not in bands:
                valid = dict.fromkeys(row["radio"] for row in before if row.get("radio"))
                raise ValueError(
                    f"Unknown radio band {band!r}; valid device bands: "
                    f"{[upstream_error_value(b, client) for b in valid]}"
                )
            desired_bands[band].update(_validated_changes(band, bands[band], change))
        body = {"radio_table": desired}

        async def read_after() -> tuple[dict[str, Any], Any, dict[str, Any]]:
            response, record = await target.read_after()
            return (
                response,
                _radio_rows(record, "radio_table"),
                {"radio_table_stats": _radio_rows(record, "radio_table_stats")},
            )

        result = await update_device_config(
            client,
            target.path,
            before,
            desired,
            body,
            read_after,
            _diff,
            key=target.key,
            dry_run=dry_run,
            **guard.send,
        )
    return target.with_reads(result)


def _outdoor_view(record: dict[str, Any]) -> dict[str, Any]:
    field = "outdoor_mode_override"
    return {field: record[field]} if field in record else {}


async def _set_ap_outdoor_mode(
    client: UniFiClient,
    registry: Registry,
    host: str,
    site: str,
    device: str,
    outdoor_mode_override: str,
    /,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    _guard_device_write(client, "set_ap_outdoor_mode")
    validate_selector(device, "device")
    if not outdoor_mode_override.strip():
        raise ValueError('outdoor_mode_override is blank; pass a controller value such as "off"')
    target = await _writable_device(client, registry, host, site, device)
    body = {"outdoor_mode_override": outdoor_mode_override}

    async def read_after() -> tuple[dict[str, Any], Any, dict[str, Any]]:
        response, record = await target.read_after()
        return response, _outdoor_view(record), {}

    result = await update_device_config(
        client,
        target.path,
        _outdoor_view(target.record),
        dict(body),
        body,
        read_after,
        _field_diff,
        key=target.key,
        dry_run=dry_run,
    )
    return target.with_reads(result)


def _network_config(record: dict[str, Any]) -> dict[str, Any]:
    config = record.get("config_network")
    if not isinstance(config, dict):
        raise UniFiConnectionError(
            f"Unexpected /stat/device: missing config_network object in device "
            f"{upstream_error_text(record.get('_id'))}"
        )
    return config


async def _update_device_ip_settings(
    client: UniFiClient,
    registry: Registry,
    host: str,
    site: str,
    device: str,
    config_network: DeviceNetworkConfig | dict[str, Any],
    /,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    _guard_device_write(client, "update_device_ip_settings")
    validate_selector(device, "device")
    change = (
        config_network
        if isinstance(config_network, DeviceNetworkConfig)
        else DeviceNetworkConfig.model_validate(config_network)
    )
    async with RmwGuard(client) as guard:
        target = await _writable_device(
            client, registry, host, site, device, guard, "config_network"
        )
        before = _network_config(target.record)
        # config_network is replaced whole by the controller: send every stored key.
        desired = {**deepcopy(before), **change.model_dump(exclude_unset=True)}

        async def read_after() -> tuple[dict[str, Any], Any, dict[str, Any]]:
            response, record = await target.read_after()
            return response, _network_config(record), {}

        result = await update_device_config(
            client,
            target.path,
            before,
            desired,
            {"config_network": desired},
            read_after,
            _field_diff,
            key=target.key,
            dry_run=dry_run,
            **guard.send,
        )
    return target.with_reads(result)


_LED_OVERRIDES = frozenset({"on", "off", "default"})
_LED_COLOR_HEX = re.compile(r"\A#[0-9a-fA-F]{6}\Z")


def _led_view(record: dict[str, Any], fields: tuple[str, ...]) -> dict[str, Any]:
    view: dict[str, Any] = {}
    for field in fields:
        if field not in record:
            continue
        value = record[field]
        if field == "led_override_color" and isinstance(value, str):
            value = value.lower()
        view[field] = value
    return view


async def _set_device_led(
    client: UniFiClient,
    registry: Registry,
    host: str,
    site: str,
    device: str,
    led_override: str | None = None,
    led_override_color: str | None = None,
    led_override_color_brightness: int | None = None,
    /,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    _guard_device_write(client, "set_device_led")
    validate_selector(device, "device")
    body: dict[str, Any] = {}
    if led_override is not None:
        if not isinstance(led_override, str) or led_override not in _LED_OVERRIDES:
            raise ValueError('set_device_led: led_override must be "on", "off", or "default"')
        body["led_override"] = led_override
    if led_override_color is not None:
        if not isinstance(led_override_color, str) or not _LED_COLOR_HEX.fullmatch(
            led_override_color
        ):
            raise ValueError(
                'set_device_led: led_override_color must be a "#RRGGBB" hex color, e.g. "#0000ff"'
            )
        body["led_override_color"] = led_override_color.lower()
    if led_override_color_brightness is not None:
        if (
            isinstance(led_override_color_brightness, bool)
            or not isinstance(led_override_color_brightness, int)
            or not 0 <= led_override_color_brightness <= 100
        ):
            raise ValueError(
                "set_device_led: led_override_color_brightness must be an integer from 0 to 100"
            )
        body["led_override_color_brightness"] = led_override_color_brightness
    if not body:
        raise ValueError(
            "set_device_led: supply at least one of led_override, led_override_color, "
            "or led_override_color_brightness"
        )
    fields = tuple(body)
    target = await _writable_device(client, registry, host, site, device)

    async def read_after() -> tuple[dict[str, Any], Any, dict[str, Any]]:
        response, record = await target.read_after()
        return response, _led_view(record, fields), {}

    result = await update_device_config(
        client,
        target.path,
        _led_view(target.record, fields),
        dict(body),
        body,
        read_after,
        _field_diff,
        key=target.key,
        dry_run=dry_run,
    )
    return target.with_reads(result)
