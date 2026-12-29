"""Network VPN tools: IPsec settings, VPN users and connections, the OpenVPN client
configuration, WireGuard users, Teleport invitations and site VPNs.

The vpn family's DNS tools (static DNS records, DoH server names) live in the family-owned
layout (public #42): ``handlers.py``, ``schemas.py`` and ``registrar.py`` beside this
module. Their handlers stay importable from here.

Route choice: the official published API when it can do the job, else the newer v2 API,
else the Classic API. No published Network spec (11.1.61) has a route for any operation
in this module, so (routes from the Network 11.0.81 web-app route inventory,
``tests/fixtures/private_api/inventory_network_11.0.81.json``):

* v2 (``/proxy/network/v2/api/site/{site}/...``): static DNS records (``static-dns``),
  DoH server names, IPsec settings, VPN users and connections, the OpenVPN client
  configuration, the VPN server restart, WireGuard users and used subnets, Teleport
  invitations and clients, and the Site Magic VPN list (``magicsitetositevpn/configs``
  is GET-only).
* Classic ``cmd/sitemgr`` (the only route the web app uses to change a site VPN):
  ``add-site-vpn``, ``delete-site-vpn``, ``enable-site-vpn``, ``disable-site-vpn`` and
  ``rebuild-site-vpn``, through ``shared_shapes._classic_cmd.classic_command_for_site``
  (success requires ``meta.rc == "ok"``).

The static DNS record tools use the web app's own v2 ``static-dns`` collection (its
``_id`` ids and field names). The published DNS-policy tools (``*_dns_policy``) use the
Integration route ``/v1/sites/{siteId}/dns/policies`` with its own ids and schema; the
two routes differ, so both are offered.

Every response body is passed through verbatim; additions are ``_``-prefixed keys. Request
bodies with no published schema are free-form and sent as given. Under ``dry-run policy``
every write returns the client's dry-run preview and sends nothing. Credentials these
routes carry (WireGuard keys, Teleport tokens, the OpenVPN configuration, IPsec
pre-shared keys) are listed in ``route_secrets.ROUTE_SECRETS``: passed through by default,
masked in results and errors only under ``UNIFI_REDACT_SECRETS``, and always scrubbed
from logs and the audit log.
"""

from __future__ import annotations

import base64
from ipaddress import IPv4Network
from typing import Any, cast

from ...argument_values import require_finite
from ...client import (
    UniFiClient,
    UniFiConnectionError,
    decode_body,
    describe_shape,
    is_dry_run_preview,
    keep_stored_secrets,
    masked_read,
    unmasked_read,
    upstream_error_value,
    validate_id,
)
from ...config import APIKeyConfig
from ...read_only import ReadOnlyModeError, guard_action
from ...registry import Registry
from ...selector_args import check_selector
from ...shared_shapes._classic_cmd import classic_command_for_site
from ...shared_shapes._classic_objects import (
    checked_classic_response,
    classic_rest,
    listed_record_id,
    resolve_networkconf_record,
    v2_site,
)
from ...shared_shapes._keys import with_context
from ...shared_shapes._number_window import collect_number_window
from ...shared_shapes._pagination import collect_batch, mark_incomplete, validate_pagination
from ...shared_shapes._payload import upstream_hint
from ...shared_shapes._results import (
    deletion_readback_ids,
    deletion_result,
    leaf_equal,
    requested_leaves_verdict,
    safe_read_after,
    short_circuit_no_op,
    with_read_after_error,
)
from ...shared_shapes._rmw_guard import RmwGuard
from ...write_body import require_unmasked_fields, require_update_fields
from ._v2_records import merge_leaves as _merge
from ._v2_records import site_slug as _site
from ._v2_records import update_leaves as _update_body
from ._v2_records import v2_get as _v2_get
from ._v2_records import with_verdict as _with_verdict

# The DNS handlers moved to the family layout (handlers.py); their import path here stays.
from .handlers import (  # noqa: F401  (re-exported: families and tests import them here)
    create_static_dns_record,
    delete_static_dns_record,
    list_doh_servers,
    list_static_dns_records,
    update_static_dns_record,
)
from .schemas import (  # the family's shapes (family-owned layout)
    _SITE_VPN_ACTIONS,
    _TEXT_TYPES,
    SiteVpnAction,
)

#: Classic networkconf purpose of a VPN server (OpenVPN, WireGuard, L2TP).
_VPN_SERVER = "remote-user-vpn"
# --------------------------------------------------------------------------- helpers


def _require_items(items: Any, arg: str) -> list[Any]:
    """The caller's batch array, checked for JSON validity; an empty array names no user."""
    require_finite(items, arg)
    if isinstance(items, list) and not items:
        raise ValueError(
            f"{arg}: an empty list names no WireGuard user: pass at least one user object "
            "(create, update) or user _id (delete)"
        )
    return cast(list[Any], items)


async def _vpn_server(
    client: UniFiClient, registry: Registry, host: str, site: str, server_id: str, only: str = ""
) -> tuple[APIKeyConfig | None, str, str, str]:
    """``(key, host_id, slug, classic _id)`` of one VPN server (unknown ids list choices)."""
    validate_id(server_id, "server_id")
    check_selector("host", host)
    check_selector("site", site)
    key, host_id, slug, record = await resolve_networkconf_record(
        client,
        registry,
        host,
        site,
        server_id,
        _VPN_SERVER,
        "VPN server",
        "list_vpn_servers",
        "server_id",
    )
    return key, host_id, slug, _require_vpn_type(record, only, server_id, client)


# --------------------------------------------------------------------------- IPsec


async def get_ipsec_settings(client: UniFiClient, registry: Registry, host: str, site: str) -> Any:
    """GET v2 ``settings/ipsec``: the site's IPsec settings, verbatim."""
    return await _v2_get(client, registry, host, site, "/settings/ipsec")


async def update_ipsec_settings(
    client: UniFiClient, registry: Registry, host: str, site: str, fields: dict[str, Any], /
) -> Any:
    """Read-merge-write v2 ``settings/ipsec``: GET, lay ``fields`` over it, POST, verify."""
    changes = _update_body(fields, "update_ipsec_settings fields")
    key, host_id, slug = await _site(registry, host, site)
    path = v2_site(host_id, slug, "/settings/ipsec")

    async def read() -> Any:
        with unmasked_read():  # the stored PSK is written back as stored
            return await client.get(path, key=key)

    async with RmwGuard(client) as guard:
        current = await guard.read(path, read)
        if not isinstance(current, dict):
            raise UniFiConnectionError(
                f"Unexpected response shape from GET {path}: expected an object, got "
                f"{describe_shape(current)}. No write was sent."
            )
        body = keep_stored_secrets(client, _merge(current, changes), current, fields)
        response = await client.post(path, key=key, json=body, **guard.send)
    if is_dry_run_preview(response):
        return response
    after, error = await safe_read_after(lambda: client.get(path, key=key))
    verified, error = requested_leaves_verdict(changes, after, error)
    return _with_verdict(response, after, verified, error)


# --------------------------------------------------------------------------- VPN users


async def list_vpn_users(client: UniFiClient, registry: Registry, host: str, site: str) -> Any:
    """GET v2 ``vpn/users``: every remote-access VPN user of the site."""
    return await _v2_get(client, registry, host, site, "/vpn/users")


async def list_vpn_connections(
    client: UniFiClient, registry: Registry, host: str, site: str
) -> Any:
    """GET v2 ``vpn/connections``: the site's VPN connections."""
    return await _v2_get(client, registry, host, site, "/vpn/connections")


def _binary_or_text(client: UniFiClient, path: str, resp: Any) -> Any:
    """A JSON or text body verbatim; any other body as base64 plus its content type.

    Under ``UNIFI_REDACT_SECRETS`` a body of a whole-body credential route is never
    base64-encoded: :func:`masked_read` masks the encoded text whole, as for a text body.
    """
    content_type = resp.headers.get("content-type")
    lowered = (content_type or "").lower()
    if not resp.content or any(lowered.startswith(t) for t in _TEXT_TYPES):
        return decode_body(resp)
    try:
        resp.content.decode("utf-8")
    except UnicodeDecodeError:
        encoded = base64.b64encode(resp.content).decode("ascii")
        masked = masked_read(client, path, encoded)
        if masked != encoded:
            return masked
        return {"bodyBase64": encoded, "contentType": content_type, "sizeBytes": len(resp.content)}
    return decode_body(resp)


async def get_openvpn_client_config(
    client: UniFiClient, registry: Registry, host: str, site: str, server_id: str
) -> Any:
    """GET v2 ``vpn/openvpn/{_id}/configuration``: the OpenVPN client configuration."""
    key, host_id, slug, cid = await _vpn_server(client, registry, host, site, server_id, _OPENVPN)
    path = v2_site(host_id, slug, f"/vpn/openvpn/{cid}/configuration")
    try:
        resp = await client.request("GET", path, key=key)
    except UniFiConnectionError as exc:
        if exc.status != 404:
            raise
        upstream_hint(
            exc,
            "The console could not find an OpenVPN configuration for this server. "
            "Check list_vpn_servers and select an OpenVPN server configured on this site.",
        )
        raise
    return _binary_or_text(client, path, resp)


async def restart_vpn_server(
    client: UniFiClient, registry: Registry, host: str, site: str, server_id: str
) -> Any:
    """POST v2 ``vpn/{_id}/restart`` ``{"cmd": "restart-vpn"}`` once (never retried)."""
    key, host_id, slug, classic_id = await _vpn_server(client, registry, host, site, server_id)
    return await client.post(
        v2_site(host_id, slug, f"/vpn/{classic_id}/restart"),
        key=key,
        json={"cmd": "restart-vpn"},
    )


# --------------------------------------------------------------------------- WireGuard


async def list_wireguard_users(
    client: UniFiClient, registry: Registry, host: str, site: str, server_id: str | None = None
) -> Any:
    """GET v2 ``wireguard/users`` (every server) or ``wireguard/{_id}/users`` (one server)."""
    if server_id is None:
        return await _v2_get(client, registry, host, site, "/wireguard/users")
    key, host_id, slug, classic_id = await _vpn_server(client, registry, host, site, server_id)
    return await client.get(v2_site(host_id, slug, f"/wireguard/{classic_id}/users"), key=key)


async def list_wireguard_used_subnets(
    client: UniFiClient, registry: Registry, host: str, site: str
) -> Any:
    """GET v2 ``wireguard/users/existing-subnets``: subnets WireGuard users already use."""
    return await _v2_get(client, registry, host, site, "/wireguard/users/existing-subnets")


async def create_wireguard_users(
    client: UniFiClient,
    registry: Registry,
    host: str,
    site: str,
    server_id: str,
    users: list[dict[str, Any]],
    /,
) -> Any:
    """POST v2 ``wireguard/{_id}/users/batch`` with the caller's user array, verbatim."""
    _require_items(users, "users")
    key, host_id, slug, classic_id = await _vpn_server(client, registry, host, site, server_id)
    return await client.post(
        v2_site(host_id, slug, f"/wireguard/{classic_id}/users/batch"),
        key=key,
        json=cast(Any, users),
    )


def _user_ref(item: Any) -> str | None:
    """The ``_id`` an item names (a bare string, or an object's ``_id``), else None."""
    if isinstance(item, str):
        return item
    if isinstance(item, dict):
        value = item.get("_id")
        if isinstance(value, str):
            return value
    return None


def _require_user_refs(items: list[Any], tool: str) -> list[str]:
    """Each item's WireGuard user ``_id``, validated as a path-safe id before any request."""
    refs: list[str] = []
    for index, item in enumerate(items):
        ref = _user_ref(item)
        if ref is None:
            raise ValueError(
                f"{tool}: users[{index}] names no WireGuard user: pass the user's _id "
                "(from list_wireguard_users) as a string or as the item's _id field"
            )
        validate_id(ref, f"users[{index}]._id")
        refs.append(ref)
    return refs


def _select_users(
    body: Any,
    path: str,
    refs: list[str],
    client: UniFiClient | None = None,
    *,
    read_after: bool = False,
) -> list[dict[str, Any]]:
    """The listed user record of every ref from ONE list body (unknown refs list choices).

    ``read_after`` marks the read-back of a sent write: an unknown ref then says the write
    was sent, never that no write was sent."""
    rows = body.get("data") if isinstance(body, dict) else body
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        raise UniFiConnectionError(
            f"Unexpected response shape from GET {path}: expected a JSON array of objects or "
            f"an object with a 'data' array of objects, got {describe_shape(body)}"
        )
    by_id = {str(r.get("_id")).lower(): r for r in rows if isinstance(r.get("_id"), str)}
    missing = [ref for ref in refs if ref.lower() not in by_id]
    if missing:
        valid = (
            "; ".join(
                f"{upstream_error_value(r.get('name'), client)!r} "
                f"(_id={upstream_error_value(r.get('_id'), client)})"
                for r in rows
            )
            or "(none)"
        )
        raise ValueError(
            f"WireGuard user(s) {', '.join(repr(m) for m in missing)} not found; valid: "
            f"{valid}. Get ids from list_wireguard_users (_id). "
            + (
                "The write was sent; read-back could not find the record."
                if read_after
                else "No write was sent."
            )
        )
    return [by_id[ref.lower()] for ref in refs]


async def update_wireguard_users(
    client: UniFiClient,
    registry: Registry,
    host: str,
    site: str,
    server_id: str,
    users: list[dict[str, Any]],
    /,
) -> Any:
    """Read-merge-write PUT v2 ``wireguard/{_id}/users/batch``, verified per user."""
    _require_items(users, "users")
    refs = _require_user_refs(users, "update_wireguard_users")
    changes = [
        _update_body(item, f"update_wireguard_users users[{index}]")
        for index, item in enumerate(users)
    ]
    key, host_id, slug, classic_id = await _vpn_server(client, registry, host, site, server_id)
    list_path = v2_site(host_id, slug, f"/wireguard/{classic_id}/users")

    async def read() -> Any:
        with unmasked_read():  # each user's stored keys are written back as stored
            return await client.get(list_path, key=key)

    async with RmwGuard(client) as guard:
        listed = await guard.read(
            list_path, read, lambda body: _select_users(body, list_path, refs, client)
        )
        current = _select_users(listed, list_path, refs, client)
        ids = [listed_record_id(record, "users._id") for record in current]
        removed = _UsersRemoved(listed, ids)
        merged = [
            keep_stored_secrets(client, _merge(record, change), record, asked)
            for record, change, asked in zip(current, changes, users, strict=True)
        ]
        response = await client.put(
            f"{list_path}/batch", key=key, json=cast(Any, merged), **guard.send
        )
    if is_dry_run_preview(response):
        return response

    async def read_after() -> dict[str, Any]:
        body = removed.seen(await client.get(list_path, key=key))
        rows = _select_users(body, list_path, ids, client, read_after=True)
        return {user_id: row for user_id, row in zip(ids, rows, strict=True)}

    after, error = await safe_read_after(read_after)
    error = error or removed.error
    verdicts = [
        requested_leaves_verdict(change, after.get(user_id) if after else None, error)
        for user_id, change in zip(ids, changes, strict=True)
    ]
    reasons = [reason for _verdict, reason in verdicts if reason is not None]
    known = [verdict for verdict, _reason in verdicts]
    verified: bool | None = None
    if known and all(v is not None for v in known):
        verified = all(known) and not removed

    return removed.mark(_with_verdict(response, after, verified, reasons[0] if reasons else None))


async def delete_wireguard_users(
    client: UniFiClient,
    registry: Registry,
    host: str,
    site: str,
    server_id: str,
    users: list[Any],
    /,
) -> Any:
    """POST v2 ``wireguard/{_id}/users/batch_delete`` with the caller's array, verbatim."""
    _require_items(users, "users")
    refs = _require_user_refs(users, "delete_wireguard_users")
    key, host_id, slug, classic_id = await _vpn_server(client, registry, host, site, server_id)
    list_path = v2_site(host_id, slug, f"/wireguard/{classic_id}/users")
    _select_users(await client.get(list_path, key=key), list_path, refs, client)
    response = await client.post(f"{list_path}/batch_delete", key=key, json=cast(Any, users))
    result = deletion_result(f"{len(refs)} WireGuard user(s) deleted.", response)
    if is_dry_run_preview(response):
        return result

    async def read_after() -> set[str]:
        body = await client.get(list_path, key=key)
        rows = body.get("data") if isinstance(body, dict) else body
        if not isinstance(rows, list):
            raise UniFiConnectionError(
                f"Unexpected response shape from GET {list_path}: got {describe_shape(body)}"
            )
        return {item.lower() for item in deletion_readback_ids(rows, "_id")}

    after, error = await safe_read_after(read_after)
    if after is None:
        result.update(deleted=False, message="WireGuard batch-delete accepted; read-back failed.")
        return with_read_after_error(result, error)
    if any(ref.lower() in after for ref in refs):
        result.update(
            deleted=False, message="WireGuard batch-delete accepted; users remain listed."
        )
    return result


# --------------------------------------------------------------------------- Teleport

_TELEPORT_SETTING = "/setting/teleport"


def _setting_record(
    response: Any,
    path: str,
    *,
    client: UniFiClient | None = None,
    key: APIKeyConfig | None = None,
) -> dict[str, Any]:
    """The one record of a Classic ``rest/setting/{key}`` envelope."""
    checked_classic_response(response, path, client=client, key=key)
    data = response.get("data") if isinstance(response, dict) else None
    if (
        not isinstance(data, list)
        or len(data) != 1
        or not isinstance(data[0], dict)
        or data[0].get("key") != "teleport"
    ):
        raise UniFiConnectionError(
            f"Unexpected response shape from GET {path}: expected one setting record in "
            f"'data', got {describe_shape(response)}"
        )
    return data[0]


async def get_teleport_settings(
    client: UniFiClient, registry: Registry, host: str, site: str
) -> Any:
    """GET Classic ``rest/setting/teleport``, verbatim."""
    key, host_id, slug = await _site(registry, host, site)
    return await client.get(classic_rest(host_id, slug, _TELEPORT_SETTING), key=key)


async def update_teleport_settings(
    client: UniFiClient,
    registry: Registry,
    host: str,
    site: str,
    enabled: bool | None = None,
    subnet_cidr: str | None = None,
) -> Any:
    """Read, PUT only the requested Teleport fields, then verify them on a new read."""
    try:
        guard_action("PUT")
    except ReadOnlyModeError:
        client.audit_refusal(tool="update_teleport_settings", reason="UNIFI_WRITE_POLICY")
        raise
    requested: dict[str, Any] = {}
    if enabled is not None:
        requested["enabled"] = enabled
    if subnet_cidr is not None:
        _, slash, prefix = subnet_cidr.partition("/")
        try:
            if not slash or not prefix.isdecimal():
                raise ValueError
            IPv4Network(subnet_cidr, strict=False)
        except ValueError:
            raise ValueError(
                f"subnet_cidr must be an IPv4 CIDR such as 192.168.2.0/24 (got {subnet_cidr!r})"
            ) from None
        requested["subnet_cidr"] = subnet_cidr
    changes = require_update_fields(requested, "update_teleport_settings")
    key, host_id, slug = await _site(registry, host, site)
    path = classic_rest(host_id, slug, _TELEPORT_SETTING)

    async def read() -> dict[str, Any]:
        return _setting_record(await client.get(path, key=key), path, client=client, key=key)

    current = await client.get(path, key=key)
    stored = _setting_record(current, path, client=client, key=key)
    applied = all(k in stored and leaf_equal(stored[k], v) for k, v in changes.items())
    if short_circuit_no_op(client, applied):
        return with_context(current, {"_note": "no change needed"})
    response = await client.put(path, key=key, json=changes)
    if is_dry_run_preview(response):
        return response
    checked_classic_response(response, path, client=client, key=key)
    after, error = await safe_read_after(read)
    verified, error = requested_leaves_verdict(changes, after, error)
    return _with_verdict(response, after, verified, error)


async def create_teleport_invitation(
    client: UniFiClient,
    registry: Registry,
    host: str,
    site: str,
    body: dict[str, Any] | None = None,
    /,
) -> Any:
    """POST v2 ``teleport/token``: issue a Teleport invitation (token and link)."""
    require_finite(body, "body")
    require_unmasked_fields(body, "create_teleport_invitation body")
    key, host_id, slug = await _site(registry, host, site)
    return await client.post(v2_site(host_id, slug, "/teleport/token"), key=key, json=body)


async def revoke_teleport_invitation(
    client: UniFiClient, registry: Registry, host: str, site: str, invitation_id: str
) -> Any:
    """DELETE v2 ``teleport/token/{id}``: revoke one Teleport invitation."""
    validate_id(invitation_id, "invitation_id")
    key, host_id, slug = await _site(registry, host, site)
    response = await client.delete(
        v2_site(host_id, slug, f"/teleport/token/{invitation_id}"), key=key
    )
    return deletion_result(f"Teleport invitation {invitation_id} revoked.", response)


def _page_rows(body: Any) -> list[Any] | None:
    """The records of one invitation-history page (a bare array or ``data``), else None."""
    if isinstance(body, list):
        return body
    rows = body.get("data") if isinstance(body, dict) else None
    return rows if isinstance(rows, list) else None


async def query_teleport_invitations(
    client: UniFiClient,
    registry: Registry,
    host: str,
    site: str,
    page_number: int | None = None,
    page_size: int | None = None,
) -> Any:
    """POST v2 ``teleport/invitation-history``. Zero-based page_number: with page_size,
    returns exactly page_size records starting at record page_number * page_size, gathered
    across console pages whatever the console page size; resume with _nextPage and the same
    page_size. Without page_size, one request returns that console page verbatim.
    page_size alone is page_number 0: exactly page_size records from record 0; with
    neither, every record is read. This read-type POST remains classified as a write.
    """
    # The zero-based page is checked at entry, before site resolution or any request.
    validate_pagination(
        page_size=page_size,
        zero_page=page_number,
        names={"page_size": "page_size", "zero_page": "page_number"},
    )
    key, host_id, slug = await _site(registry, host, site)
    path = v2_site(host_id, slug, "/teleport/invitation-history")
    extra: dict[str, Any] = {} if page_size is None else {"pageSize": page_size}
    if page_number is not None and page_size is None:
        return await client.post(path, key=key, json={"pageNumber": page_number, **extra})

    async def fetch(paging: dict[str, Any]) -> Any:
        return await client.post(path, key=key, json=paging)

    if page_size is not None and page_size > 0 and (page_number or 0) >= 0:
        # The logical window [page*N, page*N + N), whatever the console page size;
        # page_size alone is window 0, so its _nextPage counts page_size windows.
        collected = await collect_number_window(
            fetch,
            page=page_number or 0,
            page_size=page_size,
            max_pages=client.paginate_max_pages,
            # page_size alone keeps the first page's envelope, as the drain from page 0 did.
            keep_console_keys=page_number is None,
        )
    else:
        collected = await collect_batch(
            fetch,
            requested=page_size,
            default_size=None,
            family="number",
            start=page_number or 0,
            max_pages=client.paginate_max_pages,
        )
    if "raw" in collected:
        first = collected["raw"]
        if isinstance(first, dict) and _page_rows(first) is None and not is_dry_run_preview(first):
            return with_context(
                first,
                {
                    "_pages": 1,
                    "_drainNote": (
                        f"page {page_number or 0} has no 'data' array (no paged "
                        "envelope recognised), so no later page was requested"
                    ),
                },
            )
        return first
    items = collected["items"]
    return mark_incomplete(
        with_context(
            {**collected["envelope"], "data": items},
            {"_count": len(items), "_pages": collected["pages"]},
        ),
        collected,
    )


async def remove_teleport_client(
    client: UniFiClient,
    registry: Registry,
    host: str,
    site: str,
    client_id: str,
    body: dict[str, Any] | None = None,
    /,
) -> Any:
    """DELETE v2 ``teleport/client/{id}`` (with the caller's body when given)."""
    validate_id(client_id, "client_id")
    require_finite(body, "body")
    require_unmasked_fields(body, "remove_teleport_client body")
    key, host_id, slug = await _site(registry, host, site)
    response = await client.delete(
        v2_site(host_id, slug, f"/teleport/client/{client_id}"), key=key, json=body
    )
    return deletion_result(f"Teleport client {client_id} removed.", response)


# --------------------------------------------------------------------------- Site VPN


async def list_magic_site_vpn(client: UniFiClient, registry: Registry, host: str, site: str) -> Any:
    """GET v2 ``magicsitetositevpn/configs``: Site Magic site-to-site VPN configurations."""
    return await _v2_get(client, registry, host, site, "/magicsitetositevpn/configs")


async def create_site_vpn(
    client: UniFiClient, registry: Registry, host: str, site: str, params: dict[str, Any], /
) -> Any:
    """Classic ``cmd/sitemgr`` ``add-site-vpn`` with the caller's parameters, verbatim."""
    return await classic_command_for_site(
        client, registry, host, site, "sitemgr", "add-site-vpn", params
    )


async def delete_site_vpn(
    client: UniFiClient, registry: Registry, host: str, site: str, name: str, vpn_site: str
) -> Any:
    """Classic ``cmd/sitemgr`` ``delete-site-vpn`` ``{name, site}``."""
    response = await classic_command_for_site(
        client, registry, host, site, "sitemgr", "delete-site-vpn", {"name": name, "site": vpn_site}
    )
    return deletion_result(f"Site VPN {name!r} deleted.", response)


async def control_site_vpn(
    client: UniFiClient,
    registry: Registry,
    host: str,
    site: str,
    action: SiteVpnAction,
    name: str | None = None,
    vpn_site: str | None = None,
    params: dict[str, Any] | None = None,
) -> Any:
    """Classic ``cmd/sitemgr`` ``enable-site-vpn`` / ``disable-site-vpn`` / ``rebuild-site-vpn``."""
    if action not in _SITE_VPN_ACTIONS:
        raise ValueError(
            f"Invalid site VPN action {action!r}: action must be one of "
            f"{', '.join(_SITE_VPN_ACTIONS)}"
        )
    given = {k: v for k, v in (("name", name), ("site", vpn_site)) if v is not None}
    twice = sorted(k for k in given if isinstance(params, dict) and k in params)
    if twice:
        raise ValueError(
            f"Site VPN arguments name {' and '.join(twice)} twice, as typed argument(s) and as "
            "key(s) of params; give each once. Nothing was sent."
        )
    body = {**(params or {}), **given}
    return await classic_command_for_site(
        client, registry, host, site, "sitemgr", f"{action}-site-vpn", body
    )


class _UsersRemoved:
    """The server's other users that an update_wireguard_users PUT left unlisted.

    Only the listed users are sent. Whether a console keeps the server's other users or
    replaces the whole list with the batch is not proven live, so the read-after names every
    other user listed before the PUT and no longer listed after it under ``_usersRemoved``,
    and the write is then not verified. Unusable read-back evidence names no users
    and leaves verification unknown with a read-after error. An incomplete pre-write list
    keeps its usable IDs as evidence, but also leaves verification unknown with a reason.
    """

    def __init__(self, listed: Any, sent: list[str]) -> None:
        wanted = {user_id.lower() for user_id in sent}
        self.others = [
            u for u in (self._ids(listed, partial=True) or []) if u.lower() not in wanted
        ]
        self.ids: list[str] = []
        self.error = (
            "Incomplete pre-write WireGuard users list: some rows lack usable string _id "
            "fields; known users are checked for removal, but verification is unknown."
            if self._ids(listed) is None
            else None
        )

    @staticmethod
    def _ids(body: Any, *, partial: bool = False) -> list[str] | None:
        rows = body.get("data") if isinstance(body, dict) else body
        if not isinstance(rows, list):
            return None
        ids: list[str] = []
        for row in rows:
            if isinstance(row, dict) and isinstance(row.get("_id"), str) and row["_id"].strip():
                ids.append(row["_id"])
            elif not partial:
                return None
        return ids

    def seen(self, body: Any) -> Any:
        """Record which other users ``body`` (the read-after list) no longer lists."""
        ids = self._ids(body)
        if ids is None:
            self.error = (
                "Unusable WireGuard users read-back: expected a users array of objects "
                "with non-empty string _id fields; no removed users can be established."
            )
            return body
        still = {user_id.lower() for user_id in ids}
        self.ids = [user_id for user_id in self.others if user_id.lower() not in still]
        return body

    def __bool__(self) -> bool:
        return bool(self.ids)

    def mark(self, result: dict[str, Any]) -> dict[str, Any]:
        """``result`` with the additive ``_usersRemoved`` when another user is gone."""
        return with_context(result, {"_usersRemoved": self.ids}) if self.ids else result


#: The networkconf ``vpn_type`` of an OpenVPN server: the value create_vpn_server sends for
#: "openvpn" (``schemas._VPN_SERVER_TYPES``; a test keeps the two equal).
_OPENVPN = "openvpn-server"


def _require_vpn_type(record: dict[str, Any], only: str, server_id: str, client: Any) -> str:
    """The VPN server's Classic ``_id``; with ``only``, a server listed under another string
    ``vpn_type`` (letter case ignored) is refused, naming that type, before requesting the configuration.

    get_openvpn_client_config passes ``openvpn-server``: a WireGuard or L2TP server has no
    OpenVPN client configuration. A server listed without a string ``vpn_type`` is accepted
    (the console decides, and a 404 gets a hint).
    """
    vpn_type = record.get("vpn_type")
    if only and isinstance(vpn_type, str) and vpn_type.strip().lower() != only:
        raise ValueError(
            f"server_id {server_id!r} is a {upstream_error_value(vpn_type, client)!r} server, "
            f"not {only!r}; only an OpenVPN server has a client configuration; valid choices: "
            f"a server with vpn_type {only!r} from list_vpn_servers. No configuration request "
            "was sent."
        )
    return record["_id"]


# --------------------------------------------------------------------------- registration
