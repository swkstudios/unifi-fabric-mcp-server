"""The vpn family's DNS handlers: static DNS records and DoH server names (public #42 layout).

Route: the web app's own v2 collections (no published Network spec has a route for
them): ``static-dns`` with its ``_id`` ids and field names, and
``settings/doh/available-server-names``. The published DNS-policy tools (``*_dns_policy``)
use the Integration route ``/v1/sites/{siteId}/dns/policies`` with its own ids and schema;
they are network tools.

Every response body is passed through verbatim; additions are ``_``-prefixed keys. Under
``dry-run policy`` every write returns the client's dry-run preview and sends nothing.
``registrar.py`` registers these as tools; ``network_vpn_dns`` re-exports them.
"""

from __future__ import annotations

from typing import Any

from ...argument_values import require_finite
from ...client import UniFiClient, is_dry_run_preview, validate_id
from ...matching import require_record_ids
from ...registry import Registry
from ...shared_shapes._classic_objects import listed_record_id, require_listed_record, v2_site
from ...shared_shapes._results import (
    deletion_result,
    requested_leaves_verdict,
    safe_read_after,
)
from ...shared_shapes._rmw_guard import RmwGuard
from ._v2_records import (
    merge_leaves,
    site_slug,
    update_leaves,
    v2_get,
    with_verdict,
)
from .schemas import (
    DOH_SERVER_NAMES,
    STATIC_DNS,
    STATIC_DNS_LABEL_FIELDS,
    STATIC_DNS_LIST_TOOL,
    STATIC_DNS_RECORD_KIND,
    StaticDnsRecord,
)

# --------------------------------------------------------------------------- static DNS


async def list_static_dns_records(
    client: UniFiClient, registry: Registry, host: str, site: str
) -> Any:
    """GET v2 ``static-dns``: every static DNS record of the site, verbatim."""
    return await v2_get(client, registry, host, site, STATIC_DNS)


async def create_static_dns_record(
    client: UniFiClient, registry: Registry, host: str, site: str, record: StaticDnsRecord, /
) -> Any:
    """POST v2 ``static-dns`` with the caller's record, verbatim."""
    require_finite(record, "record")
    key, host_id, slug = await site_slug(registry, host, site)
    return await client.post(v2_site(host_id, slug, STATIC_DNS), key=key, json=record)


async def update_static_dns_record(
    client: UniFiClient,
    registry: Registry,
    host: str,
    site: str,
    record_id: str,
    record: StaticDnsRecord,
    /,
) -> Any:
    """Read-merge-write PUT v2 ``static-dns/{_id}``, then verify the requested leaves."""
    validate_id(record_id, "record_id")
    changes = update_leaves(record, "update_static_dns_record record")
    key, host_id, slug = await site_slug(registry, host, site)
    collection = v2_site(host_id, slug, STATIC_DNS)

    async def listed(wanted: str, *, read_after: bool = False) -> dict[str, Any]:
        return await require_listed_record(
            client,
            collection,
            wanted,
            key=key,
            kind=STATIC_DNS_RECORD_KIND,
            list_tool=STATIC_DNS_LIST_TOOL,
            label_fields=STATIC_DNS_LABEL_FIELDS,
            read_after=read_after,
        )

    async with RmwGuard(client) as guard:
        current = await guard.read(f"{collection}/{record_id}", lambda: listed(record_id))
        resolved = listed_record_id(current, "record_id")
        require_record_ids(dict(record), current, record_id, kind=STATIC_DNS_RECORD_KIND)
        response = await client.put(
            f"{collection}/{resolved}", key=key, json=merge_leaves(current, changes), **guard.send
        )
    if is_dry_run_preview(response):
        return response
    after, error = await safe_read_after(lambda: listed(resolved, read_after=True))
    verified, error = requested_leaves_verdict(changes, after, error)
    return with_verdict(response, after, verified, error)


async def delete_static_dns_record(
    client: UniFiClient, registry: Registry, host: str, site: str, record_id: str
) -> Any:
    """Resolve ``record_id`` in v2 ``static-dns``, then DELETE ``static-dns/{_id}``."""
    validate_id(record_id, "record_id")
    key, host_id, slug = await site_slug(registry, host, site)
    collection = v2_site(host_id, slug, STATIC_DNS)
    current = await require_listed_record(
        client,
        collection,
        record_id,
        key=key,
        kind=STATIC_DNS_RECORD_KIND,
        list_tool=STATIC_DNS_LIST_TOOL,
        label_fields=STATIC_DNS_LABEL_FIELDS,
    )
    resolved = listed_record_id(current, "record_id")
    response = await client.delete(f"{collection}/{resolved}", key=key)
    return deletion_result(f"Static DNS record {resolved} deleted.", response)


# --------------------------------------------------------------------------- DoH


async def list_doh_servers(client: UniFiClient, registry: Registry, host: str, site: str) -> Any:
    """GET v2 ``settings/doh/available-server-names``: DNS-over-HTTPS server names."""
    return await v2_get(client, registry, host, site, DOH_SERVER_NAMES)


# --- the handler index (tests/_family_scan.handler_index checks it) ---
#: The family's handler modules (they keep their import paths).
HANDLER_MODULES: tuple[str, ...] = (
    "handlers",
    "network_vpn_dns",
    "registrar",
    "vpn",
    "vpn_clients",
)

#: Each tool of the family and the ``module:function`` its wrapper calls
#: (``registrar:<register>.<wrapper>`` when the wrapper is the handler itself).
HANDLERS: dict[str, str] = {
    "control_site_vpn": "network_vpn_dns:control_site_vpn",
    "create_radius_profile": "vpn:_create_radius_profile",
    "create_site_to_site_tunnel": "vpn:_create_site_to_site_tunnel",
    "create_site_vpn": "network_vpn_dns:create_site_vpn",
    "create_static_dns_record": "handlers:create_static_dns_record",
    "create_teleport_invitation": "network_vpn_dns:create_teleport_invitation",
    "create_vpn_client": "vpn_clients:_create_vpn_client",
    "create_vpn_server": "vpn:_create_vpn_server",
    "create_wireguard_users": "network_vpn_dns:create_wireguard_users",
    "delete_radius_profile": "registrar:register_4.delete_radius_profile",
    "delete_site_to_site_tunnel": "vpn:_delete_site_to_site_tunnel",
    "delete_site_vpn": "network_vpn_dns:delete_site_vpn",
    "delete_static_dns_record": "handlers:delete_static_dns_record",
    "delete_vpn_client": "vpn_clients:_delete_vpn_client",
    "delete_vpn_server": "vpn:_delete_vpn_server",
    "delete_wireguard_users": "network_vpn_dns:delete_wireguard_users",
    "get_ipsec_settings": "network_vpn_dns:get_ipsec_settings",
    "get_openvpn_client_config": "network_vpn_dns:get_openvpn_client_config",
    "get_radius_profile": "vpn:_get_radius_profile",
    "get_teleport_settings": "network_vpn_dns:get_teleport_settings",
    "get_vpn_server": "vpn:_get_vpn_server",
    "list_doh_servers": "handlers:list_doh_servers",
    "list_magic_site_vpn": "network_vpn_dns:list_magic_site_vpn",
    "list_static_dns_records": "handlers:list_static_dns_records",
    "list_vpn_clients": "vpn_clients:_list_vpn_clients",
    "list_vpn_connections": "network_vpn_dns:list_vpn_connections",
    "list_vpn_users": "network_vpn_dns:list_vpn_users",
    "list_wireguard_used_subnets": "network_vpn_dns:list_wireguard_used_subnets",
    "list_wireguard_users": "network_vpn_dns:list_wireguard_users",
    "query_teleport_invitations": "network_vpn_dns:query_teleport_invitations",
    "remove_teleport_client": "network_vpn_dns:remove_teleport_client",
    "restart_vpn_server": "network_vpn_dns:restart_vpn_server",
    "revoke_teleport_invitation": "network_vpn_dns:revoke_teleport_invitation",
    "update_ipsec_settings": "network_vpn_dns:update_ipsec_settings",
    "update_radius_profile": "registrar:register_4.update_radius_profile",
    "update_site_to_site_tunnel": "vpn:_update_site_to_site_tunnel",
    "update_static_dns_record": "handlers:update_static_dns_record",
    "update_teleport_settings": "network_vpn_dns:update_teleport_settings",
    "update_vpn_client": "vpn_clients:_update_vpn_client",
    "update_vpn_server": "vpn:_update_vpn_server",
    "update_wireguard_users": "network_vpn_dns:update_wireguard_users",
}
# --- end of the generated handler index ---
