"""The connector family registrar: its tool wrappers, in registration order (the family-owned
layout).

The loader map (``catalog/loaders.py``) runs each ``register`` / ``register_<n>`` below at its place
in the ``tools/list`` order, with the ``origin`` its tools are indexed under. The wrappers are the
tools' public surface (names, annotations, docstrings, signatures), moved by
``scripts/move_family.py``; each calls its handler through the handler's module, so a patched
handler still applies (``handlers.py`` indexes them).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastmcp import FastMCP

from ... import switches
from ..._read_only_audit import state_changing_get
from ...tool_annotations import WRITE
from . import connector


def register(mcp: FastMCP, deps_fn: Callable[..., Any]) -> dict[str, Callable[..., Any]]:
    """Register the connector tool wrappers moved from server.py, in order.

    Returns the registered wrapper functions by name; server.py re-exports them.
    """

    @mcp.tool(annotations=WRITE)
    @state_changing_get
    async def fabric_connector_get(
        host: str,
        path: str,
        site: str | None = None,
        params: dict[str, Any] | None = None,
        scope: str | None = None,
    ) -> dict[str, Any]:
        """Relay GET to a console /proxy/{path} route, including private APIs. State-changing GETs (Protect enable/disable control and export preparation) require write authorization, obey connector/area opt-outs and are sent once; dry-run previews without sending. Official-only setups exclude source:relay. UNIFI_WRITE_POLICY=dry-run previews action GETs; family:connector=deny/family:protect=deny can refuse them. Under dry-run policy no action GET/write is sent; status:"dry_run", body:{dryRun,sent,message,preview:{method,path,params,body}}.  Writes are never auto-retried on 429. Consequence: action GETs may change device state or prepare exports. Returns method, routeClass, scope, path/resolvedPath, status, contentType and decoded body; binary uses bodyBase64/sizeBytes with body:null. HTTP 4xx/5xx returned, not raised; 401/403 adds _hint, 3xx adds headers, and 2xx error bodies are reported. Site Manager spec limits: 25 s/request, 100 requests/min/console, 10 MB response body, firmware 5.0.3+.

        Args:
            host: Console name or id: the short name from list_hosts
                (data[].reportedState.hostname or reportedState.name, case-insensitive, e.g.
                "my-console") or the long data[].id (MAC:numericId composite).
            path: the relay-relative application path AFTER ``/proxy/`` — e.g.
                ``network/integration/v1/sites`` or ``network/api/s/{site}/stat/device``. Use the
                ``{site}`` (slug) or ``{site_id}`` (UUID) placeholder for the site segment; the server
                resolves and substitutes it, and resolvedPath reports the path as sent (the console id
                and API key are never part of path or resolvedPath). Mapped application routes carry
                their routeClass; unmapped routes relay as
                routeClass "unclassified". Ordinary GET reads relay while an area write opt-out
                is active. State-changing GET examples are
                ``protect/api/cameras/{id}/enable-control``,
                ``protect/api/cameras/{id}/disable-control``,
                ``protect/api/edge-recording/{id}/prepare`` and
                ``protect/api/cases/{id}/export/prepare``. These need write authorization and
                follow connector/area opt-outs, read-only mode and dry-run; they are sent once.
                Mutations on unclassified routes are refused only while an area write
                opt-out is active, with the refusal naming its variable. ``..``, ``%``-encoding,
                and control characters are rejected.
            site: site name or UUID — REQUIRED only when path contains a site placeholder.
            params: optional query-string parameters.
                Free-form JSON object; the caller-chosen route determines its shape.
            scope: optional 'device' / 'site' / 'global' — cross-checked against the path so a device
                route cannot be confused with a site-global setting route.

        """
        client, registry = deps_fn()
        return await connector.connector_get(
            client, registry, host, path, site=site, params=params, scope=scope
        )

    @mcp.tool(annotations=WRITE)
    async def fabric_connector_post(
        host: str,
        path: str,
        site: str | None = None,
        body: connector.RelayBody = None,
        confirm: bool = False,
        scope: str | None = None,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Relay POST to a console /proxy/{path} route, including private APIs. The action happens immediately; body is sent verbatim and confirm ignored. There is no read-before/after GET twin. Returns method, routeClass, scope, path/resolvedPath, status, contentType, body and writeEnabled; binary uses bodyBase64/sizeBytes with body:null. HTTP 4xx/5xx returned, not raised; 2xx error bodies are reported; 401/403 adds _hint. Deny, family/area opt-outs or an unclassified route under an active area opt-out refuse writes. UNIFI_WRITE_POLICY=dry-run previews writes; family:connector=deny or the route's area deny (family:network/protect/mobility/carrier/innerspace=deny) can refuse them. Writes are never auto-retried on 429. Consequence: POST may change upstream state immediately. Under dry-run policy no write is sent; status:"dry_run", body:{dryRun,sent,message,preview:{method,path,params,body}}.  Site Manager spec limits: 25 s/request, 100 requests/min/console, 10 MB response body, firmware 5.0.3+.

        Args:
            host: Console name or id: the short name from list_hosts (data[].reportedState.hostname or
                reportedState.name, case-insensitive, e.g. "my-console") or the long data[].id
                (MAC:numericId composite). One console serves both Network and Protect.
            path: Path AFTER /proxy/, e.g. 'network/integration/v1/sites/{site_id}/networks'. Mapped
                routes carry their routeClass; unmapped routes relay as routeClass "unclassified".
                An ordinary GET relays even while an area write opt-out is active. A GET of a
                state-changing route (protect/api/cameras/{id}/enable-control,
                protect/api/cameras/{id}/disable-control, protect/api/edge-recording/{id}/prepare
                or protect/api/cases/{id}/export/prepare) is a write: it follows the area write
                opt-outs, family:connector=deny, read-only mode and dry-run, and is sent
                once. Mutations on
                unclassified routes are refused only while an area write opt-out is active, with
                the refusal naming its variable. Use the {site} (slug) or {site_id} (UUID)
                placeholder for the site segment; '..', %-encoding and control characters are
                rejected.
            site: Site name or UUID. Required only when path contains '{site}' (slug) or '{site_id}'
                (UUID); the server substitutes it.
            body: JSON body sent verbatim to the target route. Shape = that route's spec schema (e.g.
                Network 11.1.61 for network/integration/v1). Use the typed tool when one exists.
                Free-form JSON value: object, array (e.g. []), string, number, boolean or null.
                The caller-chosen route determines its shape.
            confirm: Ignored; accepted for backward compatibility. The call executes immediately when
                made unless the operator opted in to dry-run policy (then nothing is sent upstream and
                a preview of the request is returned).
            scope: Optional 'device'|'site'|'global'. Cross-checked against path: 'device' rejects
                global-setting routes; 'site'/'global' reject /rest|/stat/device.
            params: Optional query-string parameters sent with the write (and with the
                read-before/read-after GET for PUT/PATCH/DELETE), e.g. the
                sourceFirewallZoneId/destinationFirewallZoneId of an Integration ordering route.
                Free-form JSON object; the caller-chosen route determines its shape.

        """
        client, registry = deps_fn()
        return await connector.connector_write(
            client,
            registry,
            host,
            "POST",
            path,
            site=site,
            body=body,
            params=params,
            confirm=confirm,
            scope=scope,
            write_enabled=switches.connector_writes_enabled(),
        )

    @mcp.tool(annotations=WRITE)
    async def fabric_connector_put(
        host: str,
        path: str,
        site: str | None = None,
        body: connector.RelayBody = None,
        confirm: bool = False,
        scope: str | None = None,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Relay PUT /proxy/{path}, including private APIs; body verbatim, confirm ignored. Consequence: devices may restart or reprovision; omitted PUT fields may reset. Classic rest/device/{id} uses stat/device for its GET twin. Returns method, routeClass, scope, path/resolvedPath, status, contentType, body, writeEnabled, readBefore/readAfter, noOp, changed, readAfterError; binary uses bodyBase64/sizeBytes. noOp true needs a 2xx write and matching reads; changed (= not noOp) is present only when noOp is non-null. Unknown noOp: noOpReason unless readAfterError explains it. readAfterError explains a failed or non-2xx read-after. 4xx/5xx returned, 2xx errors reported; 401/403 adds _hint; readBefore/readAfter carry the same guidance. UNIFI_WRITE_POLICY=deny, family:connector=deny, or the route's area deny (family:network/protect/mobility/carrier/innerspace=deny) refuses writes; any area deny also refuses unclassified routes. Writes are never auto-retried on 429. Under dry-run policy no write is sent; status:"dry_run", body:{dryRun,sent,message,preview:{method,path,params,body}}. Connector limits: see fabric_connector_get.

        Args:
            host: Console name or id: the short name from list_hosts (data[].reportedState.hostname or
                reportedState.name, case-insensitive, e.g. "my-console") or the long data[].id
                (MAC:numericId composite). One console serves both Network and Protect.
            path: Path AFTER /proxy/, e.g. 'network/integration/v1/sites/{site_id}/networks'. Mapped
                routes carry their routeClass; unmapped routes relay as routeClass "unclassified".
                An ordinary GET relays even while an area write opt-out is active. A GET of a
                state-changing route (protect/api/cameras/{id}/enable-control,
                protect/api/cameras/{id}/disable-control, protect/api/edge-recording/{id}/prepare
                or protect/api/cases/{id}/export/prepare) is a write: it follows the area write
                opt-outs, family:connector=deny, read-only mode and dry-run, and is sent
                once. Mutations on
                unclassified routes are refused only while an area write opt-out is active, with
                the refusal naming its variable. Use the {site} (slug) or {site_id} (UUID)
                placeholder for the site segment; '..', %-encoding and control characters are
                rejected.
            site: Site name or UUID. Required only when path contains '{site}' (slug) or '{site_id}'
                (UUID); the server substitutes it.
            body: JSON body sent verbatim to the target route. Shape = that route's spec schema (e.g.
                Network 11.1.61 for network/integration/v1). Use the typed tool when one exists.
                Free-form JSON value: object, array (e.g. []), string, number, boolean or null.
                The caller-chosen route determines its shape.
            confirm: Ignored; accepted for backward compatibility. The call executes immediately when
                made unless the operator opted in to dry-run policy (then nothing is sent upstream and
                a preview of the request is returned).
            scope: Optional 'device'|'site'|'global'. Cross-checked against path: 'device' rejects
                global-setting routes; 'site'/'global' reject /rest|/stat/device.
            params: Optional query-string parameters sent with the write (and with the
                read-before/read-after GET for PUT/PATCH/DELETE), e.g. the
                sourceFirewallZoneId/destinationFirewallZoneId of an Integration ordering route.
                Free-form JSON object; the caller-chosen route determines its shape.

        """
        client, registry = deps_fn()
        return await connector.connector_write(
            client,
            registry,
            host,
            "PUT",
            path,
            site=site,
            body=body,
            params=params,
            confirm=confirm,
            scope=scope,
            write_enabled=switches.connector_writes_enabled(),
        )

    @mcp.tool(annotations=WRITE)
    async def fabric_connector_patch(
        host: str,
        path: str,
        site: str | None = None,
        body: connector.RelayBody = None,
        confirm: bool = False,
        scope: str | None = None,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Relay PATCH /proxy/{path}, private APIs; body verbatim, confirm ignored. Consequence: may restart or reprovision. Classic rest/device/{id} uses stat/device for its GET twin. InnerSpace shapes/{id}: probe absent ID; 4xx reachable, 200/204 stop. Returns method, routeClass, scope, path/resolvedPath, status, contentType, body, writeEnabled, readBefore/readAfter, noOp, changed, readAfterError; binary uses bodyBase64/sizeBytes. noOp true needs a 2xx write and matching reads; changed (= not noOp) is present only when noOp is non-null. Unknown noOp: noOpReason unless readAfterError explains it. readAfterError explains a failed or non-2xx read-after. 4xx/5xx returned, 2xx errors reported; 401/403 adds _hint; readBefore/readAfter carry the same guidance. UNIFI_WRITE_POLICY=deny, family:connector=deny, or the route's area deny (family:network/protect/mobility/carrier/innerspace=deny) refuses writes; any area deny also refuses unclassified routes. Writes are never auto-retried on 429. dry-run policy: no write; status:"dry_run", body:{dryRun,sent,message,preview:{method,path,params,body}}. limits: see fabric_connector_get.

        Args:
            host: Console name or id: the short name from list_hosts (data[].reportedState.hostname or
                reportedState.name, case-insensitive, e.g. "my-console") or the long data[].id
                (MAC:numericId composite). One console serves both Network and Protect.
            path: Path AFTER /proxy/, e.g. 'network/integration/v1/sites/{site_id}/networks'. Mapped
                routes carry their routeClass; unmapped routes relay as routeClass "unclassified".
                An ordinary GET relays even while an area write opt-out is active. A GET of a
                state-changing route (protect/api/cameras/{id}/enable-control,
                protect/api/cameras/{id}/disable-control, protect/api/edge-recording/{id}/prepare
                or protect/api/cases/{id}/export/prepare) is a write: it follows the area write
                opt-outs, family:connector=deny, read-only mode and dry-run, and is sent
                once. Mutations on
                unclassified routes are refused only while an area write opt-out is active, with
                the refusal naming its variable. Use the {site} (slug) or {site_id} (UUID)
                placeholder for the site segment; '..', %-encoding and control characters are
                rejected.
            site: Site name or UUID. Required only when path contains '{site}' (slug) or '{site_id}'
                (UUID); the server substitutes it.
            body: JSON body sent verbatim to the target route. Shape = that route's spec schema (e.g.
                Network 11.1.61 for network/integration/v1). Use the typed tool when one exists.
                Free-form JSON value: object, array (e.g. []), string, number, boolean or null.
                The caller-chosen route determines its shape.
            confirm: Ignored; accepted for backward compatibility. The call executes immediately when
                made unless the operator opted in to dry-run policy (then nothing is sent upstream and
                a preview of the request is returned).
            scope: Optional 'device'|'site'|'global'. Cross-checked against path: 'device' rejects
                global-setting routes; 'site'/'global' reject /rest|/stat/device.
            params: Optional query-string parameters sent with the write (and with the
                read-before/read-after GET for PUT/PATCH/DELETE), e.g. the
                sourceFirewallZoneId/destinationFirewallZoneId of an Integration ordering route.
                Free-form JSON object; the caller-chosen route determines its shape.

        """
        client, registry = deps_fn()
        return await connector.connector_write(
            client,
            registry,
            host,
            "PATCH",
            path,
            site=site,
            body=body,
            params=params,
            confirm=confirm,
            scope=scope,
            write_enabled=switches.connector_writes_enabled(),
        )

    @mcp.tool(annotations=WRITE)
    async def fabric_connector_delete(
        host: str,
        path: str,
        site: str | None = None,
        body: dict[str, Any] | None = None,
        confirm: bool = False,
        scope: str | None = None,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Relay DELETE /proxy/{path}, including private APIs; optional body verbatim, confirm ignored. Consequence: removes the target without undo. Returns method, routeClass, scope, path/resolvedPath, status, contentType, body, writeEnabled, readBefore/readAfter, noOp, changed, readAfterError; binary uses bodyBase64/sizeBytes. Confirmed deletion needs 2xx read-before and 404 read-after: noOp:false, changed:true. Otherwise noOp:null with noOpReason or readAfterError; changed (= not noOp) is present only when noOp is non-null. 4xx/5xx returned, 2xx errors reported; 401/403 adds _hint; readBefore/readAfter carry the same guidance. UNIFI_WRITE_POLICY=deny, family:connector=deny, or the route's area deny (family:network/protect/mobility/carrier/innerspace=deny) refuses writes; any area deny also refuses unclassified routes. Writes are never auto-retried on 429. Under dry-run policy no write is sent; status:"dry_run", body:{dryRun,sent,message,preview:{method,path,params,body}}. Site Manager spec limits: 25 s/request, 100 requests/min/console, 10 MB response body, firmware 5.0.3+.

        Args:
            host: Console name or id: the short name from list_hosts (data[].reportedState.hostname or
                reportedState.name, case-insensitive, e.g. "my-console") or the long data[].id
                (MAC:numericId composite). One console serves both Network and Protect.
            path: Path AFTER /proxy/, e.g. 'network/integration/v1/sites/{site_id}/networks'. Mapped
                routes carry their routeClass; unmapped routes relay as routeClass "unclassified".
                An ordinary GET relays even while an area write opt-out is active. A GET of a
                state-changing route (protect/api/cameras/{id}/enable-control,
                protect/api/cameras/{id}/disable-control, protect/api/edge-recording/{id}/prepare
                or protect/api/cases/{id}/export/prepare) is a write: it follows the area write
                opt-outs, family:connector=deny, read-only mode and dry-run, and is sent
                once. Mutations on
                unclassified routes are refused only while an area write opt-out is active, with
                the refusal naming its variable. Use the {site} (slug) or {site_id} (UUID)
                placeholder for the site segment; '..', %-encoding and control characters are
                rejected.
            site: Site name or UUID. Required only when path contains '{site}' (slug) or '{site_id}'
                (UUID); the server substitutes it.
            body: JSON body sent verbatim to the target route. Shape = that route's spec schema (e.g.
                Network 11.1.61 for network/integration/v1). Optional for DELETE.
                Omit to send no body; an explicit null is sent as the JSON body null.
                Free-form JSON object; the caller-chosen route determines its shape.
            confirm: Ignored; accepted for backward compatibility. The call executes immediately when
                made unless the operator opted in to dry-run policy (then nothing is sent upstream and
                a preview of the request is returned).
            scope: Optional 'device'|'site'|'global'. Cross-checked against path: 'device' rejects
                global-setting routes; 'site'/'global' reject /rest|/stat/device.
            params: Optional query-string parameters sent with the write (and with the
                read-before/read-after GET for PUT/PATCH/DELETE), e.g. the
                sourceFirewallZoneId/destinationFirewallZoneId of an Integration ordering route.
                Free-form JSON object; the caller-chosen route determines its shape.

        """
        client, registry = deps_fn()
        return await connector.connector_write(
            client,
            registry,
            host,
            "DELETE",
            path,
            site=site,
            body=body,
            params=params,
            confirm=confirm,
            scope=scope,
            write_enabled=switches.connector_writes_enabled(),
        )

    return {
        "fabric_connector_get": fabric_connector_get,
        "fabric_connector_post": fabric_connector_post,
        "fabric_connector_put": fabric_connector_put,
        "fabric_connector_patch": fabric_connector_patch,
        "fabric_connector_delete": fabric_connector_delete,
    }
