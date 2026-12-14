"""The carrier family registrar: its tool wrappers, in registration order (the family-owned layout).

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
from pydantic import Field

from ...shared_shapes._shared import _nullable_default
from ...tool_annotations import READ_ONLY, WRITE
from . import carrier_fabric


def register(mcp: FastMCP, deps_fn: Callable[..., Any]) -> dict[str, Callable[..., Any]]:
    """Register the carrier_fabric tool wrappers moved from server.py, in order.

    Returns the registered wrapper functions by name; server.py re-exports them.
    """

    @mcp.tool(annotations=READ_ONLY)
    async def list_carrier_subscribers(
        plan_id: str | None = None,
        suspended: bool | None = None,
        sort: str | None = None,
        key_label: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        """List Carrier / ISP Fabric subscribers visible to the authenticated ISP key.

        Returns {data, _count} and the first page's envelope fields; several keys put
        envelopes under byKey, annotate records with _keyLabel, and report per-key
        errors. incomplete/incompleteReason appear when a drain stops early. A bare-array
        page is returned as an array; an object without a data array raises.
        Spec-conformance tested only, without live Carrier.

        Default drains every cursor page. limit requests that many subscribers, or all
        available if fewer exist, gathered in native pages up to the spec maximum 500;
        the full final page can exceed limit to preserve its native continuation;
        _pageSize reports requested count, actual sent sizes per request,
        observed effective size and returned count. cursor selects the
        starting meta.nextCursor; alone, it fetches one page with its native meta
        continuation. With several keys, limit/cursor needs key_label.

        Args:
            plan_id: Optional service-plan UUID from list_carrier_service_plans (id).
                Example: "3fa85f64-5717-4562-b3fc-2c963f66afa6".
            suspended: Optional filter: true for suspended, false for active. Example: false.
            sort: createdAt|-createdAt|name|-name|subscriberNumber|-subscriberNumber.
                Example: "-createdAt".
            key_label: Configured API-key label from list_configured_api_keys; omit to
                aggregate all keys. Required with limit/cursor and several keys.
                Example: "primary".
            limit: Requested subscriber count, gathered in batches up to 500. Example: `100`.
            cursor: Raw meta.nextCursor for one verbatim page, or the returned opaque
                _continuation string preserving physical size when changing the requested limit.
                Example: the token from the previous response.
        """
        client, _ = deps_fn()
        return await carrier_fabric.list_carrier_subscribers(
            client,
            plan_id=plan_id,
            suspended=suspended,
            sort=sort,
            key_label=key_label,
            limit=limit,
            cursor=cursor,
        )

    @mcp.tool(annotations=READ_ONLY)
    async def get_carrier_subscriber(
        subscriber_id: str,
        key_label: str | None = None,
    ) -> dict[str, Any]:
        """Get one Carrier / ISP Fabric subscriber by ID.

        Spec-conformance tested only (not against a live Carrier Fabric).
        Returns the upstream response object verbatim: the Subscriber under data beside
        httpStatusCode and traceId; an unknown id surfaces the upstream
        subscriber_not_found (404) verbatim.

        Example call (get_carrier_subscriber):
            {"subscriber_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6"}

        Args:
            subscriber_id: Carrier Fabric subscriber UUID. Get it from list_carrier_subscribers (id).
            key_label: Optional configured API-key label (see list_configured_api_keys). Omit to use
                whichever configured key owns the object: every key is tried and the first that answers
                is used.
        """
        client, _ = deps_fn()
        return await carrier_fabric.get_carrier_subscriber(
            client, subscriber_id, key_label=key_label
        )

    @mcp.tool(annotations=READ_ONLY)
    async def list_carrier_service_plans(
        key_label: str | None = None,
    ) -> dict[str, Any]:
        """List the Carrier / ISP Fabric service plans for the authenticated organization.

        Returns the upstream body verbatim ({data, httpStatusCode, traceId, ...}) plus _count; with
        several keys {data, _count, byKey} plus errors.

        Spec-conformance tested only (not against a live Carrier Fabric).
        Not query-
        paginated by the API; the full set is returned under data (the upstream key), with the
        additive _count.

        Args:
            key_label: Optional configured API-key label (see list_configured_api_keys). Omit to cover
                every configured key: results are merged, each record carries an additive _keyLabel, and
                a key that fails is reported under errors.
        """
        client, _ = deps_fn()
        return await carrier_fabric.list_carrier_service_plans(client, key_label=key_label)

    @mcp.tool(annotations=READ_ONLY)
    async def get_carrier_service_plan(
        plan_id: str,
        key_label: str | None = None,
    ) -> dict[str, Any]:
        """Get one Carrier / ISP Fabric service plan by ID.

        Spec-conformance tested only (not against a live Carrier Fabric).
        Returns the upstream response object verbatim: the ServicePlan under data beside
        httpStatusCode and traceId. An unknown id
        surfaces the upstream service_plan_not_found (404) verbatim.

        Example call (get_carrier_service_plan):
            {"plan_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6"}

        Args:
            plan_id: Carrier Fabric service-plan UUID. Get it from list_carrier_service_plans (id).
            key_label: Optional configured API-key label (see list_configured_api_keys). Omit to use
                whichever configured key owns the object: every key is tried and the first that answers
                is used.
        """
        client, _ = deps_fn()
        return await carrier_fabric.get_carrier_service_plan(client, plan_id, key_label=key_label)

    @mcp.tool(annotations=WRITE)
    async def create_carrier_subscriber(
        subscriber_number: str,
        name: str | None = None,
        email: str | None = None,
        notes: str | None = None,
        service_address: str | None = Field(default_factory=lambda: carrier_fabric._UNSET),
        plan_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        confirm: bool = False,
        key_label: str | None = None,
    ) -> dict[str, Any]:
        """Create a Carrier subscriber (POST /v1/carrier/subscribers). subscriber_number is required, 1–32 characters. Optional name/email/notes/service_address have UTF-8 byte limits 128/255/4096/1024; plan_id is a UUID and metadata is an object. UNIFI_WRITE_EXCEPTIONS entry family:carrier=deny or UNIFI_WRITE_POLICY=deny refuses the guarded write. Returns status:"created", changed {from:null,to}, subscriber as the full 201 envelope when present, and verbatim response. Dry-run sends nothing and returns status:"dry_run", subscriber:null and a method/path/params/body preview. Spec-conformance tested, not live.

        Under dry-run policy nothing is sent; returns {status: "dry_run", subscriber: null, response: {status: "dry_run", dryRun: true, sent: false, message, preview: {method, path, params, body}}}.

        Args:
            subscriber_number: Unique subscriber number, 1-32 chars. REQUIRED (body field
                subscriberNumber: string).
            name: Subscriber display name. Optional (body field name: string).
            email: Subscriber email. Optional (body field email: string(email)).
            notes: Free-text notes. Optional (body field notes: string).
            service_address: Free-text service address (a string, per the spec), at most 1024
                bytes of UTF-8. Optional (body field serviceAddress: string).
            plan_id: Carrier Fabric service-plan UUID. Get it from list_carrier_service_plans (id).
            metadata: Optional profile key/values (body field metadata: object); its serialized
                JSON may be at most 8192 bytes of UTF-8, as the spec states.
                Free-form JSON object; arbitrary metadata properties are passed unchanged.
            confirm: Ignored. The call runs when made; there is no confirmation step.
            key_label: Optional configured API-key label (see list_configured_api_keys). With one key,
                omit it. With several keys: when plan_id is given and key_label is omitted, the
                subscriber is created under the key that owns that plan; otherwise pass the label
                of the organization that should own the subscriber (omitting it fails fast listing
                the configured labels, it never picks the first key).
        """
        service_address = _nullable_default(service_address, carrier_fabric._UNSET)
        client, _ = deps_fn()
        return await carrier_fabric.create_carrier_subscriber(
            client,
            subscriber_number,
            name=name,
            email=email,
            notes=notes,
            service_address=service_address,
            plan_id=plan_id,
            metadata=metadata,
            confirm=confirm,
            key_label=key_label,
        )

    @mcp.tool(annotations=WRITE)
    async def update_carrier_subscriber(
        subscriber_id: str,
        subscriber_number: str | None = None,
        name: str | None = Field(default_factory=lambda: carrier_fabric._UNSET),
        email: str | None = Field(default_factory=lambda: carrier_fabric._UNSET),
        notes: str | None = Field(default_factory=lambda: carrier_fabric._UNSET),
        service_address: str | None = Field(default_factory=lambda: carrier_fabric._UNSET),
        plan_id: str | None = Field(default_factory=lambda: carrier_fabric._UNSET),
        metadata: dict[str, Any] | None = Field(  # noqa: B008 — distinguish omission from null
            default_factory=lambda: carrier_fabric._UNSET
        ),
        confirm: bool = False,
        key_label: str | None = None,
        clear_fields: list[str] | None = None,
    ) -> dict[str, Any]:
        """Update a Carrier subscriber (PATCH .../subscribers/{id}). Partial update: provide at least one field; omitted fields stay unchanged. subscriber_number is 1–32 trimmed characters. name, email, notes and service_address are limited to 128/255/4096/1024 UTF-8 bytes. Explicit null or clear_fields clears name, email, notes, serviceAddress or planId; subscriberNumber cannot be cleared. metadata=null leaves it unchanged (alone it is a no-op); use {} to empty it. Reads before writing, skips a matching no-op, then verifies using a matching write response or a fallback GET. family:carrier=deny refuses before the read; UNIFI_WRITE_POLICY=deny also blocks. Returns status:"updated" / status:"no_op" / status:"dry_run", changed {from,to}, full subscriber envelope, verbatim response and verified; failed fallback GET gives verified:null and readAfterError. Spec-conformance tested, not live.

        Under dry-run policy nothing is sent; returns {status: "dry_run", subscriber (the record read first), response: {status: "dry_run", dryRun: true, sent: false, message, preview: {method, path, params, body}}}.

        Args:
            subscriber_id: Carrier Fabric subscriber UUID. Get it from list_carrier_subscribers (id).
            subscriber_number: Unique subscriber number, 1-32 chars. Optional (body field
                subscriberNumber: string).
            name: Subscriber display name, non-empty after trimming (the spec rejects a blank name;
                clear it with explicit null or clear_fields). Optional (body field name: string).
            email: Subscriber email. Optional (body field email: string(email)).
            notes: Free-text notes. Optional (body field notes: string).
            service_address: Free-text service address (a string, per the spec), at most 1024
                bytes of UTF-8. Optional (body field serviceAddress: string).
            plan_id: Carrier Fabric service-plan UUID. Get it from list_carrier_service_plans (id).
            metadata: Optional replacement metadata object (body field metadata); it replaces the
                whole document, so pass {} to empty it. Explicit metadata=null alone is a no-op;
                null is forwarded only alongside another change and leaves metadata unchanged.
                Omission leaves metadata unchanged. A subscriber with no metadata reads back
                without the key (the spec omits it), which counts as {}: metadata={} on it is a no-op.
                Its serialized JSON may be at most 8192 bytes of UTF-8, as the spec states.
                Free-form JSON object; arbitrary metadata properties are passed unchanged.
            confirm: Ignored. The call runs when made; there is no confirmation step.
            key_label: Optional configured API-key label (see list_configured_api_keys). Omit to use
                whichever configured key owns the object: every key is tried and the first that answers
                is used.
            clear_fields: Optional list of fields to clear by sending JSON null: any of "name",
                "email", "notes", "service_address", "plan_id". A field named here must not also be
                given a value. Omit to clear nothing (the default; existing behaviour).
                Shape: ('name'|'email'|'notes'|'service_address'|'plan_id')[]
        """
        name = _nullable_default(name, carrier_fabric._UNSET)
        email = _nullable_default(email, carrier_fabric._UNSET)
        notes = _nullable_default(notes, carrier_fabric._UNSET)
        service_address = _nullable_default(service_address, carrier_fabric._UNSET)
        plan_id = _nullable_default(plan_id, carrier_fabric._UNSET)
        metadata = _nullable_default(metadata, carrier_fabric._UNSET)
        client, _ = deps_fn()
        kwargs: dict[str, Any] = {"confirm": confirm, "key_label": key_label}
        clearable = ("name", "email", "notes", "service_address", "plan_id")
        given = {
            "name": name,
            "email": email,
            "notes": notes,
            "service_address": service_address,
            "plan_id": plan_id,
        }
        for field in clear_fields or []:
            if field not in clearable:
                raise ValueError(
                    f"clear_fields: {field!r} cannot be cleared. Clearable fields (sent as JSON null): "
                    f"{', '.join(clearable)}. subscriber_number cannot be cleared, and metadata is not "
                    "cleared by null (pass metadata={} to empty it)."
                )
            if given[field] is not carrier_fabric._UNSET and given[field] is not None:
                raise ValueError(
                    f"clear_fields names {field!r} but a value was also given for it: pass one or the "
                    "other."
                )
            kwargs[field] = None
        # Preserve omitted fields separately from explicit JSON null clears.
        if subscriber_number is not None:
            kwargs["subscriber_number"] = subscriber_number
            kwargs["_preserve_subscriber_number"] = True
        if name is not carrier_fabric._UNSET:
            kwargs["name"] = name
        if email is not carrier_fabric._UNSET:
            kwargs["email"] = email
        if notes is not carrier_fabric._UNSET:
            kwargs["notes"] = notes
        if service_address is not carrier_fabric._UNSET:
            kwargs["service_address"] = service_address
        if plan_id is not carrier_fabric._UNSET:
            kwargs["plan_id"] = plan_id
        if metadata is not carrier_fabric._UNSET:
            kwargs["metadata"] = metadata
        return await carrier_fabric.update_carrier_subscriber(client, subscriber_id, **kwargs)

    @mcp.tool(annotations=WRITE)
    async def attach_carrier_subscriber_host(
        subscriber_id: str,
        host_id: str,
        confirm: bool = False,
        key_label: str | None = None,
    ) -> dict[str, Any]:
        """Attach or re-link a subscriber gateway host (PUT .../subscribers/{id}/host). host_id must belong to the same ISP organization. Body: {hostId: host_id}. Reads before writing, skips an already linked host, then verifies using a matching write response or a fallback GET. family:carrier=deny refuses before the read; UNIFI_WRITE_POLICY=deny also blocks. Returns status:"attached" / status:"no_op" / status:"dry_run", changed, _prev_host_id from prevHostId, full subscriber envelope, verbatim response and verified. Failed fallback GET gives verified:null and readAfterError. Dry-run sends nothing and previews method, path, params and body. Spec-conformance tested, not live.

        Under dry-run policy nothing is sent; returns {status: "dry_run", subscriber (the record read first), response: {status: "dry_run", dryRun: true, sent: false, message, preview: {method, path, params, body}}}.

        Args:
            subscriber_id: Carrier Fabric subscriber UUID. Get it from list_carrier_subscribers (id).
            host_id: Gateway host id (Site Manager) in the same ISP org. Get it from list_hosts (id).
            confirm: Ignored. The call runs when made; there is no confirmation step.
            key_label: Optional configured API-key label (see list_configured_api_keys). Omit to use
                whichever configured key owns the object: every key is tried and the first that answers
                is used.
        """
        client, _ = deps_fn()
        return await carrier_fabric.attach_carrier_subscriber_host(
            client, subscriber_id, host_id, confirm=confirm, key_label=key_label
        )

    @mcp.tool(annotations=WRITE)
    async def detach_carrier_subscriber_host(
        subscriber_id: str,
        confirm: bool = False,
        key_label: str | None = None,
    ) -> dict[str, Any]:
        """Detach a subscriber gateway host (DELETE .../subscribers/{id}/host). The gateway is unlinked until attach_carrier_subscriber_host is called. Reads before writing, skips if no host is attached, then verifies using a matching write response or a fallback GET. family:carrier=deny refuses before the read; UNIFI_WRITE_POLICY=deny also blocks. Returns status:"detached" / status:"no_op" / status:"dry_run", changed, _prev_host_id from prevHostId, full subscriber envelope, verbatim response and verified. Failed fallback GET gives verified:null and readAfterError. Dry-run sends nothing and previews method, path, params and body. Spec-conformance tested, not live.

        Consequence: the gateway is unlinked until attached again.

        Under dry-run policy nothing is sent; returns {status: "dry_run", subscriber (the record read first), response: {status: "dry_run", dryRun: true, sent: false, message, preview: {method, path, params, body}}}.

        Args:
            subscriber_id: Carrier Fabric subscriber UUID. Get it from list_carrier_subscribers (id).
            confirm: Ignored. The call runs when made; there is no confirmation step.
            key_label: Optional configured API-key label (see list_configured_api_keys). Omit to use
                whichever configured key owns the object: every key is tried and the first that answers
                is used.
        """
        client, _ = deps_fn()
        return await carrier_fabric.detach_carrier_subscriber_host(
            client, subscriber_id, confirm=confirm, key_label=key_label
        )

    @mcp.tool(annotations=WRITE)
    async def assign_carrier_subscriber_plan(
        subscriber_id: str,
        plan_id: str,
        confirm: bool = False,
        key_label: str | None = None,
    ) -> dict[str, Any]:
        """Assign a service plan (PUT .../subscribers/{id}/plan) with body {planId: plan_id}, where plan_id is a UUID from list_carrier_service_plans. An unknown or archived plan is rejected upstream. Reads before writing, skips if already on this plan, then verifies using a matching write response or a fallback GET. family:carrier=deny refuses before the read; UNIFI_WRITE_POLICY=deny also blocks. Returns status:"assigned" / status:"no_op" / status:"dry_run", changed, full subscriber envelope, verbatim response and verified. Failed fallback GET gives verified:null and readAfterError. Dry-run sends nothing and previews method, path, params and body. Spec-conformance tested, not live.

        Under dry-run policy nothing is sent; returns {status: "dry_run", subscriber (the record read first), response: {status: "dry_run", dryRun: true, sent: false, message, preview: {method, path, params, body}}}.

        Args:
            subscriber_id: Carrier Fabric subscriber UUID. Get it from list_carrier_subscribers (id).
            plan_id: Carrier Fabric service-plan UUID. Get it from list_carrier_service_plans (id).
            confirm: Ignored. The call runs when made; there is no confirmation step.
            key_label: Optional configured API-key label (see list_configured_api_keys). Omit to use
                whichever configured key owns the object: every key is tried and the first that answers
                is used.
        """
        client, _ = deps_fn()
        return await carrier_fabric.assign_carrier_subscriber_plan(
            client, subscriber_id, plan_id, confirm=confirm, key_label=key_label
        )

    @mcp.tool(annotations=WRITE)
    async def suspend_carrier_subscriber(
        subscriber_id: str,
        reason: str | None = None,
        confirm: bool = False,
        key_label: str | None = None,
    ) -> dict[str, Any]:
        """Suspend a subscriber (POST .../subscribers/{id}/suspend); service stops until resume_carrier_subscriber. Optional reason is sent as {reason} and recorded on the subscriber. Reads before writing; skips only if already suspended and no new reason differs, then verifies using a matching write response or a fallback GET. family:carrier=deny refuses before the read; UNIFI_WRITE_POLICY=deny also blocks. Returns status:"suspended" / status:"no_op" / status:"dry_run", changed (suspended and suspendReason when sent), full subscriber envelope, verbatim response and verified. Failed fallback GET gives verified:null and readAfterError. Dry-run sends nothing and previews method, path, params and body. Spec-conformance tested, not live.

        Consequence: subscriber service stops until resumed.

        Under dry-run policy nothing is sent; returns {status: "dry_run", subscriber (the record read first), response: {status: "dry_run", dryRun: true, sent: false, message, preview: {method, path, params, body}}}.

        Args:
            subscriber_id: Carrier Fabric subscriber UUID. Get it from list_carrier_subscribers (id).
            reason: Optional suspension reason, max 1024 chars (spec body reason).
            confirm: Ignored. The call runs when made; there is no confirmation step.
            key_label: Optional configured API-key label (see list_configured_api_keys). Omit to use
                whichever configured key owns the object: every key is tried and the first that answers
                is used.
        """
        client, _ = deps_fn()
        return await carrier_fabric.suspend_carrier_subscriber(
            client, subscriber_id, reason=reason, confirm=confirm, key_label=key_label
        )

    @mcp.tool(annotations=WRITE)
    async def resume_carrier_subscriber(
        subscriber_id: str,
        confirm: bool = False,
        key_label: str | None = None,
    ) -> dict[str, Any]:
        """Resume a subscriber (POST .../subscribers/{id}/resume); service is restored. Reads before writing, skips if not suspended, then verifies using a matching write response or a fallback GET. family:carrier=deny refuses before the read; UNIFI_WRITE_POLICY=deny also blocks. Returns status:"resumed" / status:"no_op" / status:"dry_run", changed, full subscriber envelope, verbatim response and verified. Failed fallback GET gives verified:null and readAfterError. Dry-run sends nothing and previews method, path, params and body. Spec-conformance tested, not live.

        Consequence: subscriber service is restored.

        Under dry-run policy nothing is sent; returns {status: "dry_run", subscriber (the record read first), response: {status: "dry_run", dryRun: true, sent: false, message, preview: {method, path, params, body}}}.

        Args:
            subscriber_id: Carrier Fabric subscriber UUID. Get it from list_carrier_subscribers (id).
            confirm: Ignored. The call runs when made; there is no confirmation step.
            key_label: Optional configured API-key label (see list_configured_api_keys). Omit to use
                whichever configured key owns the object: every key is tried and the first that answers
                is used.
        """
        client, _ = deps_fn()
        return await carrier_fabric.resume_carrier_subscriber(
            client, subscriber_id, confirm=confirm, key_label=key_label
        )

    return {
        "list_carrier_subscribers": list_carrier_subscribers,
        "get_carrier_subscriber": get_carrier_subscriber,
        "list_carrier_service_plans": list_carrier_service_plans,
        "get_carrier_service_plan": get_carrier_service_plan,
        "create_carrier_subscriber": create_carrier_subscriber,
        "update_carrier_subscriber": update_carrier_subscriber,
        "attach_carrier_subscriber_host": attach_carrier_subscriber_host,
        "detach_carrier_subscriber_host": detach_carrier_subscriber_host,
        "assign_carrier_subscriber_plan": assign_carrier_subscriber_plan,
        "suspend_carrier_subscriber": suspend_carrier_subscriber,
        "resume_carrier_subscriber": resume_carrier_subscriber,
    }
