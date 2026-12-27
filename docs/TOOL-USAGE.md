# Tool usage details

Each tool description stays within 1,200 characters. Server instructions stay within 2,048
characters. These release budgets keep the catalog compact; parameter schemas carry the
request shapes. This reference preserves the detailed workflows and examples.

## Tool annotations

Every tool advertises four MCP annotation hints, derived from its upstream routes and whether
it reads local state.

- Read tools: `readOnlyHint: true` and `destructiveHint: false`. They change nothing, so a
  client that confirms destructive tools does not prompt before a read.
- Write, action, delete and connector-relay tools: `readOnlyHint: false` and
  `destructiveHint: true`. No write is advertised as non-destructive: a create or update can
  replace live configuration, and an action can have physical effects. Delete and
  physical-action tools also state their effect in a `Consequence:` line of their description.
- `fabric_connector_get` is the one exception among reads: it can relay a state-changing GET, so it
  is annotated `readOnlyHint: false`, `destructiveHint: true` and `idempotentHint: false`.
- `idempotentHint` is true for reads and for writes whose only upstream verb is PUT or
  DELETE; `openWorldHint` is false for local-state tools (`list_configured_api_keys`,
  `get_event_stream_status`, `search_tools`, `describe_tool`, `list_tool_families`) and true for tools that reach UniFi.

`UNIFI_WRITE_POLICY=deny` is opt-in (the default policy is `allow`). At startup it hides every tool that
is not annotated `readOnlyHint: true` (except `fabric_connector_get`) from `tools/list`, discovery search, descriptions
and family counts, after the family allowlist and the exclusions (`UNIFI_EXCLUDE`). The
read discovery meta-tools stay available; `call_write_tool` is hidden. A hidden write
called by name is still refused and audited before any upstream call. The mixed
`fabric_connector_get` relay (annotated as a write because it can relay a state-changing GET)
stays listed, but a call to a known state-changing GET
route (see `fabric_connector_get` for all four registered action GETs) is refused at call time.

Writes are enabled by default; each area has its own write opt-out:

<!-- BEGIN GENERATED: write-switches -->
- `family:network=deny`: the write tools of `network`, `firewall`, `clients`, `devices`, `vpn`, `hotspot`, `statistics` and every write request to its console routes, the connector relay included
- `family:protect=deny`: the write tools of `protect` and every write request to its console routes, the connector relay included
- `family:mobility=deny`: the write tools of `mobility` and every write request to its console routes, the connector relay included
- `family:carrier=deny`: the write tools of `carrier` and every write request to its console routes, the connector relay included
- `family:innerspace=deny`: the write tools of `innerspace` and every write request to its console routes, the connector relay included
- `family:connector=deny`: the connector relay's write tools and the typed tools it also governs
Each is one entry of `UNIFI_WRITE_EXCEPTIONS` (unset by default: every write allowed); `dry-run` in place of `deny` previews the same writes instead of refusing them.
<!-- END GENERATED -->

A `deny` entry hides its
area's write tools the same way, so `tools/list` and discovery offer only tools that
can run; a hidden write called by name is refused with the entry as its reason and
audited. With `UNIFI_WRITE_EXCEPTIONS=family:connector=deny` the server also hides the typed write tools
that relay through the connector (for example `update_device_radio`, `start_spectrum_scan`,
`reboot_protect_device`), not only the four relay writes.

<!-- BEGIN GENERATED: tool-mode-defaults -->
Defaults: `UNIFI_TOOL_MODE=discovery` (modes `full`, `discovery`, `codemode`), `UNIFI_FAMILY_ALLOW` unset (every family except `carrier`; opt in with `UNIFI_FAMILY_ALLOW=default,carrier` or `UNIFI_FAMILY_ALLOW=all`), `UNIFI_EXCLUDE` unset, `UNIFI_WRITE_POLICY` unset (`allow`). Discovery mode advertises 5 meta-tools (`call_read_tool`, `call_write_tool`, `describe_tool`, `list_tool_families`, `search_tools`), or 4 with `UNIFI_WRITE_POLICY=deny`.
<!-- END GENERATED -->

<!-- BEGIN GENERATED: tool-mode-choices -->
Empty or whitespace-only `UNIFI_TOOL_MODE` uses the default; any value other than `full`, `discovery`, `codemode` fails startup with an error naming `UNIFI_TOOL_MODE` and the valid choices.
<!-- END GENERATED -->

## Server workflows

UniFi Fabric MCP Server — manages UniFi network infrastructure via the Ubiquiti
Site Manager (Fabric) API.

By default (`UNIFI_TOOL_MODE=discovery`) the server advertises the discovery meta-tools listed
in the defaults above. Find a tool with `search_tools`, inspect it with `describe_tool`, and run it
with `call_read_tool` or `call_write_tool` (`name` plus the `arguments` shown in the examples
here). Set `UNIFI_TOOL_MODE=full` to advertise every tool for direct calls.

## Key Concepts
- **Host**: A UniFi console/gateway (UDM Pro, UDR, UCG, etc.). Each host runs one or
  more applications (Network, Protect, Access).
- **Site**: A logical network partition within a host. Most single-console setups have
  one site called "Default".
- Both `host` and `site` parameters accept human-readable names OR IDs. Prefer names.
- **Device** (in UniFi terminology): network infrastructure hardware — APs, switches,
  gateways. Managed via `list_site_devices`, `get_device`, etc. Protect cameras and sensors have
  their own tools (`list_cameras`, `list_sensors`).
- **Client**: an end-user device connected to the network (laptop, phone, IoT device).
  Managed via `list_clients`, `get_client`, `block_client`, etc. Do not confuse devices
  (infrastructure) with clients (end-users).

## Getting Started
1. Call `list_hosts` to discover available consoles. Note the short console name
   (`data[].reportedState.hostname`, e.g. "MyConsole"); the long `data[].id` also works.
2. Call `list_local_sites(host="MyConsole")` to discover that console's sites. Note the site name
   (e.g., "Default"). `list_sites` is the cross-console Site Manager overview.
3. Pass these names to any per-host tool: `list_networks(host="MyConsole", site="Default")`.

## Firewall Rule Hierarchy
UniFi has three distinct firewall systems — use the right one for your use case:
1. **Zone-based Firewall Policies** (`list_firewall_policies`, `create_firewall_policy`, `update_firewall_policy`, ...): the modern,
   recommended approach. Rules are scoped between firewall zones. Use
   `list_firewall_zones_proxy` to discover zones and their IDs first: system zones carry the
   names the controller returns (e.g. Internal, External, Gateway, Vpn, Hotspot, Dmz), so match
   names case-insensitively; every tool takes the zone id, never the name.
2. **ACL Rules** (`list_acl_rules`, `create_acl_rule`, `update_acl_rule`, ...): network-layer access control lists,
   typically used for intra-VLAN traffic filtering between networks.
3. **Classic Firewall Rules** (`list_firewall_rules`, `get_firewall_rule`, `create_firewall_rule`): legacy
   iptables-style rules. `list_firewall_rules` and `get_firewall_rule` are read-only, while `create_firewall_rule` is a registered write tool using the Early Access route; prefer zone-based policies for new rules.

When asked to "add a firewall rule", default to zone-based firewall policies unless the
user specifically asks for ACL rules or classic rules.

## Tool Organization
<!-- BEGIN GENERATED: family-names -->
The 13 families are `carrier`, `clients`, `connector`, `devices`, `firewall`, `hotspot`, `innerspace`, `mobility`, `network`, `protect`, `site_manager`, `statistics`, `vpn`.
<!-- END GENERATED -->

- A deployment may set `UNIFI_FAMILY_ALLOW` (an allowlist) or `family:<id>` entries of
  `UNIFI_EXCLUDE` to select among the families above; unset (default) advertises every
  family. `firewall` is assigned by route.
- **Network**: application info, local sites, networks/VLANs, WiFi broadcasts, WAN interfaces
- **Switching**: LAGs, MC-LAG domains, switch stacks
- **Port Forwarding**: `list_port_forwards`, `create_port_forward`,
  `update_port_forward`, `delete_port_forward`
- **Firewall**: policies, zones, ACL rules, ordering
- **DNS & Traffic**: DNS policies, traffic rules, traffic matching lists, traffic routes
- **Traffic Routes**: `list_traffic_routes`, `create_traffic_route`,
  `update_traffic_route`, `delete_traffic_route`
- **Traffic Rules** (legacy, read only): `list_traffic_rules` reads rules carried over
  from earlier Network versions; the console does not implement creating, changing or
  deleting them
- **Traffic Matching Lists**: `list_traffic_matching_lists`,
  `create_traffic_matching_list`, `update_traffic_matching_list`,
  `delete_traffic_matching_list`
- **Dynamic DNS**: `list_dynamic_dns`, `get_dynamic_dns`, `create_dynamic_dns`,
  `update_dynamic_dns`, `delete_dynamic_dns`
- **Settings**: `list_settings`, `get_setting`, `update_setting`
- **WLAN**: `list_wlan_configs`, `get_wlan_config`, `update_wlan_config`,
  `list_wlan_groups`, `get_wlan_group`
- **Clients & Devices**: list/search connected clients, device stats,
  adoption, block/unblock clients
- **Device Stats**: `list_device_stats`, `list_active_clients_stats`, `get_device_statistics`,
  `get_site_statistics`, `get_system_info`,
  `get_client_link_diagnostics` (per-client link/policy diagnostics),
  `get_device_port_state` (switch port/PoE/optics/LLDP telemetry),
  `get_device_stp_state` (per-device + per-port STP/RSTP state)
- **History**: `list_client_sessions` (~90d session history), `get_historical_stats`
  (bucketed minute/5minutes/hourly/daily/monthly/archive reports), `list_known_clients`
  (per-site roster incl. offline)
- **Device Management**: adopt, unadopt, restart, upgrade, locate, execute actions,
  `forget_device` (remove adopted or pending devices from the controller by MAC)
- **Protect**: cameras, chimes, lights, sensors, viewers, liveviews, NVR, snapshots, PTZ control,
  `list_protect_events` (historical motion/smart-detect/sensor events, limited by the NVR's retention),
  face/vehicle recognition — `list_recognition_groups`, `get_recognition_group_counts`,
  `get_recognition_group_image`, `list_recognition_detections`, `get_thumbnail`
- **Protect alarm/arm & accessories** (published Protect Integration API, host only): arm
  profiles — `list_arm_profiles`, `get_arm_profile`, `create_arm_profile`,
  `update_arm_profile`, `delete_arm_profile`, `update_arm_profile_settings`,
  `enable_arm`, `disable_arm`; sirens — `list_sirens`, `get_siren`, `update_siren`,
  `siren_play`, `siren_stop`, `siren_test_sound`; fobs — `list_fobs`, `get_fob`,
  `update_fob`; relays — `list_relays`, `get_relay`, `update_relay`,
  `relay_activate_output`; speakers — `list_speakers`, `get_speaker`,
  `update_speaker`, `speaker_test_sound`; bridges — `list_bridges`, `get_bridge`,
  `update_bridge`; link stations — `list_link_stations`, `get_link_station`,
  `update_link_station`; alarm hubs — `list_alarm_hubs`, `get_alarm_hub`,
  `update_alarm_hub`, `alarm_hub_trigger_output`; Protect users —
  `list_protect_users`, `get_protect_user`; ULP (UniFi account) users —
  `list_ulp_users`, `get_ulp_user`; application metadata —
  `get_protect_application_info`; POS overlay ingestion — `pos_ingest_transaction`.
  Write/action tools honor the UNIFI_WRITE_EXCEPTIONS entry family:protect=deny (writes on by default); the confirm
  argument is accepted and ignored. Live-stream
  collectors — `collect_protect_events`, `collect_protect_device_changes` —
  bounded-window REST polls that return new events / device add-remove-modify
  changes in one call. A persistent Protect WebSocket subscription
  (/v1/subscribe/devices, /v1/subscribe/events) is NOT available over the Fabric
  cloud connector (a unary request/response relay — verified: an upgrade GET
  returns 404, never 101); use the collectors for live-ish data, or local console
  access for a true persistent stream.
- **InnerSpace**: floor-plan project geometry — walls, placed devices (with 3D
  mounting heights), per-floor plans, product/material dictionaries
- **VPN**: VPN servers (full CRUD), site-to-site tunnels (full CRUD),
  RADIUS profiles (list/get/create/update/delete) and RADIUS accounts
  (create/update/delete). The Network Integration API publishes only
  the list operations, so reads use it while writes use the routes the controller
  UI uses: VPN servers and site-to-site tunnels are Classic networkconf records
  (purpose remote-user-vpn / site-vpn; ids from the list tools or the Classic _id
  both work), and create_radius_profile posts Classic rest/radiusprofile. WAN
  updates (update_wan_interface) likewise write the Classic networkconf record of
  purpose wan, and device-tag reads and writes use the v2 device-tags route.
- **Hotspot**: voucher management, operators
- **ISP Metrics**: WAN health metrics (use interval='5m' or '1h')
- **Fleet**: cross-host device search, fleet summary, site comparison
- **Carrier / ISP Fabric** (org-scoped, no host/site): `list_carrier_subscribers`,
  `get_carrier_subscriber`, `list_carrier_service_plans`, `get_carrier_service_plan`,
  `create_carrier_subscriber`, `update_carrier_subscriber`,
  `attach_carrier_subscriber_host`, `detach_carrier_subscriber_host`,
  `assign_carrier_subscriber_plan`, `suspend_carrier_subscriber`,
  `resume_carrier_subscriber`. Disabled by default; opt in with
  `UNIFI_FAMILY_ALLOW=default,carrier`, `UNIFI_FAMILY_ALLOW=all`, or an explicit allowlist
  including `carrier` (see [Opting in to Carrier Fabric](CONFIGURATION.md#opting-in-to-carrier-fabric)).
  Identity: org-scoped via API key (no host/site). Once enabled, writes follow
  `UNIFI_WRITE_POLICY` (`allow` by default) and `UNIFI_WRITE_EXCEPTIONS` (add
  `family:carrier=deny` for read-only Carrier Fabric) and `UNIFI_EXCLUDE` applies as usual.
  A `confirm` argument is ignored. Spec-conformance tested only (not against a live Carrier
  Fabric).
- **InnerSpace writes** (`clean_innerspace_storage`, `create_innerspace_plan`, ...): enabled by
  default; add `family:innerspace=deny` to `UNIFI_WRITE_EXCEPTIONS` to refuse every InnerSpace write,
  the connector relay included. Reads are unaffected.
- **Fabric connector relay** (host-scoped, site optional): `fabric_connector_get`
  (ordinary GET reads always available; any of the four state-changing GET routes listed for
  `fabric_connector_get` is a write and follows the write policy and
  exceptions below), `fabric_connector_post/put/patch/delete` (read and write enabled by
  default; add `family:connector=deny` to `UNIFI_WRITE_EXCEPTIONS` for a
  read-only deployment; the `confirm` argument is accepted and ignored). Relays requests to a console's
  `/proxy/{path}` surface via the official Network Cloud Connector. Identity: `host`
  resolves to the owning API key + host id; `site` name/UUID substituted from Registry
  into `{site}`/`{site_id}` path placeholders.
- **Mobility** (workspace-scoped, no host/site): `list_mobility_workspaces`,
  `list_mobility_admins`, `list_mobility_devices`, `get_mobility_device`,
  `list_mobility_clients`, `update_mobility_device_name`,
  `update_mobility_device_network`, `update_mobility_device_wireless`. Identity:
  `workspace_id` (not host/site). Writes are enabled by default; add
  `family:mobility=deny` to `UNIFI_WRITE_EXCEPTIONS` for a read-only Mobility deployment. The
  `confirm` argument is accepted and ignored.

## Parameter Scope Quick Reference
Examples by scope; the `required` list in each tool schema is authoritative.

- **host + site required**: network, firewall, DNS, traffic routes, traffic rules,
  traffic matching lists, port forwarding, WLAN, dynamic DNS, settings, device,
  client, VPN server, RADIUS profile, hotspot operator tools,
  `list_lags`, `get_lag`, `list_mc_lag_domains`, `get_mc_lag_domain`,
  `list_switch_stacks`, `get_switch_stack`,
  `list_device_stats`, `list_active_clients_stats`, `get_device_statistics`,
  `get_site_statistics`, `get_system_info`, `create_radius_profile`,
  `list_client_sessions`, `get_historical_stats`, `list_known_clients`,
  `get_client_link_diagnostics`, `get_device_port_state`, `get_device_stp_state`
- **host required, site optional**: `fabric_connector_get`, `fabric_connector_post`,
  `fabric_connector_put`, `fabric_connector_patch`, `fabric_connector_delete` (site only
  when the path has a `{site}` / `{site_id}` placeholder), `list_dpi_categories`,
  `list_dpi_applications` (a given site must exist on the console), `get_network_config_defaults`
  (site only for per-site kinds)
- **host + site optional**: `query_isp_metrics` (scope by `host` and `site`, or by the
  `sites` list)
- **site only** (no host): `get_site_health_summary`, `get_site_inventory`
- **host optional** (no site): `list_devices` (omit host for every console)
- **host only** (no site): `get_network_application_info`, `list_local_sites`,
  `list_pending_devices`,
  `list_cameras`, `get_camera`, `get_camera_snapshot`, `update_camera`, `ptz_goto_preset`,
  `ptz_patrol_start`, `ptz_patrol_stop`, `list_sensors`, `get_sensor`, `update_sensor`,
  `list_lights`, `get_light`, `update_light`, `list_chimes`, `get_chime`, `update_chime`,
  `list_viewers`, `get_viewer`, `update_viewer`, `list_liveviews`, `get_liveview`,
  `create_liveview`, `update_liveview`, `get_nvr`, `list_protect_files`, `upload_protect_file`,
  `trigger_alarm_webhook`, `start_talkback_session`, `disable_camera_mic_permanently`,
  `list_protect_events`,
  `list_recognition_groups`, `get_recognition_group_counts`, `get_recognition_group_image`,
  `list_recognition_detections`, `get_thumbnail`,
  `get_innerspace_summary`, `get_innerspace_project`, `list_innerspace_devices`,
  `list_innerspace_floor_plans`, `list_innerspace_access_points`, `list_innerspace_switches`,
  `list_innerspace_inventory`, `get_innerspace_asset`,
  `list_arm_profiles`, `get_arm_profile`, `create_arm_profile`, `update_arm_profile`,
  `delete_arm_profile`, `update_arm_profile_settings`, `enable_arm`, `disable_arm`,
  `list_sirens`, `get_siren`, `update_siren`, `siren_play`, `siren_stop`,
  `siren_test_sound`, `list_fobs`, `get_fob`, `update_fob`, `list_relays`,
  `get_relay`, `update_relay`, `relay_activate_output`, `list_speakers`,
  `get_speaker`, `update_speaker`, `speaker_test_sound`, `list_bridges`,
  `get_bridge`, `update_bridge`, `list_link_stations`, `get_link_station`,
  `update_link_station`, `list_alarm_hubs`, `get_alarm_hub`, `update_alarm_hub`,
  `alarm_hub_trigger_output`, `list_protect_users`, `get_protect_user`,
  `list_ulp_users`, `get_ulp_user`, `get_protect_application_info`,
  `pos_ingest_transaction`, `list_countries`
- **workspace-scoped** (Mobility -- no host/site, takes `workspace_id`/`device_id`):
  `list_mobility_workspaces`, `list_mobility_admins`, `list_mobility_devices`,
  `get_mobility_device`, `list_mobility_clients`,
  `update_mobility_device_name`, `update_mobility_device_network`,
  `update_mobility_device_wireless`
- **org-scoped** (Carrier Fabric -- no host/site, key_label only):
  `list_carrier_subscribers`, `get_carrier_subscriber`,
  `list_carrier_service_plans`, `get_carrier_service_plan`,
  `create_carrier_subscriber`, `update_carrier_subscriber`,
  `attach_carrier_subscriber_host`, `detach_carrier_subscriber_host`,
  `assign_carrier_subscriber_plan`, `suspend_carrier_subscriber`,
  `resume_carrier_subscriber`
- **no host/site** (global Site Manager /v1/ API): fleet and cross-site tools
  (`list_hosts`, `list_sites`, `list_all_sites_aggregated`, `get_fleet_summary`,
  `list_all_clients`, `list_all_devices`, `compare_site_performance`,
  `search_across_sites`, `search_device_fleet`, `get_isp_metrics`)

## Common Workflows

**Create a new VLAN with firewall isolation:**
1. `list_firewall_zones_proxy` → get zone IDs
2. `create_network` → create VLAN with desired zoneId
3. `create_firewall_policy` → allow/deny traffic between zones

**Set up guest WiFi:**
1. `create_network` → create guest VLAN (set isolationEnabled=true)
2. `create_wifi_broadcast` → create SSID with security settings, reference the VLAN

**Block or unblock a client:**
1. `list_clients` (connected) or `list_known_clients` (incl. offline and blocked) → its MAC
2. `block_client` → block by client id or MAC (a MAC is sent as is: offline clients work too)
3. `unblock_client` → unblock by MAC (a blocked client is offline, absent from list_clients)

**Check WAN health:**
1. `get_isp_metrics(interval='5m')` for recent metrics
2. `list_wan_interfaces` for current WAN config

**Look up face / vehicle recognition (Protect):**
1. `list_recognition_groups` → enrolled subjects. NOTE: the parameter is `type`
   (singular) and takes one value — `'face'` or `'vehicle'`, not a list. Each group has
   an `id` (e.g. `face_90`).
2. `list_recognition_detections` → individual sightings for a group. This step REQUIRES `type`
   (the same value as in step 1) and `group_id` — use the `id` from step 1; there is no "all groups" mode. Each detection
   carries a `thumbnailId`.
3. `get_thumbnail` → fetch that detection's crop (base64 image with its upstream content_type).

## Important Notes
- **Read-only tools** change nothing, but by default they return credential fields verbatim:
  `get_protect_device_password`, `get_openvpn_client_config` and the WLAN, RADIUS, Dynamic
  DNS and VPN configuration reads can bring passwords, passphrases and keys into the model
  context. Set
  `UNIFI_REDACT_SECRETS` to mask the documented credential fields (see
  [Credential redaction](CONFIGURATION.md#credential-redaction)). Write tools
  (create/update/delete) modify live infrastructure.
- **Read-only mode**: if the deployment sets `UNIFI_WRITE_POLICY=deny` (opt-in, default `allow`), every
  write/action tool is refused with an actionable error and only read tools work — a
  deployment switch, not a per-call option.
- **Destructive / physical-effect operations** — irreversible real-world effects; use
  deliberately:
  - `delete_network`: removes the VLAN and disconnects all clients on it
  - `unadopt_device`: removes the device's association with the site; it must be re-adopted
  - `forget_device`: removes the device from the controller (an adopted device loses its
    controller configuration and must be re-adopted)
  - `disable_camera_mic_permanently`: hardware-level mic disable, cannot be re-enabled
  - `trigger_alarm_webhook`: triggers physical alarm hardware; real-world consequences
  - `delete_*` tools in general: no undo, no recycle bin
- **List paging**: every list tool that pages upstream drains every page by default and returns the complete set
  (a list answered from local state, such as `list_configured_api_keys`, returns its full set in one call)
  (a drain stopped by `UNIFI_PAGINATE_MAX_PAGES`, unset by default, or by a stalled cursor returns
  incomplete=true with incompleteReason). To page manually, use the tool's own paging
  arguments. A count argument (`page_size`, `limit`) requests a total gathered across native
  pages, whatever their size, and `_pageSize` reports the requested count, the sizes sent, the
  effective size and the returned count. A token, cursor or offset can request a page, subject to the family-specific rules below:
  - Site Manager (`list_hosts`, `list_sites`, `list_devices`): `page_size` is the requested
    total; `page_token` takes the unchanged nextToken for one verbatim page, or the returned
    `_continuation` string to resume under a different `page_size` (`list_sdwan_configs`:
    `page_token` only).
  - Network (including `list_protect_events`): `limit` alone is the requested total,
    counted from the start; `offset`, with or without `limit`, fetches ONE page (a `limit` is then
    sent on that page as given). Network lists return totalCount.
  - Mobility: `limit` requests a total gathered across pages starting at `offset` (or zero);
    `offset` alone fetches one page. Lists report `total` only when upstream sent it, plus `_count`.
  - Carrier `list_carrier_subscribers`: `limit` is the requested total; `cursor` takes the raw
    meta.nextCursor for one page, or `_continuation` to resume under a different `limit`.
  - Window tools (`list_recognition_groups`, `list_recognition_detections`,
    `get_protect_case_activity`, `get_sites_overview`, `get_system_log`,
    `list_network_events`, `query_teleport_invitations`): Recognition's
    `page_size` requests a total gathered across pages, and so does that of the others, counted
    from the start; `page` with `page_size` returns exactly that window of
    records with `_nextPage` to resume under the same `page_size`; `page` alone is one native
    console page verbatim. `page` is 1-based for recognition and case activity and 0-based for
    `get_sites_overview`, `get_system_log`, `list_network_events` and
    `query_teleport_invitations` (`page_number`).
  With several API keys a manual page of an org-scoped or Site Manager list needs `key_label`
  (a cursor or token belongs to one key).
- A blank string or an empty list for one of the parameters named here is not refused before
  the request: a filter or search the server applies itself (`query`, `status_filter`,
  `client_type`, `client_ids`) is then not applied, and a value forwarded upstream (`types`,
  `categories`, `smart_detect_types`, `attrs`, `host_ids`, `sites`) is sent as given for
  the upstream to judge. An argument limited to a fixed set of values is still checked first,
  so a blank one is refused (for example `session_type` of `list_client_sessions`).
- **Time parameters are NOT uniform across tools — check each tool before passing one:**
  - Epoch SECONDS as integers (e.g. 1690000000): `list_protect_events` (start/end),
    `collect_protect_events` (since), `collect_network_incident_evidence` and
    `collect_protect_incident_evidence` (start/end), `list_client_sessions` (start/end),
    `get_historical_stats` (start/end), `list_recognition_detections` (start/end).
  - ISO 8601 UTC strings (e.g. "2026-07-23T00:00:00Z"): `query_isp_metrics`
    (start_time/end_time). Passing an epoch here — as a number OR as a bare-digit string —
    is rejected; convert to an ISO 8601 string first.
  - RFC3339 strings: `get_isp_metrics` (begin_timestamp/end_timestamp, or `duration` of
    `24h` for 5m metrics and `7d` or `30d` for 1h metrics, which cannot be combined with the
    timestamps) and `list_devices` (`time`).
  - The seconds-based tools send a negative or millisecond-magnitude value (>= 1e11) as
    given and add a `_warnings` entry saying so; the string-based tools reject numeric
    input. Do not assume a format carries across tools.
- ISP metrics `interval` accepts '5m' (5-minute buckets) or '1h' (1-hour buckets) only.
- The server resolves host/site names internally — you do not need to look up IDs manually.
- **Site IDs**: `list_sites` returns a Site Manager `siteId` in Fabric **ObjectId** format
  (from the `/v1/sites` list — the same value the former `/ea/sites` returned). This differs
  from the UUID used in proxy API paths, which is served by the per-console connector
  `/sites` endpoint. Always pass site **names** — the server resolves the correct ID for
  each API subsystem automatically.

## Pre-Network 11 ids

On Network 11 a network or site `_id` is a UUID, and the earlier 24-hex id is its `legacy_id`;
consoles before Network 11 return the 24-hex id as `_id`. Tools that look a network or site up still accept the earlier id, after `_id`
and `external_id`, and writes are addressed with the current `_id`. Port profiles that still
reference a network by its earlier id are reported against that network. A site id of this kind
is looked up in the console's Classic `self/sites` list, one extra read made only when nothing
else matches. That read is skipped, and the site is reported as not found, when `UNIFI_EXCLUDE` or
`X-UniFi-Exclude` excludes `unofficial` or `network/private.classic` reads. Ids that a tool passes straight to the controller are not rewritten.

## Port profiles and VLAN auto-exclusion

Switch port profiles reference networks by their internal `networkconf` id.
`list_port_profiles`, `get_port_profile`, `update_port_profile`,
`allow_network_on_port_profile` and `exclude_network_on_port_profile` return the
`excluded_networkconf_ids`, `native_networkconf_id` and `voice_networkconf_id` fields
as the bare ids the controller sends (so a read result writes back unchanged), and
report the `{id, name, vlan}` resolution of each (joined against `/rest/networkconf`)
under the additive `_resolved_networks` key, by field name, so a bare 24-hex id never
hides which network it is. `_resolved_networks` appears only on a profile that references
networks; an id with no match renders as `{id, name: null, vlan: null}`. Write tools drop
`_resolved_networks` and `_resolvedNetworksError` before sending. A failed network-name lookup
is reported under `_resolvedNetworksError` on each returned profile instead of failing the
call; on writes it also appears as `readAfterError` and the write result stands. Under
`UNIFI_WRITE_POLICY=dry-run` a port-profile write returns the bare preview with none of these keys.
`update_port_profile` maps each native, voice and excluded network value to its Classic `_id`
(an Integration id from `list_networks` or a unique network name converts); an unknown value
fails listing every network and sends no PUT.

**The auto-exclusion behavior:** when you create a new network, UniFi silently
adds it to the `excluded_networkconf_ids` of every custom-tagged port profile
(`tagged_vlan_mgmt: custom`). The new VLAN is then untagged on those uplinks and
blackholed at the host — a guest ARP to the gateway fails — even though nothing
looks wrong in the raw tool output. The UI "Tagged VLANs" list is *derived* (all
VLAN networks minus native minus excluded); there is no separate tagged-list
object to inspect.

**How this server surfaces and fixes it:**

- `create_network` appends an additive `_warnings` entry (code `D12_AUTO_EXCLUSION`) listing
  every custom-tagged profile that auto-excluded the new network. No `_warnings` entry means no
  custom-tagged profile excluded it. If the follow-up check cannot run (a non-object create
  response, no networkconf document linked to the new id, or a failed read), the response
  carries a `D12_CHECK_FAILED` warning (and `readAfterError`) instead and the network was still
  created: run `list_port_profiles` and look for the new network in each profile's
  `_resolved_networks.excluded_networkconf_ids`.
- `allow_network_on_port_profile(host, site, profile_id, network_id)` atomically
  fresh-reads the profile, removes the network from `excluded_networkconf_ids`,
  PUTs, and returns the resulting derived tagged set with names — run it on each
  profile named in the warning. `network_id` accepts the Network Integration id (`list_networks`
  `data[].id`, the id `create_network` returns) or the Classic networkconf `_id`; an unknown id
  fails before any write, listing every network. The result also carries `_network`
  (`{_id, id, name, vlan}`) and, when the controller returns no profile, `_profileNote`. The
  optional `confirm` argument is accepted and ignored.
- `exclude_network_on_port_profile(...)` is the inverse (untag a network from a
  profile).

Remediation in short: create the network, read the `D12_AUTO_EXCLUSION` warning (or run the
`D12_CHECK_FAILED` check above),
call `allow_network_on_port_profile` for each named profile, then verify
guest-to-gateway reachability.

The tool sections that follow are mostly write tools (across Network, Protect, Mobility, Carrier and Connector). They are hidden and refused when
`UNIFI_WRITE_POLICY=deny` or the matching `UNIFI_WRITE_EXCEPTIONS` entry (`family:network=deny`, `family:protect=deny`, `family:mobility=deny`, `family:carrier=deny` or `family:connector=deny`; a `deny` wins over `UNIFI_WRITE_POLICY=dry-run`).
In the default discovery mode call them through `call_write_tool` with the arguments shown in
each example; set `UNIFI_TOOL_MODE=full` for direct calls.

## create_nat_rule

On Network 11.2.48 the NAT rule body must include an integer `rule_index`. A rule stored
without one makes `GET /v2/api/site/{site}/nat` answer HTTP 500 until that rule is deleted.
That failure also breaks `list_nat_rules`, `update_nat_rule` and `delete_nat_rule`, because
they resolve the rule id through the list. Send `"rule_index": 0` (verified on 11.2.48).

## set_client_name

`set_client_name(host, site, client, name)` renames a known client selected by its MAC or its record `_id`. A non-MAC `_id` that the site's client list does not hold is looked up once more on its own resource (`rest/user/{id}`), because the list can be partial (an unknown MAC fails directly, pointing at `create_client_reservation`, without a `rest/user/{id}` lookup). The development console (Network 11.1.47) answers an unknown id there with HTTP 200 and an empty `data` list, not with an error, so the tool reports the client as not found and sends no write. Any other error from that lookup (permission, login, server) is raised as it came, never read as "not found".

## set_client_fixed_ip

`set_client_fixed_ip(host, site, client, fixed_ip, network, precondition)` reserves an IPv4 address for a known Classic client. When you pass the optional `precondition` object, the server rechecks client ownership, LAN bounds, address conflicts and `network_digest` before sending the write.

Compute `precondition.network_digest` from the Classic `networkconf` record as the lowercase 64-character hexadecimal SHA-256 of the UTF-8 bytes of a 5-element JSON array in this exact order — `purpose`, `ip_subnet`, `dhcpd_enabled`, `dhcpd_start`, `dhcpd_stop` (missing keys serialize as `null`) — serialized with Python's default `json.dumps(..., allow_nan=False)` formatting: default separators `separators=(", ", ": ")` (a single space after each comma and colon, **not** compact JSON) and ASCII escaping enabled (`ensure_ascii=True`).

For example, for a Classic LAN with `purpose: "corporate"`, `ip_subnet: "192.168.1.1/24"`, `dhcpd_enabled: true`, `dhcpd_start: "192.168.1.6"`, `dhcpd_stop: "192.168.1.254"`, the exact UTF-8 JSON string hashed is `["corporate", "192.168.1.1/24", true, "192.168.1.6", "192.168.1.254"]`, giving `network_digest` `69cf891724cd957c30b2acf5365db86ef5f068b87ac499905d230454d9f2734a`.

## Packet captures, VPN sessions and traffic flows

`list_remote_user_vpn_sessions(host, site)` returns the connected remote-access VPN sessions as
the console sends them (`{meta, data}`); an empty `data` list means nobody is connected.

`query_traffic_flows` can return the same flow twice. A window ending now (`window`, or no
`timestampTo`) moves while the pages are read, so a flow can reappear on a later page. Records are
not de-duplicated: de-duplicate by flow id, or fix `timestampTo` to make the window stable.

`get_traffic_flow(host, site, flow_id)` returns one flow record, verbatim. Take the id from
`query_traffic_flows`.

`download_packet_capture(host, site, capture_id)` returns `{contentType, sizeBytes, bodyBase64}`
with the capture file's exact bytes (`.pcap` or `.pcap.gz`). For this tool,
`get_packet_capture_status` and `control_packet_capture` with `action="stop"`, `capture_id` is
the adopted gateway's MAC address, lowercase and colon-separated. The server applies no size cap;
the Fabric connector's 10 MB wire limit bounds the download.

## IPS signature suppressions

`list_ips_suppressions(host, site)` returns the Classic `/rest/setting/ips` envelope (`{meta, data}`)
as the console sends it, plus an additive `_suppressions` summary of `{signature_id, gid, type,
tracking}`. `type: "all"` silences the signature everywhere; `type: "track"` only for its
`tracking` items `{direction, mode, value}`.

`create_ips_suppression(host, site, signature_id, gid, ip_or_cidr, direction)` and
`delete_ips_suppression(...)` change one alert entry and PUT only `{suppression}`; the alerts,
whitelist and other IPS settings stay as they were. Leave `ip_or_cidr` out for a global
suppression. With it, the suppression is scoped to that IPv4, IPv6 or CIDR network (`mode` is
derived: `ip` or `subnet`) and `direction` (`both`, `src` or `dest`). Creating a suppression that
already exists sends nothing; deleting one that does not exist is refused with no write sent;
deleting the last tracking item removes the signature's entry. The console answers 200 even when
it drops a value, so each result carries `_verified` from a read-after of the setting.
Both tools ship ungated: `UNIFI_WRITE_POLICY` and `UNIFI_WRITE_EXCEPTIONS` apply as for any write.

## System log readers

`get_system_log`, `list_network_events` and `list_ips_events` read the Network system log with
`POST /v2/api/site/{site}/system-log/{class}` and a JSON query body. The nine class routes
(`all`, `device-alert`, `client-alert`, `admin-activity`, `update-alert`, `threat-alert`,
`next-ai-alert`, `vpn-alert`, `critical`) are on the read-POST allowlist, so the three tools are
reads: they stay available under `UNIFI_WRITE_POLICY=deny`, dry-run policy sends their POST, and
discovery mode runs them through `call_read_tool`. `all` was proven live; the other eight are
proven from Ubiquiti's own Network 11.0.99 server code (each handler carries Ubiquiti's READ
access marker and reaches only find and count queries). Any other class (`triggers`, `count`, ...)
is refused before a request: `get_system_log` takes the nine as its `log_class` enum, and
`list_network_events` refuses another `view`. `list_ips_events` always reads `threat-alert`.

## update_switch_port_overrides

A switch's per-port settings live in one `port_overrides` array on its device record, and the
controller replaces the whole array on every write: a port left out reverts to its defaults.
`update_switch_port_overrides(host, site, device, ports, remove_ports, dry_run)` changes only
what you name and keeps the rest.

- It reads the switch (`stat/device`), merges each requested field into that port's existing
  entry by `port_idx` (a port with no override gets a new entry), drops only the ports listed
  in remove_ports, PUTs the complete array once to `rest/device`, and reads it back.
  Unmentioned ports, and unmentioned fields of a mentioned port, are sent exactly as read,
  except when you apply a different port profile (next item).
- When remove_ports removes the last remaining override(s) so the PUT sends an empty
  `port_overrides: []`, some controllers (such as UniFi Network 11 on UDM Pro) return HTTP 200
  `meta.rc: "ok"` while retaining the prior entries on read-back. When read-back confirms the
  empty-array write left every prior override intact, the tool automatically falls back under
  the same per-switch lock to resetting those ports with `setting_preference: "auto"` (omitting
  `portconf_id` and `name`), verifies that custom fields and profile bindings were cleared,
  sets `_emptyClearFallback: true`, and records a note in `_warnings`. Controllers that honor
  `port_overrides: []` still complete in a single PUT with no fallback.
- Applying a `portconf_id` that differs from the port's current one drops the port's custom
  settings, which the controller clears. Only `port_idx`, `name`, `poe_mode`,
  `setting_preference` and the fields you pass are sent. A port in port monitoring or
  aggregation also keeps `op_mode` and its companion fields (including `aggregate_num_ports`,
  `aggregate_members`, and `lag_idx`), unless you change `op_mode`.
  Use dry_run to see what will be removed.
- Fields are the controller's own `port_overrides` fields and pass through unchanged: a port
  profile is `portconf_id` (from `list_port_profiles`; checked to exist before the write),
  port monitoring (SPAN) is the controller's monitoring `op_mode` value on the analyzer port plus
  the monitored-port key (that value followed by `_port_idx`; `get_switch_port_overrides`
  returns both under `_spanMode` even when no port monitors yet), aggregation is
  `op_mode: "aggregate"` with `aggregate_num_ports` (or the member fields your controller
  reports). Member ports that keep their own override are named in `_warnings`; list them in
  remove_ports if your controller needs them cleared.
- Refused before any request: a port named twice, a port both updated and removed, a
  `port_idx` that is not a positive integer, a null field value, or no change at all. Refused
  after the read, before any write: a port the switch does not report, a removal of a port with
  no override, an unknown monitored-port number or `portconf_id`, a port that monitors itself,
  and an `aggregate_num_ports` that reaches past the last physical port; each error lists the
  valid choices. `get_switch_port_overrides` marks an override whose port is not in the port
  table with `_phantom: true` in `_ports`; remove it with remove_ports.
- `native_networkconf_id` or `voice_networkconf_id` set to `""` clears that network on the
  port: `""` is the controller's own "no network" value, the one a read returns, and is sent
  as is. A non-empty value must be a network `list_networks` reports; list fields such as
  `excluded_networkconf_ids` are cleared with `[]`.
- dry_run true (or `UNIFI_WRITE_POLICY=dry-run`) returns the merged array as the PUT body
  preview, the per-port diff and `_plan`, with `_outcome: "preview"`; nothing is written.
- After a write, `_outcome` is `verified` (every requested field, every removal and every
  untouched port matches the fresh read), `mismatch` (`_mismatches` lists each difference) or
  `unknown` (the PUT was answered but the read-back failed; `readAfterError`). The PUT is never
  retried: a timeout or a 502/503/504 on the PUT is raised as an error saying the outcome is
  unknown, because the write may have applied. In either case read back with
  `get_switch_port_overrides` before you retry.

**Concurrency boundary.** Calls to this tool for the same switch are serialized inside one
server process: each call's read, merge, write and read-back finish before the next call reads.
Nothing else takes that lock: the UniFi web UI or mobile app, other API clients,
`fabric_connector_put` and other server processes or replicas can still write the same device
between this tool's read and its PUT. Such a change is overwritten for the ports this call sends
and is reported as a `mismatch` on read-back when it touched a port this call kept; avoid
editing the same switch from two places at once.

### Guarding a switch-port write against newer state

For a guarded name-only override or port reset, read `get_switch_port_overrides` first.
Use its `_switchTarget` and `_device` values to fill the optional `precondition`:
`console_id`, `site_slug`, the Classic `switch_id`, MAC as 12 lowercase hexadecimal
digits, and `port_idx`. A reset then accepts one port with no `unit_id`. A name-only
override also takes `before_digest`, the SHA-256 of the UTF-8 compact JSON
`_port_overrides` array with the original key order, no spaces outside strings and no
ASCII escaping. The port must still be down and the override array must match that read.
Unlike `before_digest`, `set_client_fixed_ip`'s `precondition.network_digest` hashes a
5-element JSON array with default `", "` separators and ASCII escaping; see
[`set_client_fixed_ip`](#set_client_fixed_ip).

To remove that name-only override, supply `probe_name` instead of `before_digest`.
Removal requires the exact port and name entry. The mutation rechecks the target after
the client admits the write and refuses a mismatch. A successful guarded reset returns
`_resetAccepted: true`. For an upstream body other than a JSON object, the body is
preserved under `_response`.

## create_network

Create a new network/VLAN on a site.

Returns the upstream response body verbatim: the created network object the API answers with
(under dry-run policy, the dry-run preview {status: "dry_run", dryRun: true, sent: false, message,
preview: {method, path, params (query parameters), body}} instead).

Validated locally before the request (a missing field raises ValueError naming it):
``management`` — the discriminator the controller validates first. The rest of the
required schema is management-mode-specific and enforced by the controller. Spec value limits
are also checked locally before any request (for example vlanId 1-4009); a violation fails with
no request.
`network_config` is sent verbatim. Field names are camelCase exactly as in the spec —
the IPv4 block is ``ipv4Configuration`` (lower-case v), not ``ipV4Configuration``; there
is no 'purpose' field in the Network Integration API. For management='GATEWAY' the
controller also requires name, vlanId (1 only for the default network,
otherwise 2-4009), enabled, internetAccessEnabled, isolationEnabled,
cellularBackupEnabled, and ipv4Configuration (e.g. hostIpAddress + prefixLength, with
required autoScaleEnabled and optional DHCP settings). Optional: zoneId (zone UUID from
list_firewall_zones_proxy). Read an existing network with get_network to copy a working
ipv4Configuration shape.

Network auto-exclusion: UniFi silently adds every new network to the
``excluded_networkconf_ids`` of ALL custom-tagged port profiles
(``tagged_vlan_mgmt == 'custom'``), blackholing the VLAN at the host uplink.
When that happens this response carries an additive ``_warnings`` entry (code
``D12_AUTO_EXCLUSION``) naming each affected profile and the network's Classic
networkconf ``_id`` (profiles store that ``_id``, not this response's ``id``); run
``allow_network_on_port_profile`` on each to restore tagging (it accepts either id).

Request body (Network 11.1.65, POST /v1/sites/{siteId}/networks (createNetwork); schema "Create
or update Network") is passed in `network_config`. Required keys — enabled, management, name,
vlanId.
- dhcpGuarding: object (Network DHCP Guarding)
- enabled: boolean
- management: string
- name: string
- vlanId: integer(int32)
- ipv4Configuration, ipv6Configuration: objects; mdnsForwardingEnabled: boolean; zoneId: uuid
- Variant fields: cellularBackupEnabled, deviceId, internetAccessEnabled, isolationEnabled
Variants by `management` — GATEWAY requires cellularBackupEnabled, enabled,
internetAccessEnabled, ipv4Configuration, isolationEnabled, name, vlanId, management; SWITCH
requires cellularBackupEnabled, deviceId, enabled, ipv4Configuration, isolationEnabled, name,
vlanId, management; UNMANAGED requires enabled, name, vlanId, management.

Example call (create_network):
    {
      "host": "my-console",
      "site": "Default",
      "network_config": {
        "management": "GATEWAY",
        "cellularBackupEnabled": true,
        "enabled": true,
        "internetAccessEnabled": true,
        "ipv4Configuration": {
          "autoScaleEnabled": true,
          "hostIpAddress": "192.0.2.1",
          "prefixLength": 24
        },
        "isolationEnabled": true,
        "name": "Office VLAN",
        "vlanId": 20
      }
    }

Args:
    host: Console name or id: the short name from list_hosts (data[].reportedState.hostname or
        reportedState.name, case-insensitive, e.g. "my-console") or the long data[].id
        (MAC:numericId composite). One console serves both Network and Protect.
    site: Network site name or UUID; resolved server-side. Get it from list_local_sites (name or
        id). Names like "Default" work.
    network_config: Full object to create; spec Create or update Network. Required: enabled,
        management, name, vlanId. 'management' selects variant: GATEWAY|SWITCH|UNMANAGED.

## create_wifi_broadcast

Create a new WiFi broadcast SSID on a site.

Returns the upstream response body verbatim: the created WiFi broadcast object the API answers
with (under dry-run policy, the dry-run preview {status: "dry_run", dryRun: true, sent: false, message,
preview: {method, path, params (query parameters), body}} instead).

Validated locally before the request (a missing field raises ValueError naming it):
``type`` — the discriminator the controller validates first (observed value:
'STANDARD'). The remaining fields are type-specific and enforced by the controller. Spec enum
values (for example the basic data rates) are also checked locally before any request.
`broadcast`: the fields each ``type`` requires are listed per variant under "Variants by
  `type`" below (STANDARD and IOT_OPTIMIZED differ). The spec permits omitting ``network``,
  but the live controller requires an explicit network reference for an OPEN broadcast:
  send securityConfiguration {"type": "OPEN"} together with ``network``. For a non-default
  network, use network: {"type": "SPECIFIC", "networkId": UUID from list_networks}.
  Live HTTP 400 ``api.wifi-broadcast.validation.referencing-default-network-not-allowed``
  refuses SPECIFIC with the site's default network ID. Verified live: network: {"type": "NATIVE"} for the site's default network
  through create, update and delete, with no residue.
  The full upstream error body is retained with this hint. Field names must be camelCase
  to match the UniFi Integration API.

Network 11.2 early access (spec 11.2.48, not yet the pinned 11.1.65):
basicDataRateKbpsByFrequencyGHz also accepts the key "6" for 6 GHz, with values 6000, 7300,
12000, 14600, 21900, 24000, 29300, 43900, 58500, 65800 or 73100. The tool does not check
this locally; the body is sent unchanged. Consoles on 11.1 may refuse the key.

Request body (Network 11.1.65, POST /v1/sites/{siteId}/wifi/broadcasts (createWifiBroadcast);
schema "Wifi broadcast create or update") is passed in `broadcast`. Required keys —
channel2gLockedTo6, clientIsolationEnabled, dtimPeriod2gLockedTo3, enabled, hideName,
multicastToUnicastConversionEnabled, name, securityConfiguration, type, uapsdEnabled.
- basicDataRateKbpsByFrequencyGHz: object (IntegrationWifiBasicDataRateConfigurationDto)
- blackoutScheduleConfiguration: object (Integration blackout schedule configuration)
- broadcastingDeviceFilter: oneOf by type[DEVICES|DEVICE_TAGS] (Broadcasting device filter)
- channel2gLockedTo6: boolean
- clientFilteringPolicy: object (IntegrationWifiClientFilteringPolicyDto)
- clientIsolationEnabled: boolean
- dtimPeriod2gLockedTo3: boolean
- enabled: boolean
- hideName: boolean
- mdnsProxyConfiguration: oneOf by mode[AUTO|CUSTOM] (mDNS filtering configuration)
- multicastFilteringPolicy: oneOf by action[ALLOW|BLOCK] (Multicast filtering policy)
- multicastToUnicastConversionEnabled: boolean
- name: string
- network: oneOf by type[NATIVE|SPECIFIC] (Wifi network reference)
- securityConfiguration: oneOf by
  type[OPEN|WPA2_ENTERPRISE|WPA2_PERSONAL|WPA2_WPA3_ENTERPRISE|WPA2_WPA3_PERSONAL|WPA3_ENTERPRISE|WPA3_PERSONAL]
  (Wifi security configuration detailObject)
- type: string
- uapsdEnabled: boolean
- STANDARD only: advertiseDeviceName, arpProxyEnabled, bandSteeringEnabled,
  broadcastingFrequenciesGHz, bssTransitionEnabled, dnsAssistanceConfiguration,
  dtimPeriodByFrequencyGHzOverride, handoffSuggestionsConfiguration, hotspotConfiguration,
  mloEnabled (see the parameter schema for each shape)
Variants by `type` — IOT_OPTIMIZED requires channel2gLockedTo6, clientIsolationEnabled,
dtimPeriod2gLockedTo3, enabled, hideName, multicastToUnicastConversionEnabled, name,
securityConfiguration, uapsdEnabled, type; STANDARD requires advertiseDeviceName,
arpProxyEnabled, broadcastingFrequenciesGHz, bssTransitionEnabled, channel2gLockedTo6,
clientIsolationEnabled, dtimPeriod2gLockedTo3, enabled, hideName,
multicastToUnicastConversionEnabled, name, securityConfiguration, uapsdEnabled, type.

Example call (create_wifi_broadcast):
    {
      "host": "my-console",
      "site": "Default",
      "broadcast": {
        "type": "IOT_OPTIMIZED",
        "channel2gLockedTo6": true,
        "clientIsolationEnabled": true,
        "dtimPeriod2gLockedTo3": true,
        "enabled": true,
        "hideName": true,
        "multicastToUnicastConversionEnabled": true,
        "name": "IoT",
        "network": {"type": "NATIVE"},
        "securityConfiguration": {"type": "OPEN"},
        "uapsdEnabled": true
      }
    }

Args:
    host: Console name or id: the short name from list_hosts (data[].reportedState.hostname or
        reportedState.name, case-insensitive, e.g. "my-console") or the long data[].id
        (MAC:numericId composite). One console serves both Network and Protect.
    site: Network site name or UUID; resolved server-side. Get it from list_local_sites (name or
        id). Names like "Default" work.
    broadcast: Full object to create; spec Wifi broadcast create or update. 'type' selects
        variant: IOT_OPTIMIZED|STANDARD.

## update_wifi_broadcast

Update an existing WiFi broadcast SSID.

Returns the upstream response body verbatim: the updated WiFi broadcast object the API answers
with (under dry-run policy, the dry-run preview {status: "dry_run", dryRun: true, sent: false, message,
preview: {method, path, params (query parameters), body}} instead).

For an OPEN broadcast retain the explicit ``network`` reference in the replacement object: the
live controller requires it.

Network 11.2 early access (spec 11.2.48, not yet the pinned 11.1.65):
basicDataRateKbpsByFrequencyGHz also accepts the key "6" for 6 GHz, with values 6000, 7300,
12000, 14600, 21900, 24000, 29300, 43900, 58500, 65800 or 73100. The tool does not check
this locally; the body is sent unchanged. Consoles on 11.1 may refuse the key.

Request body (Network 11.1.65, PUT /v1/sites/{siteId}/wifi/broadcasts/{wifiBroadcastId}
(updateWifiBroadcast); schema "Wifi broadcast create or update") is passed in `broadcast`.
Required keys — channel2gLockedTo6, clientIsolationEnabled, dtimPeriod2gLockedTo3, enabled,
hideName, multicastToUnicastConversionEnabled, name, securityConfiguration, type, uapsdEnabled.
- basicDataRateKbpsByFrequencyGHz: object (IntegrationWifiBasicDataRateConfigurationDto)
- blackoutScheduleConfiguration: object (Integration blackout schedule configuration)
- broadcastingDeviceFilter: oneOf by type[DEVICES|DEVICE_TAGS] (Broadcasting device filter)
- channel2gLockedTo6: boolean
- clientFilteringPolicy: object (IntegrationWifiClientFilteringPolicyDto)
- clientIsolationEnabled: boolean
- dtimPeriod2gLockedTo3: boolean
- enabled: boolean
- hideName: boolean
- mdnsProxyConfiguration: oneOf by mode[AUTO|CUSTOM] (mDNS filtering configuration)
- multicastFilteringPolicy: oneOf by action[ALLOW|BLOCK] (Multicast filtering policy)
- multicastToUnicastConversionEnabled: boolean
- name: string
- network: oneOf by type[NATIVE|SPECIFIC] (Wifi network reference)
- securityConfiguration: oneOf by
  type[OPEN|WPA2_ENTERPRISE|WPA2_PERSONAL|WPA2_WPA3_ENTERPRISE|WPA2_WPA3_PERSONAL|WPA3_ENTERPRISE|WPA3_PERSONAL]
  (Wifi security configuration detailObject)
- type: string
- uapsdEnabled: boolean
- STANDARD only: advertiseDeviceName, arpProxyEnabled, bandSteeringEnabled,
  broadcastingFrequenciesGHz, bssTransitionEnabled, dnsAssistanceConfiguration,
  dtimPeriodByFrequencyGHzOverride, handoffSuggestionsConfiguration, hotspotConfiguration,
  mloEnabled (see the parameter schema for each shape)
Variants by `type` — IOT_OPTIMIZED requires channel2gLockedTo6, clientIsolationEnabled,
dtimPeriod2gLockedTo3, enabled, hideName, multicastToUnicastConversionEnabled, name,
securityConfiguration, uapsdEnabled, type; STANDARD requires advertiseDeviceName,
arpProxyEnabled, broadcastingFrequenciesGHz, bssTransitionEnabled, channel2gLockedTo6,
clientIsolationEnabled, dtimPeriod2gLockedTo3, enabled, hideName,
multicastToUnicastConversionEnabled, name, securityConfiguration, uapsdEnabled, type.

Example call (update_wifi_broadcast):
    {
      "host": "my-console",
      "site": "Default",
      "broadcast_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
      "broadcast": {
        "type": "IOT_OPTIMIZED",
        "channel2gLockedTo6": true,
        "clientIsolationEnabled": true,
        "dtimPeriod2gLockedTo3": true,
        "enabled": true,
        "hideName": true,
        "multicastToUnicastConversionEnabled": true,
        "name": "IoT",
        "network": {"type": "NATIVE"},
        "securityConfiguration": {"type": "OPEN"},
        "uapsdEnabled": true
      }
    }

Args:
    host: Console name or id: the short name from list_hosts (data[].reportedState.hostname or
        reportedState.name, case-insensitive, e.g. "my-console") or the long data[].id
        (MAC:numericId composite). One console serves both Network and Protect.
    site: Network site name or UUID; resolved server-side. Get it from list_local_sites (name or
        id). Names like "Default" work.
    broadcast_id: WiFi broadcast (SSID) UUID. Get it from list_wifi_broadcasts (data[].id).
        Network-app UUID — not a Protect id.
    broadcast: FULL replacement object (PUT; omitted fields reset); spec Wifi broadcast create
        or update. 'type' selects variant: IOT_OPTIMIZED|STANDARD.

## create_firewall_policy

Create a new firewall policy on a site.

Returns the upstream response body verbatim: the created firewall policy object the API answers
with (under dry-run policy, the dry-run preview {status: "dry_run", dryRun: true, sent: false, message,
preview: {method, path, params (query parameters), body}} instead).

The seven required keys of `policy` (name, enabled, loggingEnabled, action, source,
destination, ipProtocolScope) are validated locally — a missing key raises ValueError
naming it. Spec limits are also checked locally (name minLength 1, enum values such as
connectionStateFilter and ipsecFilter); a violation fails with no request. action.type is ALLOW, BLOCK, or REJECT (ALLOW also requires
allowReturnTraffic); ipProtocolScope.ipVersion is IPV4, IPV6, or IPV4_AND_IPV6. There is
NO 'index' field; use set_firewall_policy_ordering to manage rule order. Get zone IDs
from list_firewall_zones_proxy (data[].id; match zone names case-insensitively).
An optional trafficFilter (on source and/or destination) narrows the match
beyond the zone pair. Set trafficFilter.type plus its matching nested object (the
port and IP-address filters carry their own required type and matchOpposite). A portFilter
may sit beside any type: for port-only destination matching use type PORT, and for combined
address and port matching use type IP_ADDRESS with ipAddressFilter and portFilter:
  - IP_ADDRESS  -> ipAddressFilter {"type": "IP_ADDRESSES", "matchOpposite": false,
                   "items": [{"type": "IP_ADDRESS"|"SUBNET", "value": ...}]}
  - NETWORK     -> networkFilter {"networkIds": [uuid from list_networks],
                   "matchOpposite": false}
  - PORT        -> portFilter {"type": "PORTS", "matchOpposite": false,
                   "items": [{"type": "PORT_NUMBER", "value": 443}]}
  - MAC_ADDRESS -> macAddressFilter {"macAddresses": [...]} (source only)
  Either filter type may instead be TRAFFIC_MATCHING_LIST with a trafficMatchingListId
  from list_traffic_matching_lists. The spec also defines further trafficFilter types
  (listed under the request body below); list_firewall_policies only reveals the types
  already in use on a site, so an unlisted type is not evidence it is unsupported.
Network 11.2 early access (spec 11.2.48, not yet the pinned 11.1.65): a source
trafficFilter may have type TAILSCALE, with an optional portFilter, and only in the VPN
zone. The tool does not check this locally; the body is sent unchanged and the controller
decides.
PORT-FILTER PLACEMENT FOOTGUN: a portFilter under source.trafficFilter filters
SOURCE ports, which for outbound flows are ephemeral (random high ports) -> the rule
silently matches nothing. A destination-port rule MUST use destination.trafficFilter
with type PORT, never a source portFilter. (create/update_firewall_policy log a
runtime warning when a source PORT filter is combined with an any-destination ALLOW.)

Request body (Network 11.1.65, POST /v1/sites/{siteId}/firewall/policies
(createFirewallPolicy); schema "Create or update firewall policy") is passed in `policy`.
Required keys — action, destination, enabled, ipProtocolScope, loggingEnabled, name, source.
- name: string (minLength 1)
- description: string
- enabled: boolean
- loggingEnabled: boolean
- reportFlowEnabled: boolean
- action: oneOf by type: ALLOW (IntegrationFirewallPolicyActionAllowDto, requires
  allowReturnTraffic: boolean) | BLOCK | REJECT
- source: Firewall policy source {zoneId: uuid REQUIRED, trafficFilter?: oneOf by type
  DOMAIN|IP_ADDRESS|MAC_ADDRESS|NETWORK|PORT|REGION|IPV6_IID|SITE_TO_SITE_VPN_TUNNEL|VPN_SERVER}
- destination: Firewall policy destination {zoneId: uuid REQUIRED, trafficFilter?: oneOf by type
  APPLICATION|APPLICATION_CATEGORY|DOMAIN|IPV6_IID|IP_ADDRESS|NETWORK|PORT|REGION|SITE_TO_SITE_VPN_TUNNEL|VPN_SERVER}
- ipProtocolScope: oneOf by ipVersion: IPV4 | IPV6 | IPV4_AND_IPV6 (optional protocolFilter)
- connectionStateFilter: array of enum NEW|INVALID|ESTABLISHED|RELATED
- ipsecFilter: enum MATCH_ENCRYPTED|MATCH_NOT_ENCRYPTED
- schedule: object
Nested under source/destination trafficFilter:
  - portFilter: {type: PORTS|TRAFFIC_MATCHING_LIST, matchOpposite: bool} + items[] {type:
    PORT_NUMBER, value} | {type: PORT_NUMBER_RANGE, start, stop} for PORTS, or
    trafficMatchingListId for TRAFFIC_MATCHING_LIST
  - ipAddressFilter: {type: IP_ADDRESSES|TRAFFIC_MATCHING_LIST, matchOpposite: bool} + items[]
    {type: IP_ADDRESS|SUBNET, value} | {type: IP_ADDRESS_RANGE, start, stop}, or
    trafficMatchingListId
  - networkFilter: {networkIds: [uuid from list_networks], matchOpposite: bool}
  - macAddressFilter (source MAC_ADDRESS): {macAddresses: [string]}
  - domainFilter (source or destination DOMAIN, required): {type: DOMAINS, domains: [string]}
    (1-10000 unique domains, compared case-insensitively); optional portFilter as above
  - trafficMatchingListId: uuid from list_traffic_matching_lists

Typical sequence (one tool call per step):
1. list_firewall_zones_proxy(host="my-console", site="Default") — source/destination zone ids.
2. create_firewall_policy(host="my-console", site="Default", policy={…}).
3. get_firewall_policy_ordering(host="my-console", site="Default",
   source_zone_id="0b6c3c4e-6a0f-4f3e-9a51-6a2b8f0c1d01",
   destination_zone_id="0b6c3c4e-6a0f-4f3e-9a51-6a2b8f0c1d02") — see where the new policy
   landed; reorder with set_firewall_policy_ordering.

Example call (create_firewall_policy):
    {
      "host": "my-console",
      "site": "Default",
      "policy": {
        "name": "Block IoT to LAN",
        "enabled": true,
        "loggingEnabled": false,
        "action": {"type": "BLOCK"},
        "source": {"zoneId": "0b6c3c4e-6a0f-4f3e-9a51-6a2b8f0c1d01"},
        "destination": {
          "zoneId": "0b6c3c4e-6a0f-4f3e-9a51-6a2b8f0c1d02",
          "trafficFilter": {
            "type": "PORT",
            "portFilter": {
              "type": "PORTS",
              "matchOpposite": false,
              "items": [
                {
                  "type":
                    "PORT_NUMBER",
                  "value": 443
                }
              ]
            }
          }
        },
        "ipProtocolScope": {"ipVersion": "IPV4"}
      }
    }

Args:
    host: Console name or id: the short name from list_hosts (data[].reportedState.hostname or
        reportedState.name, case-insensitive, e.g. "my-console") or the long data[].id
        (MAC:numericId composite). One console serves both Network and Protect.
    site: Network site name or UUID; resolved server-side. Get it from list_local_sites (name or
        id). Names like "Default" work.
    policy: Full policy, schema "Create or update firewall policy". Required: name, enabled,
        loggingEnabled, action{type:ALLOW|BLOCK|REJECT}, source{zoneId}, destination{zoneId},
        ipProtocolScope{ipVersion}.

## update_firewall_policy

Full-replace a firewall policy by ID.

Returns the upstream response body verbatim: the replaced firewall policy object the API answers
with (under dry-run policy, the dry-run preview {status: "dry_run", dryRun: true, sent: false, message,
preview: {method, path, params (query parameters), body}} instead).

An optional trafficFilter (on source and/or destination) narrows the match
beyond the zone pair. Set trafficFilter.type plus its matching nested object (the
port and IP-address filters carry their own required type and matchOpposite). A portFilter
may sit beside any type: for port-only destination matching use type PORT, and for combined
address and port matching use type IP_ADDRESS with ipAddressFilter and portFilter:
  - IP_ADDRESS  -> ipAddressFilter {"type": "IP_ADDRESSES", "matchOpposite": false,
                   "items": [{"type": "IP_ADDRESS"|"SUBNET", "value": ...}]}
  - NETWORK     -> networkFilter {"networkIds": [uuid from list_networks],
                   "matchOpposite": false}
  - PORT        -> portFilter {"type": "PORTS", "matchOpposite": false,
                   "items": [{"type": "PORT_NUMBER", "value": 443}]}
  - MAC_ADDRESS -> macAddressFilter {"macAddresses": [...]} (source only)
  Either filter type may instead be TRAFFIC_MATCHING_LIST with a trafficMatchingListId
  from list_traffic_matching_lists. The spec also defines further trafficFilter types
  (listed under the request body below); list_firewall_policies only reveals the types
  already in use on a site, so an unlisted type is not evidence it is unsupported.
Network 11.2 early access (spec 11.2.48, not yet the pinned 11.1.65): a source
trafficFilter may have type TAILSCALE, with an optional portFilter, and only in the VPN
zone. The tool does not check this locally; the body is sent unchanged and the controller
decides.
PORT-FILTER PLACEMENT FOOTGUN: a portFilter under source.trafficFilter filters
SOURCE ports, which for outbound flows are ephemeral (random high ports) -> the rule
silently matches nothing. A destination-port rule MUST use destination.trafficFilter
with type PORT, never a source portFilter. (create/update_firewall_policy log a
runtime warning when a source PORT filter is combined with an any-destination ALLOW.)

Request body (Network 11.1.65, PUT /v1/sites/{siteId}/firewall/policies/{firewallPolicyId}
(updateFirewallPolicy); schema "Create or update firewall policy") is passed in `policy`.
Required keys — action, destination, enabled, ipProtocolScope, loggingEnabled, name, source.
- name: string (minLength 1)
- description: string
- enabled: boolean
- loggingEnabled: boolean
- reportFlowEnabled: boolean
- action: oneOf by type: ALLOW (IntegrationFirewallPolicyActionAllowDto, requires
  allowReturnTraffic: boolean) | BLOCK | REJECT
- source: Firewall policy source {zoneId: uuid REQUIRED, trafficFilter?: oneOf by type
  DOMAIN|IP_ADDRESS|MAC_ADDRESS|NETWORK|PORT|REGION|IPV6_IID|SITE_TO_SITE_VPN_TUNNEL|VPN_SERVER}
- destination: Firewall policy destination {zoneId: uuid REQUIRED, trafficFilter?: oneOf by type
  APPLICATION|APPLICATION_CATEGORY|DOMAIN|IPV6_IID|IP_ADDRESS|NETWORK|PORT|REGION|SITE_TO_SITE_VPN_TUNNEL|VPN_SERVER}
- ipProtocolScope: oneOf by ipVersion: IPV4 | IPV6 | IPV4_AND_IPV6 (optional protocolFilter)
- connectionStateFilter: array of enum NEW|INVALID|ESTABLISHED|RELATED
- ipsecFilter: enum MATCH_ENCRYPTED|MATCH_NOT_ENCRYPTED
- schedule: object
Nested under source/destination trafficFilter:
  - portFilter: {type: PORTS|TRAFFIC_MATCHING_LIST, matchOpposite: bool} + items[] {type:
    PORT_NUMBER, value} | {type: PORT_NUMBER_RANGE, start, stop} for PORTS, or
    trafficMatchingListId for TRAFFIC_MATCHING_LIST
  - ipAddressFilter: {type: IP_ADDRESSES|TRAFFIC_MATCHING_LIST, matchOpposite: bool} + items[]
    {type: IP_ADDRESS|SUBNET, value} | {type: IP_ADDRESS_RANGE, start, stop}, or
    trafficMatchingListId
  - networkFilter: {networkIds: [uuid from list_networks], matchOpposite: bool}
  - macAddressFilter (source MAC_ADDRESS): {macAddresses: [string]}
  - domainFilter (source or destination DOMAIN, required): {type: DOMAINS, domains: [string]}
    (1-10000 unique domains, compared case-insensitively); optional portFilter as above
  - trafficMatchingListId: uuid from list_traffic_matching_lists
Full replace. Read-modify-write via get_firewall_policy; send every required key (the controller
checks them; only create checks them locally). Server-managed top-level fields (id, metadata,
default, index) are stripped before sending, so a get_firewall_policy result can be sent back as
is. A body with no settable field is refused ("No fields provided"). For a partial change use
patch_firewall_policy(host, site, policy_id, fields) instead of a full replace.

Typical sequence (one tool call per step):
1. list_firewall_policies(host="my-console", site="Default") — policy id.
2. get_firewall_policy(host="my-console", site="Default",
   policy_id="7d1e4a52-1c3b-4f6e-8a90-0b1c2d3e4f01") — current full object.
3. update_firewall_policy(host="my-console", site="Default",
   policy_id="7d1e4a52-1c3b-4f6e-8a90-0b1c2d3e4f01", policy={…}).

Example call (update_firewall_policy):
    {
      "host": "my-console",
      "site": "Default",
      "policy_id": "7d1e4a52-1c3b-4f6e-8a90-0b1c2d3e4f01",
      "policy": {
        "name": "Block IoT to LAN",
        "enabled": true,
        "loggingEnabled": false,
        "action": {"type": "BLOCK"},
        "source": {"zoneId": "0b6c3c4e-6a0f-4f3e-9a51-6a2b8f0c1d01"},
        "destination": {
          "zoneId": "0b6c3c4e-6a0f-4f3e-9a51-6a2b8f0c1d02",
          "trafficFilter": {
            "type": "PORT",
            "portFilter": {
              "type": "PORTS",
              "matchOpposite": false,
              "items": [
                {
                  "type":
                    "PORT_NUMBER",
                  "value": 443
                }
              ]
            }
          }
        },
        "ipProtocolScope": {"ipVersion": "IPV4"}
      }
    }

Args:
    host: Console name or id: the short name from list_hosts (data[].reportedState.hostname or
        reportedState.name, case-insensitive, e.g. "my-console") or the long data[].id
        (MAC:numericId composite). One console serves both Network and Protect.
    site: Network site name or UUID; resolved server-side. Get it from list_local_sites (name or
        id). Names like "Default" work.
    policy_id: Firewall policy UUID. Get it from list_firewall_policies (data[].id). Network-app
        UUID — not a Protect id.
    policy: FULL replacement (PUT), same schema/required keys as create_firewall_policy. Fetch
        with get_firewall_policy, edit, send whole object; omitted optional fields are cleared.

## set_firewall_policy_ordering

Set the ordering of firewall policies within one source/destination zone pair.

Returns: the controller's response, verbatim — the resulting order in the same
{"orderedFirewallPolicyIds": {"beforeSystemDefined": […], "afterSystemDefined": […]}} shape
(published response schema IntegrationFirewallPolicyOrderingDto).
Under dry-run policy nothing is sent: the result is the bare dry-run preview {status:
"dry_run", dryRun: true, sent: false, message, preview: {method, path, params (query parameters),
body}} in place of the upstream body.

Request body (Network 11.1.65, PUT /v1/sites/{siteId}/firewall/policies/ordering
(updateFirewallPolicyOrdering) — "Reorder User-Defined Firewall Policies"; schema
"IntegrationFirewallPolicyOrderingDto") is passed in `ordering` (sent verbatim as the body).
Required keys — orderedFirewallPolicyIds.
- orderedFirewallPolicyIds: required keys beforeSystemDefined, afterSystemDefined;
  beforeSystemDefined: array of string (uuid) — user-defined policy ids evaluated BEFORE
  system-defined policies, in order; afterSystemDefined: array of string (uuid) — user-defined
  policy ids evaluated AFTER system-defined policies, in order
Query parameters: sourceFirewallZoneId = uuid (tool param source_zone_id);
destinationFirewallZoneId = uuid (tool param destination_zone_id).
Full replace of the user-defined order for ONE source/destination zone pair. Read first with
get_firewall_policy_ordering for the same pair, reorder, PUT back. Use [] for an empty side.
Ordering is per source/destination zone pair: find the pairs that have policies by
calling list_firewall_policies and grouping data[] by source.zoneId /
destination.zoneId (its `filter` narrows it, e.g. metadata.origin.eq('USER_DEFINED')).
Both zone ids are required tool arguments (query parameters, never read from the body): omitting
one fails argument validation and sends nothing, and a value that is not a UUID is refused locally.

Typical sequence (one tool call per step):
1. list_firewall_zones_proxy(host="my-console", site="Default") — pick the source and
   destination zone ids (data[].id).
2. get_firewall_policy_ordering(host="my-console", site="Default",
   source_zone_id="0b6c3c4e-6a0f-4f3e-9a51-6a2b8f0c1d01",
   destination_zone_id="0b6c3c4e-6a0f-4f3e-9a51-6a2b8f0c1d02").
3. set_firewall_policy_ordering(host="my-console", site="Default",
   source_zone_id="0b6c3c4e-6a0f-4f3e-9a51-6a2b8f0c1d01",
   destination_zone_id="0b6c3c4e-6a0f-4f3e-9a51-6a2b8f0c1d02", ordering={…}).
4. get_firewall_policy_ordering(host="my-console", site="Default",
   source_zone_id="0b6c3c4e-6a0f-4f3e-9a51-6a2b8f0c1d01",
   destination_zone_id="0b6c3c4e-6a0f-4f3e-9a51-6a2b8f0c1d02") — read back and compare.
No-op variant — pass the get result unchanged as ordering; before/after reads must be equal.

Example call (set_firewall_policy_ordering):
    {
      "host": "my-console",
      "site": "Default",
      "source_zone_id": "0b6c3c4e-6a0f-4f3e-9a51-6a2b8f0c1d01",
      "destination_zone_id": "0b6c3c4e-6a0f-4f3e-9a51-6a2b8f0c1d02",
      "ordering": {
        "orderedFirewallPolicyIds": {
          "beforeSystemDefined": [
            "7d1e4a52-1c3b-4f6e-8a90-0b1c2d3e4f02",
            "7d1e4a52-1c3b-4f6e-8a90-0b1c2d3e4f01"
          ],
          "afterSystemDefined": [
            "7d1e4a52-1c3b-4f6e-8a90-0b1c2d3e4f03"
          ]
        }
      }
    }

Args:
    host: Console name or id: the short name from list_hosts (data[].reportedState.hostname or
        reportedState.name, case-insensitive, e.g. "my-console") or the long data[].id
        (MAC:numericId composite). One console serves both Network and Protect.
    site: Network site name or UUID; resolved server-side. Get it from list_local_sites (name or
        id). Names like "Default" work.
    source_zone_id: REQUIRED source firewall zone UUID, sent as query param
        sourceFirewallZoneId. Get it from list_firewall_zones_proxy (data[].id); pick the zone
        by name case-insensitively (e.g. Internal, External). Network UUID.
    destination_zone_id: REQUIRED destination firewall zone UUID, sent as query param
        destinationFirewallZoneId. Get it from list_firewall_zones_proxy (data[].id); pick the
        zone by name case-insensitively (e.g. Internal, External). Network UUID.
    ordering: Full replacement
        {"orderedFirewallPolicyIds":{"beforeSystemDefined":[uuid…],"afterSystemDefined":[uuid…]}};
        both arrays required. Start from get_firewall_policy_ordering output.

## update_camera

Update settings for a Protect camera (name, OSD, LED, LCD message, mic volume, video mode,
HDR, smart detection).

Returns {status: "updated", verified, before, after, response}, or {status: "noop", reason,
resource} when every sent leaf already matches (no PATCH is sent). Read-before, no-op,
PATCH, read-after: before/after are the object read before and after the write, verified
is true when the read-after carries every sent leaf value (nested objects such as
osdSettings are compared leaf by leaf, so a partial nested update verifies by the leaves
it sends; sibling keys it does not send are ignored), and response is the PATCH body
verbatim (decoded JSON, the text of a non-JSON body, or null when the body is empty).
verified is false when a sent leaf is missing or differs, and null, with readAfterError, when the
read-after fails or returns no object. Protect writes are enabled by default;
family:protect=deny or UNIFI_WRITE_POLICY=deny refuses the call before any request.
Under dry-run policy nothing is sent: {status: "dry_run", before (the body read first), response
(the preview)}; there is no read-after.

Request body (Protect 7.4.119, PATCH /v1/cameras/{id}; schema "inline requestBody schema") is
passed in `settings`. No key is required; send only the keys to change.
- name: string
- osdSettings: object {isNameEnabled: boolean, isDateEnabled: boolean, isLogoEnabled:
  boolean, isDebugEnabled: boolean, overlayLocation:
  enum[topLeft|topMiddle|topRight|bottomLeft|bottomMiddle|bottomRight]}
- ledSettings: object {isEnabled: boolean, welcomeLed: boolean, floodLed: boolean}
- lcdMessage: oneOf[{type: "DO_NOT_DISTURB", resetAt?} | {type:
  "LEAVE_PACKAGE_AT_DOOR", resetAt?} | {type: "CUSTOM_MESSAGE", text, resetAt?} |
  {type: "IMAGE", text, resetAt?}] (type required; text: string, required for
  CUSTOM_MESSAGE / IMAGE; resetAt: number or null)
- micVolume: number (1-100)
- videoMode: enum[default|highFps|sport|slowShutter|lprReflex|lprNoneReflex|antiFlicker]
- hdrType: enum[auto|on|off]
- smartDetectSettings: object {objectTypes: array of
  enum[person|vehicle|package|licensePlate|face|animal], audioTypes: array of
  enum[alrmSmoke|alrmCmonx|alrmSiren|alrmBabyCry|alrmSpeak|alrmBark|alrmBurglar|
  alrmCarHorn|alrmGlassBreak]}

Example call (update_camera):
    {
      "host": "my-console",
      "camera_id": "66d025b301ebc903e80003ea",
      "settings": {"name": "Front door"}
    }

Args:
    host: Console name or id: the short name from list_hosts (data[].reportedState.hostname or
        reportedState.name, case-insensitive, e.g. "my-console") or the long data[].id
        (MAC:numericId composite). One console serves both Network and Protect.
    camera_id: Protect camera id. Get it from list_cameras (id). Protect id (24-hex) — not a
        Network device UUID.
    settings: Partial update (PATCH; only listed keys change); spec Protect 7.4.119 PATCH
        /v1/cameras/{id} body. Keys: name, osdSettings, ledSettings, lcdMessage, micVolume
        (number 1-100), videoMode, hdrType, smartDetectSettings (nested keys above).

## list_protect_events

Query historical Protect events (motion, smart-detect, sensor open/close, etc.).

A drain of object pages preserves data and the first page's envelope fields, adding _count
and _warnings. A drain of bare arrays returns {result, _count} with _warnings when
applicable. Capped drains also carry incomplete / incompleteReason.

One explicit page (offset given, with or without limit) follows the upstream page's shape:
- a bare-list page is returned as that list: each event verbatim, except that a sensor
  event in it gains _resolved_sensor; no _warnings are attached (a list has no place
  for them), so the epoch-unit and smart-detect warnings are not reported;
- an object page preserves every upstream top-level field verbatim, including data and
  totalCount. Sensor events gain only _resolved_sensor; the page gains _count and the
  epoch-unit and smart-detect _warnings, as a drained result does.

This uses the private /proxy/protect/api/events REST path — the ONLY source of
historical events. The official Protect Integration API exposes events solely over
WebSocket (/v1/subscribe/events) with no REST query endpoint, so do not expect the
integration path to answer this.

REQUIRED: host, start, and end. `start`/`end` are epoch SECONDS as INTEGERS (e.g.
1690000000 for 2023-07-22T04:26:40Z), NOT milliseconds and NOT an ISO 8601 string:
a negative or millisecond-magnitude value (>= 1e11) is not refused: it is converted to
milliseconds like any time, with a `_warnings` entry, and a string fails schema
validation. This differs on purpose from query_isp_metrics, whose start_time/end_time
are ISO 8601 STRINGS — do not carry a format across the two tools.

Sensor events set the top-level ``sensor`` field to null; it is left exactly as sent,
and the sensor id from metadata.sensorId.text is added as ``_resolved_sensor`` (an
additive key, not a controller field) so you can filter/join on it.
Events are passed through verbatim, including identifiers (MAC/IP/hostname/name) and
the metadata.name object carrying camera / recognised-person / license-plate text; the
recognised-person name on face events is at metadata.detectedThumbnails[].matchedName.

The types, smart_detect_types and categories filters are sent as given (an empty list sends no
parameter, so no filter applies; a blank string is sent as is for the upstream to
judge); an empty cameras list applies no camera filter.

Args:
    host: Console name or id: the short name from list_hosts (data[].reportedState.hostname or
        reportedState.name, case-insensitive, e.g. "my-console") or the long data[].id
        (MAC:numericId composite). One console serves both Network and Protect.
    start: REQUIRED. Epoch SECONDS (UTC) as integers, converted to milliseconds internally.
        Bounds are exact millisecond instants; end excludes the remainder of its second.
        History depth is bounded by the NVR's retention.
        (Contrast query_isp_metrics, which wants ISO 8601 strings.)
    end: REQUIRED. Epoch SECONDS (UTC) as integers, converted to milliseconds internally. Ranges
        are exact millisecond instants; end excludes the remainder of its second.
        History depth is bounded by the NVR's retention. (Contrast
        query_isp_metrics, which wants ISO 8601 strings.)
    types: Filter by event TYPE; single value or a list. Verified-present values: motion,
        smartDetectZone, smartAudioDetect, sensorOpened, sensorClosed, access. Smart-detect
        subtypes (person, face, animal, alrmSpeak and so on) are not event types; pass them in
        smart_detect_types instead. An unrecognised value returns zero events.
    cameras: filter by camera NAME or ID; single value or list. Names resolve to IDs: an exact
        match first, then Unicode-normalized (NFC) and case-insensitive, then ignoring
        surrounding whitespace (case kept before case-insensitive); an unknown name errors
        (listing the camera names as the console has them) rather than silently matching
        nothing.
    limit: Requested event count, gathered across effective pages from the beginning (with
        offset, the limit is sent as given on that one page), returning fewer only when the window
        ends. _pageSize reports the requested
        count, the sizes sent, the observed effective size and the returned count. Omit limit
        and offset to drain every event for the window (a wide window can hold tens of thousands
        of events). There is no page cap by default; only the opt-in UNIFI_PAGINATE_MAX_PAGES
        can stop a drain early, and then the result is flagged incomplete rather than truncated.
        Example: `25`.
    offset: Zero-based starting record. Fetches one native page; with limit, that limit is sent on
        the page. Omit both to drain every event for the window.
        Example: `25`.
    order_direction: Optional sort order sent as orderDirection: "ASC" (oldest-first) or "DESC"
        (newest-first). Omitted (default): no orderDirection is sent and the upstream's own
        order applies.
    smart_detect_types: filter by the smart-detect SUBTYPE — person, vehicle, animal, package,
        face, licensePlate (on smartDetectZone events) and the audio alarms alrmSpeak,
        alrmSiren, alrmBark, alrmCarHorn (on smartAudioDetect events). This is a distinct
        upstream parameter from types. The API only honours it when types is also set to the
        relevant event type(s); passing smart_detect_types alone is a silent no-op upstream:
        it is still sent, and the result carries a _warnings entry
        (SMART_DETECT_TYPES_WITHOUT_TYPES). Example: types="smartDetectZone",
        smart_detect_types="person" for just person detections; types="smartAudioDetect",
        smart_detect_types="alrmSpeak" to isolate the dominant audio-alarm noise.
    categories: filter by event category; single value or list. Verified values: motion, smart,
        iot, admin. Unknown values are silently ignored by the upstream API.
    without_descriptions: when true, ask the API to omit each event's description block (~16%
        smaller payload). Opt-in only — full-fidelity records are the default and descriptions
        are never dropped automatically.

## collect_protect_device_changes

Collect Protect device add/remove/modify changes for an explicit number of polls.

Protect's `/v1/subscribe/devices` WebSocket feed is NOT reachable over the Fabric
cloud connector (verified: an upgrade GET returns 404, never 101). This tool is
the REST equivalent: it polls every Protect device family (cameras, sensors, lights,
chimes, viewers, sirens, fobs, relays, speakers, bridges, link-stations, alarm-hubs)
for `poll_count` complete snapshots and reports what changed between consecutive snapshots.
Read-only and stateless.

Returns {_poll_count, _polls, _truncated, changes} (the same _-prefixed run keys as
collect_protect_events). A device object without an id cannot
be diffed: it is listed verbatim under unidentified ([{family, device}], every distinct
one seen in any poll of the run, even one a later poll no longer returns; the same
object with only lastSeen/uptime/upSince changed is one entry, its latest form) and the
result adds incomplete: true with incompleteReason. Each change is
{"change": "added"|"removed"|"modified", "device": {...}} (the verbatim upstream object) —
added/modified carry the current object, removed the last-seen object; the
change label is derived here, the device object is never altered. A device counts
as "modified" only when its upstream object differs after excluding the volatile
heartbeat fields lastSeen/uptime/upSince, so routine beacons do not show as
changes. A family this console's Protect version does not serve (its list answers
404/501) is named under unavailableFamilies ({family: upstream error}) with
incomplete: true, and the other families still count; a family unavailable in either
of two consecutive polls is left out of their diff, so a family that stops or starts
answering never reports its devices removed or added. When every family answers
404/501 (Protect absent) that upstream error is passed straight through. When a poll
fails after an earlier poll succeeded (any error: an HTTP error, a 429 that outlasted
the retries, a transport or shape error), polling stops and the changes gathered so
far are returned with incomplete: true and an incompleteReason carrying that poll's
complete error; a failing first poll raises it.

Required arguments: host (see each parameter's description).

Args:
    host: Console name or id: the short name from list_hosts (data[].reportedState.hostname or
        reportedState.name, case-insensitive, e.g. "my-console") or the long data[].id
        (MAC:numericId composite). One console serves both Network and Protect.
    poll_count: positive integer number of complete snapshots (default 6). At least two
        polls detect changes; elapsed time never interrupts an active snapshot.
    max_changes: Optional early stop: once this many change records accumulate, stop and flag
        `_truncated=true`. Default None (omit it): no limit, all requested polls complete.
    poll_interval_seconds: delay between polls (default 2). Very small values may hit the shared
        429 backoff, which the client already handles.

## Incident evidence

`collect_network_incident_evidence` (Network system log) and
`collect_protect_incident_evidence` (Protect events) read the same routes as
`list_network_events` and `list_protect_events` for one half-open window
(`start` inclusive, `end` exclusive, epoch seconds) and return one closed, versioned
document instead of native entries. The JSON Schema is
[`schemas/incident-document.v1.schema.json`](../schemas/incident-document.v1.schema.json)
(`schema_name` `unifi-fabric-incident-evidence`, `schema_version` 1); every object in it
rejects unknown keys. The native tools are unchanged and stay the verbatim view; each
record keeps the native id in `provenance.record_id`.

What the document states, and what it does not:

- **Sources.** Each Network log class (`log_classes`, default `["all"]`) or Protect
  camera (`cameras`; without it, one source for every camera) is its own source with its
  own `outcome`: `complete`, `empty` (no in-window record), `partial` (with
  `partial_reasons`), or a failure kind (`unsupported`, `permission_denied`,
  `auth_failed`, `rejected`, `unavailable`, `parse_failed`) carrying the HTTP status
  and the upstream message (which always names the request, method and path). One failed
  source makes the document `partial`; every source failing makes it `failed`. A
  failure is never reported as an empty result. An answer of 2xx that carries no
  listing (an empty, scalar or text body, or an object of another shape) is
  `parse_failed` with the HTTP status the console answered: a scalar or text body is
  carried verbatim (secrets scrubbed), an object is described by its keys only.
- **Time.** Each record's `time` names the native field (`timestamp` for Network, the
  event `start` for Protect), its status (`in_window`, `out_of_window`, `missing`,
  `malformed`, `ambiguous_timezone`) and its precision. A record without a usable time
  is kept, counted as untimed and sorted last; the collection time is never used in
  its place.
- **Identity.** `identity.status` is `exact`, `ambiguous` or `missing`, from exact
  identifiers in known fields only (a MAC or IP in a Network event's parameters, a
  Protect camera or sensor id). Names and nearby timestamps never establish an
  identity, and nothing is matched across products.
- **Coverage.** `requested_window`, each source's `queried_window` and
  `observed_window`, the drain state (`pagination.truncated` is `truncated` only when
  the opt-in `UNIFI_PAGINATE_MAX_PAGES` or a stalled drain stopped it; the document then
  also carries the repo-wide `incomplete: true` and an `incompleteReason` naming each
  truncated source) and `retention`,
  which is always `unknown`: neither product reports its oldest kept event, so an empty
  source is not proof that nothing happened.
- **Order, not cause.** Records are sorted by event time, then product, source, native
  id and evidence id. `causality` is always `not_assessed`: two records next to each
  other in time are only that.
- **Stable ids.** `evidence_id` is `SOURCE_ID|id|NATIVE_ID`, or a digest of the
  normalized fields for a record without a native id, so the same evidence read twice
  gets the same ids in the same order. Two rows are the same record only when they are
  identical field for field: a repeat of a native id with a different row is kept and
  counted as `conflicting`, and id-less rows that differ anywhere are never merged (a
  `|n:K` suffix, in read order, keeps their ids apart).
- **Accounting.** For every source `counts.records + counts.duplicates_dropped +
  counts.malformed == counts.retrieved`. A row that is not a JSON object is counted in
  `malformed` and never becomes a record.
- **Wrong type is not absent.** A safe field that is present with a value of the wrong
  JSON type is listed in the record's `attributes.wrong_typed_fields`; an absent or null
  field is not.

Records carry safe fields only (Network: key, event, category, subcategory, severity,
type, status, target; Protect: type, category, smart-detect types, score, end time), never
message text, descriptions, thumbnails or raw payloads. Both collectors are reads. The
Network collector sends only the system-log `all` query POST, which is on the read-POST
allowlist (it fetches log rows and changes nothing), so `UNIFI_WRITE_POLICY=deny` and
`family:network=deny` do not hide it and dry-run policy does not intercept it. Only an
allowlisted class can be collected today (`all`, the default): any other `log_classes`
entry is refused before any request, so use `get_system_log` for another class. A read has
no unknown outcome, so every failure of a source, a 429, a 5xx or a transport error
included, is recorded as that source's failure and the other sources are still read.

## list_recognition_detections

List a recognition group's detections (individual sightings) on a Protect console.

Returns {detections, _count} plus the first page's other envelope fields; _nextPage when
fetching one page, _pageSize ({requested, sent, effective, returned}) when page_size is given,
incomplete / incompleteReason on a capped drain.

One explicit page (page given without page_size) follows the upstream page's shape:
- a bare-list page is returned verbatim, without _warnings (so the epoch-unit warning
  is not reported);
- an object page is returned as {detections, _count} plus its other top-level fields
  (e.g. links) and _nextPage when it has a links.next; it carries the epoch-unit
  _warnings, as a drained result does.

REQUIRED: both `type` and `group_id`. `group_id` identifies which enrolled subject to
list sightings for — obtain a valid one from `list_recognition_groups` (its `id` field,
e.g. face_90); there is no "all groups" mode. Calling without `group_id` fails schema
validation, and passing an id that does not exist on the console returns HTTP 404.

Each detection carries id, eventId (joinable against list_protect_events), thumbnailId
(fetch the crop with get_thumbnail), detectedAt (epoch ms), cameraId, and
matchedGroupConfidence (0-100).

Response shape: {"detections": [...], "_count": N} (plus "_nextPage" when paging manually,
or "incomplete" / "incompleteReason" when a drain was capped). The array key is "detections"
(the upstream key), NOT "data" — unlike the offset-proxy tools that return {"data": [...],
"totalCount": N}; read the list from result["detections"].

`type`: recognition type. Use 'face' or 'vehicle' (singular -- plural forms
  return HTTP 400 from upstream). Forwarded to the API as-is.
`group_id`: REQUIRED. The group's stable id, e.g. face_90 — take it from a
  `list_recognition_groups` result (the `id` field). Not optional; not guessable.
`start/end`: optional time window in epoch SECONDS (UTC), converted to milliseconds
  internally. Verified live: the endpoint filters detections server-side by detectedAt
  against this window, so an arbitrary range (e.g. the last hour, 30 days, or 90 days)
  can be requested directly. Omit both for all detections.
`page`, `page_size`: by default every links.next page is drained so the complete detection
  set for the group (and window, if given) is returned. `page_size=N` returns records
  [(page-1)*N, page*N): exactly N when that many exist, fewer only at the end; `page` is the
  1-based window number in units of page_size (default 1). Resume from _nextPage with the same
  page_size; _pageSize reports the requested, sent, effective and returned sizes. `page` alone
  fetches one native console page.

Example call (list_recognition_detections):
    {"host": "my-console", "type": "face", "group_id": "face_90"}

Args:
    host: Console name or id: the short name from list_hosts (data[].reportedState.hostname or
        reportedState.name, case-insensitive, e.g. "my-console") or the long data[].id
        (MAC:numericId composite). One console serves both Network and Protect.
    type: 'face' or 'vehicle' (singular; plural returns HTTP 400).
    group_id: Recognition group id, e.g. 'face_90'. Get it from list_recognition_groups (id).
        Protect recognition id.
    page_size: Window size N: returns records [(page-1)*N, page*N) gathered across console
        pages; resume from _nextPage with the same page_size. Omit to drain all.
        Example: `100`.
    start: Optional window start, epoch SECONDS UTC. A negative or millisecond-magnitude
        value (>= 1e11) is sent as given with a _warnings entry.
    end: Optional window end, epoch SECONDS UTC. A negative or millisecond-magnitude value
        (>= 1e11) is sent as given with a _warnings entry.
    page: 1-based window number counted in units of page_size (default 1); without page_size,
        one native console page. Example: `2`.

## get_unifi_placement_snapshot

Return a bounded, read-only UniFi topology and placement snapshot.

A projection built by this server onto the closed unifi.placement-snapshot/v1
schema, unlike every other tool, which returns upstream bodies whole: fields are
selected, renamed (snake_case) and derived (a MAC-only device gets a SHA-256 derived
source_id, device_type is a closed enum). Every projected string is the upstream value
verbatim. Use the get_innerspace_*, list_cameras / list_sensors and list_devices tools
for the controller's complete payloads.

This is the canonical placement-consumer projection, not a general-purpose UniFi
payload. It fetches only InnerSpace 3D placement, Protect cameras/sensors, and
Site Manager device inventory through GET-backed helpers; it never invokes a
connector write route. The schema includes provenance and a 120-second freshness
contract. Address and asset fields are included by default: topology[].mac (cameras,
sensors, devices) and topology[].ip (Site Manager devices), placed_devices[].ip / mac
(the InnerSpace device meta), and floors[].image_url / model_url / additional_zip_url /
additional_bin_url (the plan's floor-plan map asset).

Withholding is opt-in: only with UNIFI_REDACT_SECRETS on are those address and asset
fields left out, together with any string value that is a URL, an IP or MAC address,
or carries a credential marker (password, api_key, access token, bearer, cookie,
private key, session/browser id, serial number). Each value left out is counted under
the additive _withheld object (keyed "section.field", e.g. "topology.mac", then by
reason: url, hardware_address, network_address, credential_marker), and
_withheld_how_to_obtain says for each key how to get the value: unset
UNIFI_REDACT_SECRETS, or read it verbatim with the named source tool. With
UNIFI_REDACT_SECRETS off (the default) _withheld is never present. Separately, and in
either mode, records schema v1 cannot represent (not_an_object, no_position,
no_geometry, no_source_id, not_numeric) are counted under the additive _unprojected
object (same shape), and _unprojected_how_to_obtain names for each key the verbatim
read tool (get_innerspace_project, list_innerspace_devices, list_cameras,
list_sensors or list_devices), so nothing is dropped silently.
It runs with any connector-write setting (it never writes).

Returns {schema_version, generated_at, freshness, provenance, floors, walls,
placed_devices, topology, placement_links}, plus incomplete/incompleteReason when a
source list stopped short, _unprojected / _unprojected_how_to_obtain when a record
could not be represented, and (redaction only) _withheld / _withheld_how_to_obtain
when a value was left out.

Required arguments: host (see each parameter's description).

Args:
    host: Console name or id: the short name from list_hosts (data[].reportedState.hostname or
        reportedState.name, case-insensitive, e.g. "my-console") or the long data[].id
        (MAC:numericId composite). One console serves both Network and Protect.

## Protect user and group update results

For `update_protect_user` and `update_protect_user_group`, MCP result metadata
`_meta["unifi/protectPatch"]` reports the resolved console and record in `path`.
Its `outcome` is `sent` after a successful PATCH, `noop` when the requested values
already match, `preview` under dry-run policy, or `refused` when a guarded call
confirms no PATCH was sent. A sent result provides a `before` array of keys to the
server's pre-write record in `structuredContent` when that record can be represented
alongside the upstream fields. Use this metadata when an upstream
field shares a name with a server field.

To guard an update, pass the resolved console ID from `list_hosts` and
`expected_settings_digest`. Compute the lowercase SHA-256 over the UTF-8 bytes
of the current `settings` object serialized as JSON with sorted keys, compact
separators, and non-ASCII characters escaped. The handler compares the digest
against its own bootstrap read before sending the PATCH and echoes it in the
receipt's `guard` field. The private Protect route exposes no conditional PATCH
mechanism, so the comparison uses the handler's last read. Device-tag and notification
updates use the active dry-run policy to classify a preview and preserve upstream
responses that happen to contain preview fields.

## Protect sensor tamper commands

Set `require_exact_target: true` on `clear_sensor_tamper` when calling with a native
console ID from `list_hosts` and a native sensor ID from `list_sensors`. The tool
refuses to send the POST if either resolved ID differs, including when the
selector matches another sensor's name. A guarded relay response includes
`_resolvedProxyPath` with both resolved IDs. The default accepts console and
sensor names.

After a successful guarded POST, `_readAfter` comes from the same console and
credential and must identify the same sensor. If the read cannot confirm that
record, the result keeps the POST status and body and reports `readAfterError`.

Set `require_clear_state: true` to require those exact IDs and a fresh private
read confirming the same sensor is already clear. The endpoint offers no known
atomic precondition, so an alert can arrive after that read and be cleared by the
POST. Use this mode only on a sensor where clearing a newly raised alert is allowed.

Use MCP result metadata `_meta["unifi/protectRead"].path` to verify which console
served a record read. Successful calls to `get_sensor`, `get_sensor_private`,
`get_camera`, and `get_camera_private` include the resolved proxy path. So do
successful `fabric_connector_get` calls for individual private Protect users,
sensors, and cameras. The metadata identifies the route independently of the
upstream record.

## Protect AI policies and camera zones

`list_protect_ai_policies` and `list_ai_ports` return the console's records unchanged.
`update_protect_ai_policy` sends only the fields you give, then reads the policy list back.

`list_camera_detection_zones` returns a camera's detection, line, loiter and motion zone
arrays. `rename_camera_detection_zone` picks one entry by id or exact name and changes only
its name. The whole array is written back, so avoid editing the same camera's zones at the
same time.

Under dry-run policy, `rename_camera_detection_zone` and `update_protect_ai_policy` send
nothing and return `status: "dry_run"`. The `preview` object in the response carries a `body`
field: the request body a live write would send. For a rename, that is the whole zone array
with the one new name.

## Protect MCP resources

Clients that support MCP resources can browse Protect events and camera snapshots with
`resources/list`, `resources/templates/list` and `resources/read`, without a tool call.
Every read calls the read tool named below, with the same API key selection (including
a request's `X-UniFi-Api-Key` header in header key mode), family and request-policy
exposure, redaction setting, secret scrubbing and audit as a direct call of that tool.
The tools themselves are unchanged.

| URI | MIME | Read tool | Content |
|---|---|---|---|
| `unifi-protect://consoles` | `application/json` | `list_hosts` | Every console the keys can see, with its resource URIs. Start here. |
| `unifi-protect://hosts/{host}/events/recent{?window_seconds}` | `application/json` | `list_protect_events` | The console's events for the last `window_seconds` (default 3600), newest first, every page. |
| `unifi-protect://hosts/{host}/events/summary{?window_seconds}` | `application/json` | `list_protect_events` | Counts for the same window: by type, by camera id, by smart-detect type, ongoing, newest and oldest start. |
| `unifi-protect://hosts/{host}/cameras/snapshots` | `application/json` | `list_cameras` | The console's cameras with `snapshot_uri` (and `package_snapshot_uri` for a package camera). |
| `unifi-protect://hosts/{host}/cameras/{camera_id}/snapshot{?channel,high_quality}` | `image/jpeg` | `get_camera_snapshot` | One live snapshot as a binary blob with the upstream Content-Type. |

`host` is a console name or id from `unifi-protect://consoles` or `list_hosts`; an
unknown console fails with the valid choices. `camera_id` is the 24-hex Protect camera
id. `window_seconds` is a positive whole number of seconds and `high_quality` is `true`
or `false`; any other value fails before a request is sent. A missing or inaccessible
camera returns the upstream error and the snapshot-index URI to read.

**Freshness and coverage.** Event resources read the console's event history at read
time; this server keeps no Protect event stream (the Protect event WebSocket is not
reachable over the Fabric connector). Each event payload says so and states its window:

- `source`: `kind` `rest-history`, the tool and route, and `streaming.available: false`.
- `freshness`: `read_at` (UTC), `cached: false`, `updateMode: on-read`, `subscribe: false`.
- `coverage`: the exact window (epoch seconds and ISO 8601), `event_count`, and
  `complete`, which is false only when an operator page cap (`UNIFI_PAGINATE_MAX_PAGES`)
  stopped the read; `envelope` then carries `incomplete` and its reason.

Events are the upstream records, unchanged. The server offers no resource
subscriptions and sends no change notifications: read again to refresh. A resource read
also carries the cache hint `ttlMs: 0`, `cacheScope: private` on every protocol version
that sends hints, whatever `UNIFI_MCP_CACHE_TTL` is, so a client or gateway never reuses
or shares one caller's events or snapshots.

A resource is listed only while its read tool is exposed: with `UNIFI_FAMILY_ALLOW` or
`UNIFI_EXCLUDE` (or a request policy header) removing the Protect family, the templates
disappear and a read is refused as `tool_not_exposed`. URIs hold only a console, a camera
id and the options above, never a key or token.

## get_api_key_access

Show what a configured API key is and what it can reach (`whoami`, `GET /v1/whoami`), before
calling a surface that may answer 403.

With one configured key, or `key_label`, the result is the upstream body unchanged: `data.key`
(`id` is a display ID, never the secret), `data.principal`, `data.grants` (v1 keys),
`data.keyGrants` (v2 keys) and `data.reach` (per surface: `allowed`, `reason`, `writes`). With
several keys, `key_label` adds `_key_labels`. Without `key_label`, several keys return
`byKey[<label>]` bodies and `_key_labels`; a failed key is listed under `errors`.

## Server diagnostics

Use [`get_server_diagnostic_bundle`](#get_server_diagnostic_bundle) when a bug report needs
facts about this MCP server: package and dependency versions, a settings summary, the effective
write and exposure policy, the transport modes, cache counts, and a status and source for every
section. By default it reads local state only and sends no UniFi request. It never includes key
values or labels, tokens, file paths, URLs, hosts or identifiers, and it is never saved or sent
anywhere: read it, then share it yourself.

## get_server_diagnostic_bundle

Build a sanitized diagnostic bundle about this MCP server to attach to a bug report.
It describes the server, not your network: use `generate_support_file` /
`get_support_file` (Network) or `create_innerspace_support_dump` for controller and
device support files, which are separate and unchanged.

- **Default: local and cached only.** With no arguments the bundle reads the installed
  package and dependency versions, Python version and OS family, the documented
  settings (as enums, booleans, numbers and counts), the effective write and exposure
  policy with its digest, the transport, auth and TLS modes, the registry cache counts
  and the number of tools in the catalog. It sends no request to any console or to the
  Site Manager API; `collection.upstreamRequests` reports the count, 0 by default.
- **Opt-in live probes.** `live_probes` takes only `"hosts"` (`list_hosts`,
  `GET /v1/hosts`) and `"sites"` (`list_sites`, `GET /v1/sites`). Each runs once per
  configured API key and reports a status, a record count, a duration and a reason such
  as `HTTP 401`, `unexpected-shape`, `incomplete` or `no-api-key`. No record is copied. An unknown probe name is refused before any
  request, listing the valid names. Each probe drains the full list once per key, so
  call it when diagnosing, not on a schedule: do not poll it. There is no lock or
  cooldown; the cost is the same as one `list_hosts` plus one `list_sites` call.
- **Partial results.** Every section has a `status` (`complete`, `partial`, `failed` or
  `unavailable`) and a `source` (`local:settings`, `cache:registry`,
  `live:site-manager`, ...). A section or probe that fails is reported as failed with
  an exception type name or HTTP status, and the rest of the bundle is still returned.
- **Credential-provider settings.** `configuration.apiKeys.providers` shows whether
  each key-file and helper-command setting (`keyFile`, `keysFile`, `keyCommand`,
  `keysCommand`) is set, as a boolean only: never a path, a command, an argument or
  file content.
- **Never collected.** API key values and labels (keys are numbered), tokens and
  passwords, file paths, host names, IP addresses, ports, URLs (including
  `UNIFI_API_BASE_URL`; the bundle says only whether it is customised), console, site
  and device identifiers, upstream bodies, headers and error messages, and every
  environment variable other than the settings it summarises. The bundle lists these
  under `neverCollected`.
- **Sanitization.** The bundle is built from that allowlist, then the server's central
  scrubber removes any configured secret (API keys, `MCP_BEARER_TOKEN`,
  `MCP_TLS_KEY_PASSWORD`, `UNIFI_AUDIT_HMAC_KEY`, and keys bound to the current
  request in header mode) from the whole result and checks it again; `sanitization`
  reports the outcome. If a secret were still found, every section would be withheld.
- **Header mode.** With `UNIFI_KEY_MODE=header`, probes run with the key on that request
  and `apiKeys.count` shows configured keys only, which is 0.
- **Trace export and remote audit.** `traceExport` is `on` or `off`, and the audit section
  has `remoteSinkConfigured` and `remotePlaintext` booleans. Never an endpoint, a header or
  a URL.
- **Review before sharing.** The bundle exists only in the tool response. The server
  does not save it to disk, so there is nothing to clean up, and it never sends it
  anywhere. Read it, then share it yourself.

Example: `get_server_diagnostic_bundle()` for the local bundle, or
`get_server_diagnostic_bundle(live_probes=["hosts"])` to also check that each key can
list its consoles.

The split between cached diagnostics and an explicit allowlist of live probes follows
the sanitized support-bundle design of
[sirkirby/unifi-mcp](https://github.com/sirkirby/unifi-mcp/blob/7a40f40fd2af69bc5cd0c6b531888f54601cc613/packages/unifi-mcp-shared/src/unifi_mcp_shared/support_bundle.py)
(MIT); no code was copied.

## Generic Fabric Connector Relay (guarded)

Ubiquiti's official Network Cloud Connector (and the Site Manager v1.0.0 OpenAPI) document a generic method relay family — `GET | POST | PUT | PATCH | DELETE /v1/connector/consoles/{id}/*path` — that forwards a request through Fabric to a console's `/proxy/<path>` surface. The typed console tools (Network, Protect, InnerSpace) ride that connector. The Site Manager reads of hosts, sites, devices, ISP metrics and SD-WAN configs, and the Mobility and Carrier Fabric tools, call their `api.ui.com` cloud routes directly (`/v1/hosts`, `/v1/sites`, `/v1/devices`, `/v1/isp-metrics/...`, `/v1/sd-wan-configs`, `/v1/mobility/...`, `/v1/carrier/...`) without the connector. The `fabric_connector_*` family exposes the relay **directly**, as a guarded escape hatch for a controller-supported route that has no typed wrapper yet (a per-device Classic REST config route, a legacy InnerSpace save route, etc.). Verb references: [Connector PUT](https://developer.ui.com/network/v11.1.65/connectorput), [Connector PATCH](https://developer.ui.com/network/v11.1.65/connectorpatch) (documented against Network app **v11.1.65**), and the Site Manager **v1.0.0** OpenAPI.

| Tool | Availability |
|------|--------------|
| `fabric_connector_get` | Read; available by default and under every write opt-out. A known state-changing GET route (see `fabric_connector_get` for all four registered action GETs) is a write: it follows the same opt-outs, read-only mode and dry-run as the mutation tools (no `confirm`) |
| `fabric_connector_post` | Mutation — writes **enabled by default**; opt out with `UNIFI_WRITE_EXCEPTIONS=family:connector=deny`. `confirm` is accepted and ignored |
| `fabric_connector_put` | Mutation — writes **enabled by default**; opt out with `UNIFI_WRITE_EXCEPTIONS=family:connector=deny`. `confirm` is accepted and ignored |
| `fabric_connector_patch` | Mutation — writes **enabled by default**; opt out with `UNIFI_WRITE_EXCEPTIONS=family:connector=deny`. `confirm` is accepted and ignored |
| `fabric_connector_delete` | Mutation — writes **enabled by default**; opt out with `UNIFI_WRITE_EXCEPTIONS=family:connector=deny`. `confirm` is accepted and ignored |

**`path`** is the relay-relative application path *after* `/proxy/` — e.g. `network/integration/v1/sites`, `network/api/s/{site}/rest/device/{id}`, or `innerspace/api/shapes/{id}`. Use the `{site}` (slug) or `{site_id}` (UUID) placeholder for the site segment; the server resolves the site through the Registry and substitutes its slug or UUID, and the result reports the path as sent, substituted site included, under `resolvedPath`. Like `path`, `resolvedPath` is relative to the console's `/proxy/`: the console id (resolved from `host`) and the API key are never part of either.

Guards (all enforced, none optional):

- **Registry-only identity** — `host` (name/id) resolves to the owning API key + host id; `{site}`/`{site_id}` are substituted from the Registry.
- **Route classes** (a route-to-area map, not a capability cap): Network `integration/v1`, Network Classic `api/s/{site}/rest|cmd|stat` (and every other Classic route), Network `v2/api`, Protect `integration/v1` and `api`, InnerSpace `integration/v1` and `api`, Access `integration/v1` and `api` each map to a `routeClass`, so a per-area write opt-out binds the relay as it binds that area's typed tools. Any other valid path (for example `talk/...`, `connect/...`, `drive/...`) relays with `routeClass: "unclassified"`: a GET always, and a mutation unless a per-area deny entry of `UNIFI_WRITE_EXCEPTIONS` (`family:network=deny`, `family:protect=deny`, `family:mobility=deny`, `family:carrier=deny` or `family:innerspace=deny`) is set. Its area cannot be proven, so while one is set the mutation is refused, naming the active entries.
- **Positive-charset path validation** — `..`, `%`-encoding, backslash, whitespace, control characters, `//` empty segments, and a URL scheme (`://`) are rejected before any network call.
- **Mutation gating (read + write on by default)** — an ordinary GET read is always available. A known state-changing GET route (see `fabric_connector_get` for all four registered action GETs) is a write: `family:connector=deny`, `family:protect=deny` and `UNIFI_WRITE_POLICY` (`deny` or `dry-run`) apply to it as to a mutation, and it is sent once. Connector writes are **enabled by default**; a deployment opts out by setting `UNIFI_WRITE_EXCEPTIONS=family:connector=deny` (see [Enabling / disabling connector writes](CONFIGURATION.md#enabling--disabling-connector-writes)). When opted out, a mutation is refused before the console is touched. The `confirm` argument is accepted for compatibility but is ignored.
- **Area opt-outs apply to the relay** — a relayed mutation on a `network/` route is refused before the console is touched when `family:network=deny` opts Network out, one on a `protect/` route when `family:protect=deny` opts Protect out, and one on an `innerspace/` route when `family:innerspace=deny` opts InnerSpace out, exactly as the typed write tools of those areas are; the Mobility and Carrier Fabric opt-outs are honoured the same way for any relay route of their area (both live on Site Manager cloud routes the console relay does not reach). The refusal names the entry.
- **No 429 auto-retry on a write** — a relayed POST/PUT/PATCH/DELETE is sent once and an HTTP 429 is raised with the upstream body (the server-wide retry rule: only a read via GET is retried; a relayed GET of any state-changing route in the `fabric_connector_get` list is sent once too), because the relay cannot tell a physical action (a siren, a relay output, a Classic `cmd`) from a settings write and a retry can repeat it. The read-before / read-after GETs keep the GET retry.
- **Read-before / write / read-after** — for PUT/PATCH/DELETE the resource is read before and after the write (`readBefore` / `readAfter`), and the no-op verdict compares only what the write requests (`_no_op_verdict` in `src/unifi_fabric/families/connector/connector.py`). A PUT/PATCH with a JSON object body is `noOp: true` when the write and both reads answered 2xx and every leaf the body names holds the same value (type-strict) before and after; unrequested siblings never count, so an unchanged requested `enabled` beside a changed `updatedAt` is still `noOp: true`. A requested leaf that differs, appears or disappears is `noOp: false`; a requested leaf absent from both reads, or a read that is not one JSON object, is `noOp: null` with `noOpReason`. A body-less write, a non-object body, or an empty object (`{}`) falls back to comparing the two whole reads, so a change only to `updatedAt` makes an empty-object PATCH `noOp: false`. A Classic `rest/device/<_id>` write reads the site's `stat/device` list narrowed to that device and compares only the fields the body writes (`noOpBasis`). A DELETE is `noOp: false`, `changed: true` only when the read-after answers 404; one still readable afterwards is `noOp: null` ("deletion not confirmed"). `noOp` is null when it cannot be told (a rejected write, a failed or non-2xx read: `readAfterError`), and `changed` is present only beside a non-null `noOp`.
- **Classic `meta.rc` errors** — a Classic route (`network/api/...`) reports its outcome in the body: HTTP 200 with `meta.rc` other than `"ok"` (e.g. `{"meta": {"rc": "error", "msg": "api.err.Invalid"}, "data": []}`) is a rejected request. The relay reports it the way it reports any upstream error status, without raising: `status` and `body` stay verbatim and the result gains `_classicRcError` (the reason, `meta.msg` included); the write then has no `noOp` / `changed` verdict. A `readBefore` / `readAfter` answered that way carries the same marker and never counts as a successful read.
- **Network v2 `error` envelope** — a Network v2 reply (`network/v2/api/...`) with a 2xx status and a body whose only member is `error`, an object with a `code` and a `message` (e.g. `{"error": {"code": 400, "message": "api.err.InvalidPayload"}}`), is a rejected request, not a success. Ubiquiti's own code sends such errors with a 4xx or 5xx status, so this guards against a status-rewriting proxy. Typed tools raise with the complete body verbatim and audit a write as `upstream_error_body`. The relay reports it without raising: `status` and `body` stay verbatim and the result gains `_upstreamError` (the reason); the write then has no `noOp` / `changed` verdict, and a `readBefore` / `readAfter` answered that way carries the same marker. Only that exact shape counts; a record or list that holds an `error` field is passed through unchanged. See [RETRY.md](RETRY.md).
- **Rate-limit buckets** — `GET /v1/hosts` and every other non-connector `/v1` route share one process-wide budget of 9,000 requests per minute, and `/ea` routes one of 80; neither consumes a console's connector budget ([RETRY.md](RETRY.md#connector-pacing)).
- **Fabric connector limits** — the pinned Site Manager spec limits each proxied request to 25 seconds (HTTP 408), each console to 100 requests per minute (HTTP 429) and the upstream response body to 10 MB, and requires console firmware 5.0.3 or later. A connector error that matches (a 408, a 429, or a 502 that may be a response over 10 MB) keeps its status and body verbatim and gains a hint (the relay adds it as `_hint`; a raised 429 carries it after the body). A 408 or 502 on a write means the outcome is unknown: read the resource back before retrying; the write is never retried automatically. Details and the spec sections: [RETRY.md](RETRY.md#fabric-connector-limits-http-408-429-502).
- **HTML 404 from `/v2/api/stats/*`** — the console's Network application does not serve that statistics route. The routes are in Ubiquiti's Network 10.6.109 and 11.0.99 server packages, so the Network version alone does not explain the 404. The body stays verbatim and a hint follows it.
- **Scope guard** — an optional `scope` (`device` / `site` / `global`) is cross-checked against the path so a site-global setting route (e.g. `global_switch.stp_version`) cannot be driven by a device-scoped request.
- **Verbatim bodies + audit** — the relayed upstream body is returned unchanged, except that the server's own configured secrets (its API keys, `MCP_BEARER_TOKEN`, `MCP_TLS_KEY_PASSWORD`) are always replaced by `***` if the body echoes them (credential fields are masked only when the operator opts in with [`UNIFI_REDACT_SECRETS`](CONFIGURATION.md#credential-redaction), which covers this relay like every tool); every relayed body carries the upstream `contentType`. JSON is returned decoded and any other text exactly as received (decoded in its declared charset, such as latin-1), under `body`. A **binary** body (a non-text Content-Type such as `image/jpeg` or `application/octet-stream`, or bytes that do not decode in the declared charset, UTF-8 when none) is returned the way the typed binary tools return bytes: complete, with no size cap, base64-encoded under `bodyBase64` with `sizeBytes`, and `body` null. The same applies to the write responses and to `readBefore` / `readAfter`. A 3xx is never followed: its response headers (`Location` included; credentials and cookies excluded) come back under `headers`, on the write and on `readBefore` / `readAfter`. Bodies are not logged, except the upstream error body of a failed write while the audit log is on ([`UNIFI_LOG_LEVEL`](CONFIGURATION.md#unifi-api-settings)). Audit is best-effort and off by default: with [`UNIFI_AUDIT_SINK`](CONFIGURATION.md#audit-log) and [`UNIFI_AUDIT_LOG`](CONFIGURATION.md#audit-log) both unset (effective sink `none`), a relayed mutation writes no audit record; setting `UNIFI_AUDIT_LOG` (effective sink `file`), `UNIFI_AUDIT_SINK=stderr`, or `UNIFI_AUDIT_SINK=remote` while [`UNIFI_AUDIT_LEVEL`](CONFIGURATION.md#audit-log) is enabled (`normal`, the default, or `debug`) records every relayed mutation attempt to that sink (`UNIFI_AUDIT_SINK=remote` with `UNIFI_AUDIT_LOG` set writes both), whereas `UNIFI_AUDIT_LEVEL=off` suppresses mutation records even with a sink configured. Separately, each attempt emits a best-effort INFO log line, `connector-relay-audit` (host, site, method, path, confirm, outcome, status). Neither contains the API key.
- **Dry-run** — under `UNIFI_WRITE_POLICY=dry-run` (or a matching `dry-run` exception) a relayed mutation is not sent: the result's `status` is `"dry_run"` (never an HTTP status) and `body` is the preview, and the audit line says `outcome=dry_run` with no status.

A 4xx/5xx from the relay is returned as `status` (not raised), so an invalid-ID probe surfaces its own reachability status. Undocumented legacy routes remain **experimental** until persistence and rollback are proven against a live console.

**Live decision-closing probe procedures** (documented; each is deferred to a maintenance window and is covered only by hermetic tests in this repo, never run live here):

1. *InnerSpace save route.* `PATCH innerspace/api/shapes/00000000-0000-0000-0000-000000000000` with an empty/invalid body. Expect a 4xx (`400/404/405/422` = route/method reachability evidence). **A 200/204 is an immediate stop condition** — do not use a real shape ID and do not issue a collection create/delete. Only after the route + schema are confirmed: one low-stakes reversible shape update, read back, restore the exact original shape, verify persistence on a fresh read. A 401/403 on the legacy namespace is auth/namespace gating, not a write path.
2. *Per-device STP/PoE config.* Read the target switch via `network/api/s/{site}/rest/device/{id}` (scope `device`), probe with the exact current value first (a same-value write → `noOp: true`), then change only that switch's STP priority (or a harmless empty-port field), read back via `/stat/device` (the controller has no GET on `/rest/device`; the relay's own read-before/read-after use `stat/device` for this route), then restore the original value and verify. Global `global_switch.stp_version` is site-wide — the scope guard refuses it for a `device`-scoped request; keep it to a separately named site-wide path.

### Undeclared gzip responses

The connector can return a gzip body without `Content-Encoding`. The server inflates it when the content type is `text/*`, JSON (`application/json`, `*+json`), `application/x-ndjson` or `application/csv`, up to 32 MiB; a larger body fails the call, and a write's outcome is then unknown. An invalid stream is passed through unchanged. Typed binary downloads keep a successful body's exact bytes.

## Fabric connector limits

What the relay and the typed console tools do when the connector answers with a limit or a failure. Every line below is the behaviour of the server code; the connector's own published limits are not restated here.

- **HTTP 429 on a read.** A read sent as `GET` through the Fabric connector waits the upstream `Retry-After` value (longer only if the trailing count still needs time to fall below 90) or one 60-second window (up to 64 seconds) when no `Retry-After` is present, within a 120-second per-call wait budget (3 sends when repeated 429s carry no `Retry-After`; see [Connector pacing](RETRY.md#connector-pacing) in `RETRY.md`). After the budget is exhausted the call fails with a rate-limit error that carries the upstream body.
- **HTTP 429 on anything else.** A write (`POST`, `PUT`, `PATCH`, `DELETE`), a read that is sent as a `POST`, and a state-changing `GET` (see `fabric_connector_get` for all four routes) are sent once. The 429 is raised with its body and never retried, because it does not prove the request was not acted on. Every `fabric_connector_post`, `fabric_connector_put`, `fabric_connector_patch` and `fabric_connector_delete` call follows this rule.
- **HTTP 408, 502, 503 and 504 on a write.** The error carries an added hint that the outcome is unknown: the change may or may not have been applied, so read it back before retrying. The write is not retried.
- **Network errors.** A timeout or connection failure raises at once, without a retry.
- **Classic `meta.rc` errors.** A Classic route that answers HTTP 200 with a `meta.rc` other than `"ok"` is a rejected request. The typed tools raise it as an error. The `fabric_connector_*` relays return `status` and `body` verbatim and add `_classicRcError`; the write then has no `noOp` or `changed` verdict.
- **Redirects and body size.** A 3xx is never followed: its headers (`Location` included, credentials and cookies excluded) come back under `headers`. The server adds no size cap of its own to a relayed body; a binary body comes back complete under `bodyBase64`.

See [Generic Fabric Connector Relay (guarded)](#generic-fabric-connector-relay-guarded) for the guards on the relay itself.

## fabric_connector_post

HTTP 401/403 retains the complete upstream body and status and adds _hint naming
the API key variable or multi-key label, with setup or permission guidance.

Relay a POST (create/command) through the Fabric connector. Writes to the controller.

Connector writes are enabled by default; the connector flag refuses this only when
UNIFI_WRITE_EXCEPTIONS contains family:connector=deny for a read-only
deployment (checked before any network call). The confirm argument is accepted and
ignored. POST targets a collection
or command route (e.g. ``network/api/s/{site}/cmd/...``); it has no GET twin, so no
read-before/after is performed. The upstream status/body (verbatim) and routeClass are
returned; a 4xx/5xx other than 429 is reported, not raised (a 429 is raised, see below).

See fabric_connector_get for host/path/site/scope semantics. body: the JSON request body.
Every attempt is logged as a `connector-relay-audit` INFO line on stderr and, only when the
opt-in audit stream is configured (`UNIFI_AUDIT_LOG` or `UNIFI_AUDIT_SINK`), recorded in it
(never the API key value).

Request body: free-form. Generic relay: the body is forwarded verbatim; its shape is whatever
the target route's own spec defines (Network 11.1.65 / Protect 7.4.119 for integration routes;
classic network/api and network/v2 routes have no published spec). POST has no GET twin; no
read-before/after. Note: a PUT to an Integration ordering route needs its query params:
pass them in params (the typed tool is set_firewall_policy_ordering).
Returns — {method, routeClass, scope, path, resolvedPath, status, contentType, body,
writeEnabled}; body is the upstream body verbatim (decoded JSON, the exact text
of a non-JSON body, or null when empty). A binary body comes back complete as bodyBase64
(base64) plus sizeBytes, with body null (text in its declared charset, such as
latin-1, is decoded with it); contentType is the upstream Content-Type.
A 3xx (never followed) also returns its response headers (Location included; credentials
and cookies excluded) under headers. Under dry-run policy nothing is sent: status is
"dry_run" (never an HTTP status) and body is the preview.
Refused when — family:connector=deny is set, UNIFI_WRITE_POLICY=deny is set, the
path is a protect/ route while family:protect=deny is set (every area
write opt-out applies to the relay too), or the route is unclassified while any area write
opt-out is active. A Classic route (network/api/...) answered 2xx without meta.rc "ok" is an
upstream error: status and body stay verbatim and _classicRcError gives the reason. The write
is sent once: an HTTP 429 is raised with the upstream body, never auto-retried (a retry can
repeat a physical action).

Note — Typed equivalent: create_firewall_zone_proxy (Network 11.1.65 "Create or update firewall
zone").

Example call (fabric_connector_post):
    {
      "host": "my-console",
      "site": "Default",
      "path": "network/integration/v1/sites/{site_id}/firewall/zones",
      "body": {"name": "IoT", "networkIds": ["3fa85f64-5717-4562-b3fc-2c963f66afa6"]}
    }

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
        Network 11.1.65 for network/integration/v1). Use the typed tool when one exists.
        Free-form JSON value: object, array, string, number, boolean or null. The caller-chosen
        route determines its shape.
    confirm: Ignored; accepted for backward compatibility. The call executes immediately when
        made unless the operator opted in to dry-run policy (then nothing is sent upstream and
        a preview of the request is returned).
    scope: Optional 'device'|'site'|'global'. Cross-checked against path: 'device' rejects
        global-setting routes; 'site'/'global' reject /rest|/stat/device.
    params: Optional query-string parameters sent with the write (and with the
        read-before/read-after GET for PUT/PATCH/DELETE), e.g. the
        sourceFirewallZoneId/destinationFirewallZoneId of an Integration ordering route.
        Free-form JSON object; the caller-chosen route determines its shape.

## fabric_connector_put

HTTP 401/403 retains the complete upstream body and status and adds _hint naming
the API key variable or multi-key label, with setup or permission guidance. Read-before
and read-after GET failures carry the same additive hint.

Relay a PUT (full replace) through the Fabric connector. Writes to the controller.

Connector writes are enabled by default; the connector flag refuses this only when
UNIFI_WRITE_EXCEPTIONS contains family:connector=deny. The confirm
argument is accepted and ignored. PUT has a GET
twin at the same resource path, so the resource is read BEFORE and AFTER the write and
the result carries readBefore / readAfter / noOp (diff-based: a same-value write is
flagged noOp=true). Use this for reversible per-device config probes (e.g. Classic REST
``network/api/s/{site}/rest/device/{id}``); scope='device' guards against selecting a
site-global setting route. The controller has no GET on ``rest/device`` (it answers 404),
so for that route the reads are the site's ``stat/device`` list narrowed to the device
(``readBefore.twin`` names the route read), and noOp / changed compare only the fields
the body writes, since stat/device also carries live statistics that change between any
two reads. ``noOpBasis`` gives the route read and the compared fields; noOp is null when
the device or one of those fields is missing from a read. EXPERIMENTAL for undocumented legacy routes until persistence
and rollback are proven live.

See fabric_connector_get for host/path/site/scope semantics. body: the JSON request body.

Request body: free-form. Generic relay: the body is forwarded verbatim; its shape is whatever
the target route's own spec defines (Network 11.1.65 / Protect 7.4.119 for integration routes;
classic network/api and network/v2 routes have no published spec). PUT/PATCH/DELETE read the
same path before and after (Classic rest/device/{id}: stat/device, see fabric_connector_put)
and return readBefore/readAfter/noOp. Note: a PUT to an Integration
ordering route needs its query params: pass them in params (the typed tool is
set_firewall_policy_ordering).
Returns — {method, routeClass, scope, path, resolvedPath, status, contentType, body,
writeEnabled, readBefore, readAfter, noOp[, changed]}; body and
readBefore/readAfter.body are verbatim (decoded JSON, the exact text of a non-JSON body, or
null when empty). A binary body (the write's or a read's) comes back complete as bodyBase64
(base64) plus sizeBytes, with body null (text in its declared charset, such as
latin-1, is decoded with it); each carries the upstream contentType. A read that
fails is {status: null, error}; when the read-after fails or answers non-2xx,
readAfterError gives the reason — the write itself was still sent and its status/body are
reported. A 3xx (never followed) also returns its response headers (Location included;
credentials and cookies excluded) under headers.
noOp is true only when the write and both reads answered 2xx and every leaf the body
sends is identical in both reads (unrequested siblings are ignored; a body-less write
compares whole bodies). A DELETE is confirmed only by a 404 read-after: noOp: false,
changed: true; a read-after that still returns the resource is noOp: null with noOpReason
"deletion not confirmed". noOp is null when it cannot be told (noOpReason or
readAfterError says why).
changed (= not noOp) is present only when noOp is non-null; when noOp is null the key is
absent. Under dry-run policy nothing is sent: status is "dry_run" (never an HTTP status),
body is the preview, readAfter / noOp are null and changed is absent.
The dry-run body is the {method, path, params, body} preview. If post-write processing fails,
the write status and raw body are still returned with postWriteError. For rest/device,
readBefore/readAfter.body holds the full stat/device list, comparisonRecords holds the matched
record, `twin` names the GET twin and twinError says why a device could not be compared.
Refused when — family:connector=deny is set, UNIFI_WRITE_POLICY=deny is set, the
path is a protect/ route while family:protect=deny is set (every area
write opt-out applies to the relay too), or the route is unclassified while any area write
opt-out is active. A Classic route (network/api/...) answered 2xx without meta.rc "ok" is an
upstream error: status and body stay verbatim and _classicRcError gives the reason. The write
is sent once: an HTTP 429 is raised with the upstream body, never auto-retried (a retry can
repeat a physical action).

Note — Classic REST device route (no published spec); read-before/after reports noOp.

Example call (fabric_connector_put):
    {
      "host": "my-console",
      "site": "Default",
      "path": "network/api/s/{site}/rest/device/65f1c0ffee0123456789abcd",
      "body": {"name": "Core switch"},
      "scope": "device"
    }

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
        Network 11.1.65 for network/integration/v1). Use the typed tool when one exists.
        Free-form JSON value: object, array, string, number, boolean or null. The caller-chosen
        route determines its shape.
    confirm: Ignored; accepted for backward compatibility. The call executes immediately when
        made unless the operator opted in to dry-run policy (then nothing is sent upstream and
        a preview of the request is returned).
    scope: Optional 'device'|'site'|'global'. Cross-checked against path: 'device' rejects
        global-setting routes; 'site'/'global' reject /rest|/stat/device.
    params: Optional query-string parameters sent with the write (and with the
        read-before/read-after GET for PUT/PATCH/DELETE), e.g. the
        sourceFirewallZoneId/destinationFirewallZoneId of an Integration ordering route.
        Free-form JSON object; the caller-chosen route determines its shape.

## fabric_connector_patch

HTTP 401/403 retains the complete upstream body and status and adds _hint naming
the API key variable or multi-key label, with setup or permission guidance. Read-before
and read-after GET failures carry the same additive hint.

Relay a PATCH (partial update) through the Fabric connector. Writes to the controller.

Connector writes are enabled by default; the connector flag refuses this only when
UNIFI_WRITE_EXCEPTIONS contains family:connector=deny. The confirm
argument is accepted and ignored. PATCH has a
GET twin, so read-before/write/read-after with noOp detection applies (see
fabric_connector_put). The candidate legacy InnerSpace save route
(``innerspace/api/shapes/{id}``) is a PATCH; probe it with a nonexistent shape ID and an
empty/invalid body first — a 4xx is reachability evidence, and a 200/204 on such a probe
is a stop condition, not a success. EXPERIMENTAL until persistence/rollback are proven.

See fabric_connector_get for host/path/site/scope semantics. body: the JSON request body.

Request body: free-form. Generic relay: the body is forwarded verbatim; its shape is whatever
the target route's own spec defines (Network 11.1.65 / Protect 7.4.119 for integration routes;
classic network/api and network/v2 routes have no published spec). PUT/PATCH/DELETE read the
same path before and after (Classic rest/device/{id}: stat/device, see fabric_connector_put)
and return readBefore/readAfter/noOp. Note: a PUT to an Integration
ordering route needs its query params: pass them in params (the typed tool is
set_firewall_policy_ordering).
Returns — {method, routeClass, scope, path, resolvedPath, status, contentType, body,
writeEnabled, readBefore, readAfter, noOp[, changed]}; body and
readBefore/readAfter.body are verbatim (decoded JSON, the exact text of a non-JSON body, or
null when empty). A binary body (the write's or a read's) comes back complete as bodyBase64
(base64) plus sizeBytes, with body null (text in its declared charset, such as
latin-1, is decoded with it); each carries the upstream contentType. A read that
fails is {status: null, error}; when the read-after fails or answers non-2xx,
readAfterError gives the reason — the write itself was still sent and its status/body are
reported. A 3xx (never followed) also returns its response headers (Location included;
credentials and cookies excluded) under headers.
noOp is true only when the write and both reads answered 2xx and every leaf the body
sends is identical in both reads (unrequested siblings are ignored; a body-less write
compares whole bodies). A DELETE is confirmed only by a 404 read-after: noOp: false,
changed: true; a read-after that still returns the resource is noOp: null with noOpReason
"deletion not confirmed". noOp is null when it cannot be told (noOpReason or
readAfterError says why).
changed (= not noOp) is present only when noOp is non-null; when noOp is null the key is
absent. Under dry-run policy nothing is sent: status is "dry_run" (never an HTTP status),
body is the preview, readAfter / noOp are null and changed is absent.
The dry-run body is the {method, path, params, body} preview. If post-write processing fails,
the write status and raw body are still returned with postWriteError. For rest/device,
readBefore/readAfter.body holds the full stat/device list, comparisonRecords holds the matched
record, `twin` names the GET twin and twinError says why a device could not be compared.
Refused when — family:connector=deny is set, UNIFI_WRITE_POLICY=deny is set, the
path is a protect/ route while family:protect=deny is set (every area
write opt-out applies to the relay too), or the route is unclassified while any area write
opt-out is active. A Classic route (network/api/...) answered 2xx without meta.rc "ok" is an
upstream error: status and body stay verbatim and _classicRcError gives the reason. The write
is sent once: an HTTP 429 is raised with the upstream body, never auto-retried (a retry can
repeat a physical action).

Note — Typed equivalent: patch_firewall_policy. Network 11.1.65 "Patch firewall policy" only
defines loggingEnabled and reportFlowEnabled.

Example call (fabric_connector_patch):
    {
      "host": "my-console",
      "site": "Default",
      "path":
        "network/integration/v1/sites/{site_id}/firewall/policies/3fa85f64-5717-4562-b3fc-2c963f66afa6",
      "body": {"loggingEnabled": true},
      "scope": "site"
    }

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
        Network 11.1.65 for network/integration/v1). Use the typed tool when one exists.
        Free-form JSON value: object, array, string, number, boolean or null. The caller-chosen
        route determines its shape.
    confirm: Ignored; accepted for backward compatibility. The call executes immediately when
        made unless the operator opted in to dry-run policy (then nothing is sent upstream and
        a preview of the request is returned).
    scope: Optional 'device'|'site'|'global'. Cross-checked against path: 'device' rejects
        global-setting routes; 'site'/'global' reject /rest|/stat/device.
    params: Optional query-string parameters sent with the write (and with the
        read-before/read-after GET for PUT/PATCH/DELETE), e.g. the
        sourceFirewallZoneId/destinationFirewallZoneId of an Integration ordering route.
        Free-form JSON object; the caller-chosen route determines its shape.

## fabric_connector_delete

HTTP 401/403 retains the complete upstream body and status and adds _hint naming
the API key variable or multi-key label, with setup or permission guidance. Read-before
and read-after GET failures carry the same additive hint.

Relay a DELETE through the Fabric connector. Irreversible write to the controller.

Connector writes are enabled by default; the connector flag refuses this only when
UNIFI_WRITE_EXCEPTIONS contains family:connector=deny. The confirm
argument is accepted and ignored. DELETE has a
GET twin, so the resource is read before and after; a delete is confirmed only by a 404
read-after following a 2xx read-before (noOp false, changed true). There is no undo: confirm the
exact resource path before calling.

See fabric_connector_get for host/path/site/scope semantics. body: optional JSON body.

Request body: free-form. Generic relay: the body is forwarded verbatim; its shape is whatever
the target route's own spec defines (Network 11.1.65 / Protect 7.4.119 for integration routes;
classic network/api and network/v2 routes have no published spec). PUT/PATCH/DELETE read the
same path before and after (a DELETE always reads its own path)
and return readBefore/readAfter/noOp. Note: a PUT to an Integration
ordering route needs its query params: pass them in params (the typed tool is
set_firewall_policy_ordering).
Returns — {method, routeClass, scope, path, resolvedPath, status, contentType, body,
writeEnabled, readBefore, readAfter, noOp[, changed]}; body and
readBefore/readAfter.body are verbatim (decoded JSON, the exact text of a non-JSON body, or
null when empty). A binary body (the write's or a read's) comes back complete as bodyBase64
(base64) plus sizeBytes, with body null (text in its declared charset, such as
latin-1, is decoded with it); each carries the upstream contentType. A read that
fails is {status: null, error}; when the read-after fails or answers non-2xx,
readAfterError gives the reason — the write itself was still sent and its status/body are
reported. A 3xx (never followed) also returns its response headers (Location included;
credentials and cookies excluded) under headers.
noOp is true only when the write and both reads answered 2xx and every leaf the body
sends is identical in both reads (unrequested siblings are ignored; a body-less write
compares whole bodies). A DELETE is confirmed only by a 404 read-after: noOp: false,
changed: true; a read-after that still returns the resource is noOp: null with noOpReason
"deletion not confirmed". noOp is null when it cannot be told (noOpReason or
readAfterError says why).
changed (= not noOp) is present only when noOp is non-null; when noOp is null the key is
absent. Under dry-run policy nothing is sent: status is "dry_run" (never an HTTP status),
body is the preview, readAfter / noOp are null and changed is absent.
The dry-run body is the {method, path, params, body} preview. If post-write processing fails,
the write status and raw body are still returned with postWriteError. For rest/device,
readBefore/readAfter.body holds the full stat/device list, comparisonRecords holds the matched
record, `twin` names the GET twin and twinError says why a device could not be compared.
Refused when — family:connector=deny is set, UNIFI_WRITE_POLICY=deny is set, the
path is a protect/ route while family:protect=deny is set (every area
write opt-out applies to the relay too), or the route is unclassified while any area write
opt-out is active. A Classic route (network/api/...) answered 2xx without meta.rc "ok" is an
upstream error: status and body stay verbatim and _classicRcError gives the reason. The write
is sent once: an HTTP 429 is raised with the upstream body, never auto-retried (a retry can
repeat a physical action).

Note — Irreversible. Typed equivalent: delete_firewall_policy.

Example call (fabric_connector_delete):
    {
      "host": "my-console",
      "site": "Default",
      "path":
        "network/integration/v1/sites/{site_id}/firewall/policies/3fa85f64-5717-4562-b3fc-2c963f66afa6"
    }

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
        Network 11.1.65 for network/integration/v1). Optional for DELETE. Omit to send no body; an explicit null is sent as the JSON body null.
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

## update_mobility_device_network

Update a UMR device's LAN / DHCP settings (guarded write). Mutates live config.

Returns {status: "updated", changed: {field: {from, to}}, verified: {field: bool or null}
for every requested field (null for fields absent from the pinned device-detail schema;
the whole map is null on read-after failure, with readAfterError), device
(the read-after device-detail GET body verbatim, {data, httpStatusCode,
traceId}), response (the PUT body verbatim; null for the documented 204)}, or {status:
"no_op", reason, device (the GET body read first)}.
Under dry-run policy nothing is sent: {status: "dry_run", device (the body read first), response
(the preview)}; verified is absent (there is no read-after).

DOCUMENTED partial update: only provided fields are applied (WAN/IPv6/InternetSource are
not configurable here). At least one field is required. The Mobility docs differ on PUT
semantics (full replacement vs this endpoint's documented partial merge); if the console
applies full replacement, unsent LAN/DHCP fields can be reset. Add
family:mobility=deny to UNIFI_WRITE_EXCEPTIONS for a read-only deployment. dhcp_mode is 'dhcp' (enabled) or
'none' (disabled); IPs must be dotted-quad IPv4 (spec format: ipv4; a leading-zero octet
such as 192.168.01.1 is refused before any request); dhcp_lease_time is seconds
(0 = infinite). Guarded, in order: the Mobility write opt-out
(family:mobility=deny refuses first), read-before, no-op detection on the
observable host_address, write, read-after.

Request body (Mobility 1.0.0, PUT
/v1/mobility/workspaces/{workspaceID}/devices/{deviceID}/network (updateDeviceNetwork); schema
"UpdateNetworkReq") is built from scalar parameters. No key is required; send only the keys to
change. Each field is nullable: explicit null is forwarded; omitted fields stay omitted.
- host_address: string(ipv4)
- dhcp_mode: enum[dhcp|none]
- dhcp_range_start: string(ipv4)
- dhcp_range_stop: string(ipv4)
- dhcp_lease_time: integer

Example call (update_mobility_device_network):
    {
      "workspace_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
      "device_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
      "dhcp_mode": "dhcp"
    }

Args:
    workspace_id: Mobility workspace UUID. Get it from list_mobility_workspaces (workspace_id).
    device_id: Mobility device UUID. Get it from list_mobility_devices (same workspace).
        Mobility id — not a Network device UUID.
    host_address: Optional new LAN gateway IPv4 (spec UpdateNetworkReq).
    dhcp_mode: Optional 'dhcp' or 'none'.
    dhcp_range_start: Optional DHCP pool start IPv4.
    dhcp_range_stop: Optional DHCP pool end IPv4.
    dhcp_lease_time: Optional lease seconds (>=0; 0 = infinite).
    confirm: Ignored. The call runs when made; there is no confirmation step.
    key_label: Optional configured API-key label (see list_configured_api_keys). Omit to use
        whichever configured key owns the object: every key is tried and the first that answers
        is used.


## fabric_connector_get

Relay a GET through the Fabric connector to a console's `/proxy/{path}`, for routes without a
typed tool. `host` is the console name or id (as for every host tool). `path` is the application
path AFTER `/proxy/`, for example `network/integration/v1/sites` or
`network/api/s/{site}/stat/device`; use the `{site}` (slug) or `{site_id}` (UUID) placeholder for
the site segment and pass `site` (name or UUID) only then, and `resolvedPath` in the result shows
the path as sent. `params` are optional query-string parameters. `scope` (`device`, `site` or
`global`) is an optional guard cross-checked against the path. Mapped routes carry their
`routeClass`; unmapped ones relay as `unclassified`. `..`, %-encoding and control characters in
`path` are rejected. Returns {method, routeClass, scope, path, resolvedPath, status, contentType,
body}; a 4xx/5xx other than 429 is returned, not raised, so a probe of an unknown route shows
reachability (a 429 that persists through the read retries is raised as `RateLimitError`).
`body` is the upstream body verbatim (decoded JSON, the exact text of a non-JSON body, or null
when empty; masked only under UNIFI_REDACT_SECRETS). A binary body comes back complete as
bodyBase64 plus sizeBytes with body null, and a 3xx (never followed) adds its response headers.
HTTP 401/403 retains the complete upstream body and status and adds _hint naming the API key
variable or multi-key label. A Classic route (network/api/...) answered 2xx without meta.rc
"ok" is an upstream error: status and body stay verbatim and _classicRcError gives the reason.

Ordinary GETs relay even while an area write opt-out is active. The GET of a state-changing
route (see `fabric_connector_get` for all four registered action GETs) is a write: it follows
family:connector=deny, the area opt-outs and `UNIFI_WRITE_POLICY` (`deny`, or `dry-run`: an
action GET sends nothing and returns status "dry_run"), is sent once, and in discovery mode
goes through `call_write_tool`.

Example call (fabric_connector_get):
    {
      "host": "my-console",
      "site": "Default",
      "path": "network/integration/v1/sites/{site_id}/networks"
    }

## API-source selection

The `source:<selector>` entries of `UNIFI_EXCLUDE` select tools by API source. Unset
enables every source; a blank `UNIFI_EXCLUDE` fails startup. Select an app (`network`), a source (`network/private.classic`,
`protect/private`), a private group (`network/private`), or an access level
(`network/private/write`, `protect/write`, `*/write`). `*/private` disables all private
surfaces; `*/generic` selects generic relays and `*/local` selects tools with no upstream
request. Selectors are case-sensitive; unknown or repeated selectors fail at startup naming
the setting.

The `fabric_connector_*` tools are `relay/generic` and can reach any route, including
private APIs. `*/private` does not disable them. Use `source:relay` or `source:*/generic` to disable
those tools explicitly; `*/read` and `relay/read` also remove `fabric_connector_get` (class `relay/generic/read`, the only GET relay), and `*/write` keeps it. A write selector (`*/write`, `protect/write`) therefore leaves all four state-changing GET routes listed for `fabric_connector_get` reachable through that tool; to block them, use `UNIFI_WRITE_POLICY=deny`, `UNIFI_WRITE_EXCEPTIONS=family:connector=deny` or `source:relay`. This selector does not
filter the routes an enabled relay may reach. `UNIFI_WRITE_POLICY` is an independent setting.

## Discovery mode

In the default UNIFI_TOOL_MODE=discovery, begin with search_tools using a clear intent such as camera recordings; use describe_tool on a returned name before calling it through call_read_tool or call_write_tool. Empty search browses enabled tools. A stopword-only or unmatched query is rejected with an error that tells you to broaden the intent or use an empty query to browse the catalog. Set UNIFI_TOOL_MODE=full when a client needs direct domain-tool calls.

<!-- BEGIN GENERATED: search-tools-limit -->
`search_tools` returns 10 matches by default; `limit` takes any positive integer, or null for every match.
<!-- END GENERATED -->

The limit never hides that the list was cut. Beside the match list (`structuredContent.result`), every search result carries `more_available` (true when more tools matched than were returned) and `total_matched` (the full match count before the limit). When `more_available` is true, a second text block says so in words. Raise `limit`, pass `limit: null`, or narrow the query or `family`, rather than treating ten matches as the whole catalog. The first text block and `result` are the same list as in earlier releases; FastMCP clients still receive that list as `.data`. A client that unwraps `structuredContent` only when its sole key is `result` should unwrap whenever `_meta.fastmcp.wrap_result` is true.

`family` narrows to one slug from `list_tool_families`, and `writes` selects mutations (true) or reads (false). `describe_tool` returns the same schema the tool has in full mode. `call_read_tool` refuses a write, including the state-changing GET relay routes listed for `fabric_connector_get`, and names `call_write_tool` instead (with `UNIFI_WRITE_POLICY=deny`, it returns the read-only refusal, since `call_write_tool` is not listed); the target's own validation, the write policy and its exceptions, dry-run and audit apply to both. With `UNIFI_WRITE_POLICY=deny`, `call_write_tool` is not offered.

### Output schemas of server-assembled tools

Tools whose result this server builds itself advertise an `outputSchema` in which every field is
described: `search_tools`, `describe_tool`, `list_tool_families`, `get_fleet_summary`,
`list_configured_api_keys`, `search_device_fleet`, `list_all_devices`, `list_all_clients`,
`list_all_sites_aggregated`, `compare_site_performance`, `get_innerspace_summary` and
`get_unifi_placement_snapshot`. The results themselves are unchanged. Tools that return an
upstream body as received still declare no fixed shape.

### Calling tools in either mode from a client

Call `tools/list` first and choose the path from the advertised names. In full mode, call the
domain tools directly. In discovery mode the server advertises the five meta-tools. A gateway
that federates this server may advertise each tool under its own prefix with hyphenated slugs,
for example `unifi-fabric-search-tools`; the inner `name` passed in each wrapper stays the raw
underscore name, such as `list_hosts`.

For a discovery inventory, call `search_tools` with `{"query":"","limit":null}` so the complete
catalog is returned. Describe each selected result with `describe_tool({"name":"list_hosts"})`,
then read it with `call_read_tool({"name":"list_hosts","arguments":{}})`.

The read-only helper below is an executable navigation contract for both modes
(`tests/test_discovery_navigation_doc.py` runs this block). Its client adapter is synchronous:
`client.list_tools()` returns the `tools/list` list of Tool schema dictionaries, and
`client.call_tool(name, arguments)` returns the complete MCP CallToolResult dictionary (including
`content` and `structuredContent`). The adapter must raise on an HTTP failure or a JSON-RPC
error, including errors from `tools/list`, and must never strip tool-result error flags; the
helper also rejects error envelopes. `prefix` is the exact prefix the gateway gives this server;
only raw underscore names or that prefix are selected. The helper expects all five meta-tools,
so it refuses a discovery catalog served with `UNIFI_WRITE_POLICY=deny`. Search returns a list
of match dictionaries (FastMCP can put that list in the sole `structuredContent.result` field);
describe returns the full Tool schema dictionary, not a `tool` wrapper. The original read
envelope is returned intact.

<!-- doc-provenance: source=file:tests/test_discovery_navigation_doc.py@sha256:3fbe37c85c1595f8cddb6e48376b63e9beafe1d51d63d51005a8644dc7809440 citation=file:tests/test_discovery_navigation_doc.py@sha256:3fbe37c85c1595f8cddb6e48376b63e9beafe1d51d63d51005a8644dc7809440 -->
```python
# executable dual-mode navigation
import json
import re

GATEWAY_PREFIX = "unifi-fabric-"
DISCOVERY_RAW = {
    "search_tools",
    "describe_tool",
    "call_read_tool",
    "call_write_tool",
    "list_tool_families",
}


def _check_errors(value):
    if isinstance(value, dict):
        if value.get("isError") or value.get("success") is False or value.get("error"):
            raise RuntimeError("MCP operation failed")
        for nested in value.values():
            _check_errors(nested)
    elif isinstance(value, list):
        for nested in value:
            _check_errors(nested)


def _payload(response, required=True):
    _check_errors(response)
    if not isinstance(response, dict):
        raise RuntimeError("Expected MCP result dictionary")
    payload = response.get("structuredContent")
    # Check JSON text even when a structured payload is also supplied.
    for block in response.get("content", []):
        if block.get("type") == "text":
            try:
                decoded = json.loads(block["text"])
            except (ValueError, KeyError):
                continue
            _check_errors(decoded)
            if payload is None:
                payload = decoded
    if isinstance(payload, dict) and set(payload) == {"result"}:
        payload = payload["result"]
    _check_errors(payload)
    if required and payload is None:
        raise RuntimeError("Missing discovery payload")
    return payload


def _native(name, prefix):
    if name.startswith(prefix):
        native = name[len(prefix) :].replace("-", "_")
        if name == prefix + native.replace("_", "-"):
            return native
    return name


def _fabric_catalog(tools, target, prefix):
    # A federated catalog uses the gateway's prefix for this server. Select that
    # namespace first, before inspecting meta-tool names or catalog cardinality.
    prefixed = [tool for tool in tools if tool["name"].startswith(prefix)]
    if prefixed:
        return prefixed
    # Direct MCP names are native: only the requested operation and the five
    # known discovery operations participate in navigation. Other providers'
    # tools (including a native get_memory) are not this server's.
    return [tool for tool in tools if tool["name"] in DISCOVERY_RAW | {target}]


def _read_schema(schema, target):
    if (
        not isinstance(schema, dict)
        or schema.get("name") != target
        or not isinstance(schema.get("inputSchema"), dict)
        or not isinstance(schema.get("annotations"), dict)
    ):
        raise RuntimeError("Expected exact read-only Tool schema")
    if schema["annotations"].get("readOnlyHint") is not True:
        raise RuntimeError(
            f"Expected read-only Tool schema for {target}: write or unverified target; "
            "use call_write_tool only with explicit write authorization"
        )


def navigate_read(client, target, arguments=None, prefix=GATEWAY_PREFIX):
    if not re.fullmatch(r"[a-z][a-z0-9_]*", target):
        raise RuntimeError("Target must be a native underscore name")
    if not prefix:
        raise RuntimeError("Gateway prefix must not be empty")
    tools = _fabric_catalog(client.list_tools(), target, prefix)
    advertised = {tool["name"]: tool for tool in tools}
    normalized = {_native(name, prefix) for name in advertised}
    if normalized & DISCOVERY_RAW:
        if normalized != DISCOVERY_RAW or len(tools) != 5 or len(advertised) != 5:
            raise RuntimeError("Expected exactly five discovery meta-tools")
        names = {_native(name, prefix): name for name in advertised}
        matches = _payload(client.call_tool(names["search_tools"], {"query": "", "limit": None}))
        if not isinstance(matches, list) or not all(
            isinstance(m, dict) and isinstance(m.get("name"), str) for m in matches
        ):
            raise RuntimeError("Expected search match list")
        if target not in {match["name"] for match in matches}:
            raise RuntimeError("Target absent from discovery inventory")
        schema = _payload(client.call_tool(names["describe_tool"], {"name": target}))
        _read_schema(schema, target)
        result = client.call_tool(
            names["call_read_tool"], {"name": target, "arguments": arguments or {}}
        )
    else:
        actual = target if target in advertised else prefix + target.replace("_", "-")
        if actual not in advertised:
            raise RuntimeError("Target absent from advertised full catalog")
        schema = dict(advertised[actual], name=target)
        _read_schema(schema, target)
        result = client.call_tool(actual, arguments or {})
    _payload(result, required=False)
    return result
```

Filter a federated catalog to this server's prefix before mode selection and validation;
unrelated providers never count toward the five meta-tools. A direct connection uses native
names for the requested operation and the known discovery meta-tools. Validate the target's
`readOnlyHint` before either full-mode dispatch or discovery `call_read_tool`; a missing or
false hint fails closed with write-wrapper guidance. Discovery metadata lookup may run, but a
rejected target is never dispatched.

Keep read and write wrappers separate: authorized writes use `call_write_tool` with the same
`{name, arguments}` envelope, and the existing write authorization is unchanged. Check transport
success, `isError` and tool-result failures rather than only HTTP 200, and preserve the returned
`content` and `structuredContent` envelope.

## Reads that send a POST

Some read tools send their query as a POST. A POST outside the read-POST allowlist (see
[dry-run behavior](CONFIGURATION.md#dry-run-behavior)) is classed as a write, so the tool is
described that way: `UNIFI_WRITE_POLICY=deny` hides the whole tool, and discovery mode runs it
through `call_write_tool`, not `call_read_tool`. Those write-classified POST-read tools are
`export_traffic_flows`, `get_inactive_sim_slot`, `get_lte_subscription_status`,
`get_multicast_insights`, `get_rolling_upgrade_plan`, `get_sites_overview`, `list_guests`,
`query_app_traffic_rates`, `query_port_system_logs`, `query_power_supervisor_logs`,
`query_switch_mac_tables` and `query_teleport_invitations`. By contrast, `get_system_log` and
`list_network_events` use the nine read-allowlisted system-log classes (`all`, `device-alert`,
`client-alert`, `admin-activity`, `update-alert`, `threat-alert`, `next-ai-alert`, `vpn-alert`,
`critical`) and `list_ips_events` the `threat-alert` class, so they are allowlisted reads: not hidden under
`UNIFI_WRITE_POLICY=deny` and called through `call_read_tool`.

`query_switch_mac_tables` takes `dry_run`: true returns the dry-run preview of its POST
(method, path and body) and sends nothing, as `UNIFI_WRITE_POLICY=dry-run` does. `dry_run` is
the tool's own argument: a `dry_run` key inside `query` or a `queries` item is refused before
any request, because the controller would run the query anyway.

## provision_device

Example call (provision_device):
    {
          "host": "my-console",
          "site": "Default",
          "device_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6"
        }

## cancel_rolling_upgrade

Example call (cancel_rolling_upgrade):
    {
          "host": "my-console",
          "site": "Default"
        }

## list_device_firmware

Example call (list_device_firmware):
    {
          "host": "my-console",
          "site": "Default"
        }

## migrate_device

Example call (migrate_device):
    {
          "host": "my-console",
          "site": "Default",
          "device_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
          "inform_url": "http://controller.example:8080/inform"
        }

## advanced_adopt_device

Example call (advanced_adopt_device):
    {
          "host": "my-console",
          "site": "Default",
          "mac": "aa:bb:cc:dd:ee:ff",
          "ip": "192.0.2.10",
          "username": "admin",
          "password": "change-me-123",
          "inform_url": "http://controller.example:8080/inform"
        }

## run_speedtest

Example call (run_speedtest):
    {
          "host": "my-console",
          "site": "Default"
        }

## get_speedtest_status

Example call (get_speedtest_status):
    {
          "host": "my-console",
          "site": "Default"
        }

## upgrade_all_devices

Example call (upgrade_all_devices):
    {
          "host": "my-console",
          "site": "Default"
        }

## start_rolling_upgrade

Example call (start_rolling_upgrade):
    {
          "host": "my-console",
          "site": "Default"
        }

## move_device_to_site

Example call (move_device_to_site):
    {
          "host": "my-console",
          "site": "Default",
          "device_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
          "destination_site_id": "5f0c4d2e8b1a2c3d4e5f6a7b"
        }

## list_backups

Example call (list_backups):
    {
          "host": "my-console",
          "site": "Default"
        }

## create_backup

Example call (create_backup):
    {
          "host": "my-console",
          "site": "Default"
        }

## export_site

Example call (export_site):
    {
          "host": "my-console",
          "site": "Default"
        }

## adopt_device

Example call (adopt_device):
    {
          "host": "my-console",
          "site": "Default",
          "device": {"ignoreDeviceLimit": true, "macAddress": "aa:bb:cc:dd:ee:ff"}
        }

## unadopt_device

Example call (unadopt_device):
    {
          "host": "my-console",
          "site": "Default",
          "device_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6"
        }

## execute_device_action

Example call (execute_device_action):
    {
          "host": "my-console",
          "site": "Default",
          "device_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
          "action": {"action": "RESTART"}
        }

## execute_port_action

Example call (execute_port_action):
    {
          "host": "my-console",
          "site": "Default",
          "device_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
          "port_idx": 1,
          "action": {"action": "POWER_CYCLE"}
        }

## restart_device

Example call (restart_device):
    {
          "host": "my-console",
          "site": "Default",
          "device_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6"
        }

## locate_device

Example call (locate_device):
    {
          "host": "my-console",
          "site": "Default",
          "device_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6"
        }

## upgrade_device

Example call (upgrade_device):
    {
          "host": "my-console",
          "site": "Default",
          "device_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6"
        }

## forget_device

When a list encounters a refusal before a later MAC is sent, the error names the MACs already
forgotten, earlier errors, previews, the refused MAC, and MACs not attempted. A refusal on the
first MAC retains the unsent disposition.

Example call (forget_device):
    {
          "host": "my-console",
          "site": "Default",
          "mac": "aa:bb:cc:dd:ee:ff"
        }

## create_scheduled_task

Example call (create_scheduled_task):
    {
          "host": "my-console",
          "site": "Default",
          "task": {
            "name": "Monthly upgrades",
            "action": "upgrade",
            "cron_expr": "0 0 1 * *"
          }
        }

## update_scheduled_task

Example call (update_scheduled_task):
    {
          "host": "my-console",
          "site": "Default",
          "task_id": "5f0c4d2e8b1a2c3d4e5f6a7c",
          "task": {
            "name": "Monthly upgrades",
            "action": "upgrade",
            "cron_expr": "0 0 1 * *"
          }
        }

## delete_scheduled_task

Example call (delete_scheduled_task):
    {
          "host": "my-console",
          "site": "Default",
          "task_id": "5f0c4d2e8b1a2c3d4e5f6a7c"
        }

## Placement snapshot fields

`get_unifi_placement_snapshot`: a bounded, read-only 3D placement and topology
projection (versioned `unifi.placement-snapshot/v1`, with provenance and a 120-second
freshness contract) for floor-plan, map and dashboard consumers, built from InnerSpace,
Protect and Site Manager reads. It is a projection onto a closed field selection (not
whole upstream bodies), and every projected string is the upstream value verbatim. The
address and asset fields are included by default: `topology[].mac` / `ip`,
`placed_devices[].mac` / `ip` (InnerSpace device `meta`) and the floor-plan asset URLs
`floors[].image_url` / `model_url` / `additional_zip_url` / `additional_bin_url` (the
plan's `map` shape). Withholding is opt-in: with `UNIFI_REDACT_SECRETS` on, those fields
and any text value that is a URL, carries a hardware or network address or a whole-word
credential or browser marker are left out and counted under `_withheld`, and
`_withheld_how_to_obtain` says for each key how to get the value (unset
`UNIFI_REDACT_SECRETS`, or the named verbatim source tool); with it off, `_withheld`
is never present. A record schema v1 cannot represent (a non-object entry, a device
without a position, a wall without geometry, a Site Manager device without a stable id, a
non-numeric rotation) is counted in either mode under the separate `_unprojected` key,
and `_unprojected_how_to_obtain` names the verbatim `get_innerspace_*` / `list_*`
tool for each key. Site Manager
device wrappers are flattened so each switch, AP and gateway is its own node; a
record with a MAC but no id gets a `source_id` of `smdev-` plus the first 24 hex characters of
SHA-256 over its kind and MAC (stable across snapshots; the hash is unkeyed and would reveal
the MAC, so with `UNIFI_REDACT_SECRETS` on such a record is left out and counted under
`_withheld` as `topology.record` / `hardware_address`); a device Protect
and Site Manager both list appears once; a source list that stopped short (an opt-in page cap, or
a repeated or cycling cursor) sets `incomplete: true` and `incompleteReason`.
Placed devices carry InnerSpace `rotation` as `pov` / `base` objects with numeric
`x`, `y`, `z`, `w`; NaN / Infinity in projected numbers are shape errors.
Failed snapshot reads cancel any remaining upstream requests before returning the error.
When a documented InnerSpace path and its legacy fallback both fail, both
upstream errors are preserved.
Each node carries a closed-enum `device_type` and, for models in a curated table, an
`icon` (`{"kind": "unifi_fingerprint", "id": <int>}`). A floor's `scale` is read
exactly as `get_innerspace_summary` reads it: the plan's own `scale` / `planScale` /
`planScales` (a number or an object with `scale`), else the value on the plan's `scale` shape
(`scale`, then `computedScale`).

Fields, by top-level key (a key with no value is omitted):

- `schema_version`, `generated_at`, `freshness` (`{observed_at, max_age_seconds, cache: "none"}`),
  `provenance` (`{source, approved_read_sources, read_only, innerspace_project_updated_at}`).
- `floors[]`: `source_id`, `display_name`, `ordering`, `scale`, and the asset URLs `image_url`,
  `model_url`, `additional_zip_url`, `additional_bin_url`.
- `walls[]`: `start` and `end` (`{x, y, z}` points), `material`, `floor_source_id`.
- `placed_devices[]`: `source_id`, `display_name`, `product_id`, `mount`, `floor_source_id`,
  `position` (`{x, y, z}`), `rotation` (`pov` / `base` quaternions), `ip`, `mac`.
- `topology[]`: `kind` (`protect_camera`, `protect_sensor` or `network_device`), `source_id`,
  `display_name`, `model`, `device_type`, `mac`, `ip`, `icon`. `device_type` is one of `camera`,
  `doorbell`, `access_point`, `switch`, `gateway`, `motion_sensor`, `presence_sensor`, `chime`,
  `sensor`, `client` or `unknown`.
- `placement_links[]`: `inventory_source_id`, `placement_source_id` and `match_method`
  (`unique_exact_display_name`; links are made only on a unique exact display-name match).

Before relying on the snapshot, `unifi-fabric-mcp placement-snapshot-preflight --host <console>`
checks that the four read sources answer.

For official-only deployments, use `list_all_clients` and select records by `_siteId` for per-site client inventory; `list_clients` also supports a private v2 route.

## diagnose_wifi

`diagnose_wifi` is a read-only, composed Wi-Fi report for one Network site. It issues twelve
GET reads one after another (Classic `stat/device` and `stat/sta`, then Wi-Fi statistics for
the radios and the clients, Wi-Fi connectivity, neighbouring APs, WLAN settings, the
`radio_ai` setting, the channel plan, the available channels, the spectrum scans and 24-hour
Network 11 `wirelessBySiteByDevice` radio-band stats) and applies the rules below. It never writes. Only `stat/device` and `stat/sta` are required: when
another read fails, the rules that need it are listed under `skipped` and `notAssessed` with the
reason, and a missing input never produces a finding.

It returns only the fields its rules use (`summary`, `findings`, `skipped`, `notAssessed`,
`accessPoints`, `sources`, `warnings`, `thresholds`), never an upstream body. Device key fields
(`x_authkey`, `syslog_key`, `x_vwirekey`, `guest_token`) and WLAN passphrases are never copied
into the result. An AP that is not connected is listed under `accessPointsNotAssessed`, not as
checked.

Every one of the 21 rules is accounted for, always: `summary.byRule` lists each rule that was
assessed, with a count of `0` when it ran and found nothing, and `notAssessed` lists each rule
that could not run. The two lists together name all 21 rules, each in exactly one of them, so a
rule that is absent from both cannot happen: "assessed and clean" reads as `0` in `byRule`,
"could not run" reads as a `notAssessed` entry with its reason under `skipped`.
A `0` therefore always means the rule examined at least one record and found nothing: a rule with
nothing to examine, such as every AP offline or a site with no access point, is in `notAssessed`
with that reason, never `0`.
Every finding has `rule`, `severity`, `subject`, `evidence` (the values it was computed from)
and `recommendation` (advice for a person; nothing is applied). Example call:

    {
      "host": "my-console",
      "site": "Default",
      "thresholds": {"high_utilization_pct": 60},
      "window_hours": 24
    }

| Rule | What it finds | Reads |
| --- | --- | --- |
| `ap_offline` | an AP that is not connected, with the time it went away | `stat/device` |
| `sticky_client` | a connected client below the SSID's roaming-assistant level (per band, else -75 dBm) while another AP offers the SSID, unless its SNR is clean | `stat/sta`, WLAN settings |
| `high_power_co_channel` | two radios of different APs at high power whose occupied spectrum (primary channel and width) overlaps | `stat/device` |
| `non_standard_2ghz_channel` | a 2.4 GHz radio not on channel 1, 6 or 11 | `stat/device` |
| `channel_width_policy` | 2.4 GHz not at 20 MHz, a width outside the site's Channel AI policy (wider, narrower or between its widths), a wide channel in the DFS range | `stat/device`, `radio_ai`, available channels |
| `channel_flap` | a radio that changed channel in the window, from the stored channel plans | channel plan |
| `high_tx_retries` | a retry rate over the per-band limit, on the window average when available | `stat/device`, Wi-Fi statistics (radios) |
| `radio_window_health` | airtime utilization or interference over the limit across the window | Wi-Fi statistics (radios) |
| `hung_5ghz_radio` | an enabled 5 GHz radio with 0 bytes (and <0.5% utilization when present) over 24 h while 2.4 GHz on the same AP has active traffic | `stats/recent/series` (`wirelessBySiteByDevice`) |
| `neighbor_co_channel` | many strong, recent, foreign networks overlapping a radio's spectrum | neighbouring APs |
| `spectrum_scan_quality` | a spectrum scan that is old or holds values no radio can measure | spectrum scans |
| `connection_failures` | repeated failed connects by client and stage (association, authentication, DHCP, DNS), and a low site success ratio | Wi-Fi connectivity |
| `weak_snr_clients` | a wireless client at or under the SNR limit | `stat/sta` |
| `band_fit` | a client held on 5 or 6 GHz at low SNR whose SSID also offers a lower band | `stat/sta`, WLAN settings |
| `airtime_hog` | a client with a large traffic share at a low link rate | Wi-Fi statistics (clients) |
| `roam_churn` | a client with many roams in the window | Wi-Fi statistics (clients) |
| `client_retries` | a client with a high retry rate or retry bursts | `stat/sta` |
| `client_experience` | a client the console itself scores low | `stat/sta` |
| `ap_uplink_bottleneck` | an AP uplink below its port capability and below its fastest client link rate, or with errors | `stat/device`, `stat/sta` |
| `band_load` | a large 2.4 GHz client share, or one AP carrying far more clients than another | `stat/sta` |
| `wlan_config_audit` | SSID settings that cost performance: 802.11b, low 2.4 GHz minimum rate, 802.11v or 802.11k off, 6 GHz without WPA3 | WLAN settings |

Limits come from public guidance where it exists (SNR 25 dB good and 15 dB or less poor, 20 MHz
on 2.4 GHz, the roaming-assistant level the SSID itself sets) and are otherwise this
project's own choice (retry rate, utilization, interference, neighbour counts). Each default is
listed in the tool description and can be replaced through `thresholds`; a value that is not a
number or is out of range is rejected before any request, and an unknown name is ignored and
listed under `warnings`. Not assessed by design: a per-radio noise
floor (the console does not return one), a client's signal at another AP, radar events and
per-client airtime. The `satisfaction_reason` code is shown as returned because the console does
not document it.

## Network 11.1 port automations and wake_client

Both need a Network application of 11.1.47 or later; an older console answers 404. The
controller publishes no spec for them: the request shapes are the ones the 11.1.47 web
application sends, and no field is invented by the tools.

`list_port_automations`, `get_port_automation`, `create_port_automation`,
`update_port_automation` and `delete_port_automation` manage the rules that apply a port
profile when a device with a matching vendor id or MAC OUI is plugged into a switch port.
A record has `name`, `enabled`, `port_profile_id`, `match` (`vendor_ids`, `mac_ouis`; at least
one of them) and `scope` (`switch_macs`, `device_tag_ids`, optional `port_range` with
`from_port` and `to_port`). The controller has no single-record route, so `get_port_automation`
picks the record from the list.

`wake_client` sends a Wake-on-LAN packet to a client by MAC, or by client id when the client is
connected. `execute_client_action` still only authorizes or unauthorizes guests.

With `UNIFI_REDACT_SECRETS` on, the guest field `personal_wifi_password` that 11.1.47 adds to
hotspot guest records is masked like every other `*_password` field.

## Network 11.1.47 notes

- **Guest-data webhook.** `get_hotspot_guest_webhook_delivery` reads the last delivery attempt of
  the hotspot guest-data webhook (`attemptedAtSeconds`, `delivered`, `httpStatus`, `error`). A
  console that never attempted a delivery answers HTTP 204, which returns null. The webhook URL
  and its enabled flag live in the hotspot settings (`get_hotspot_settings`).
- **Threat-signature flow filter.** `query_traffic_flows` takes `threat_signature`, sent as the
  body key `ips_signature_id` (an array), the key the 11.1.47 web app filters flows by IPS
  signature with, next to `risk`, `action` and `direction`. The signature ids are the entries
  of `ips_signatures` in `GET network/v2/api/site/{site}/traffic-flows/filter-data`
  (`fabric_connector_get`); that list was empty on the development console, so a signature
  filter could not be exercised live.
- **STARTTLS.** The 11.1.47 web application shows one SSL/TLS switch for outbound SMTP (its help
  text names port 465 and STARTTLS) and no separate STARTTLS field, so `send_test_email` and the
  `super_smtp` setting take no STARTTLS option.
- **Passthrough VLANs and VLANs per port.** A WAN is a networkconf record of purpose `wan`;
  `update_wan_interface` sends its fields as given. On 11.1.47 the passthrough VLANs are the
  array `tagged_networkconf_ids` of VLAN Only network `_id`s (the web app sends it only with
  `setting_preference` `manual`, and an empty array clears them); the WAN's own VLAN is
  `wan_vlan_enabled`, `wan_vlan` and `wan_vlan_networkconf_id`. Several WANs can share one
  port with different VLAN IDs.
- **New event and alarm keys.** The 11.1.47 web app handles `WAN_PUBLIC_IP_CHANGED`,
  `CLIENT_ROAMED`, `CLIENT_ROAMED_2`, `MBB_SIM_INSERTED`, `MBB_SIM_REMOVED`,
  `MBB_WARNING_LIMIT_EXCEEDED`, `MBB_DATA_LIMIT_REACHED`, `AP_CHANGED_CHANNELS` and
  `AP_CHANGED_CHANNELS_RADIO_AI` (alarms and system log), and the device events
  `client_roamed`, `radio_channel_changed` and `radio_channel_width_changed`. The system log
  tools return them verbatim.
- **IGMP querier addresses.** The `igmp_snooping` setting (`get_setting`, `update_setting`)
  carries `querier_mode`, `querier_subscription_mode`, `querier_switches`, `primary_querier`,
  `failover_querier` and `querier_addresses` (an array of `{mac, network_id, querier_address}`
  in the web app) beside `enabled`, `network_ids`, `subscription_mode` and `switches`. Read
  live on 11.1.47 with IGMP snooping off: `querier_mode` `OFF` and `querier_addresses` `[]`.
- **Object-oriented network usage statistics.** The 11.1.47 web app has no usage-statistics
  field on object-oriented network objects (none of its 1903 chunks names one), and the
  development console has no such object, so no field is documented; the tools return
  whatever the controller sends.
- **Critical operations.** The only critical-upgrade guard in the 11.1.47 web app is browser
  side: a confirm dialog, and a disabled upgrade button while the MC-LAG peer is offline. It
  never reaches the upgrade API, so this server has no such check. Before `upgrade_device`,
  `upgrade_all_devices` or `start_rolling_upgrade` on an MC-LAG pair, check that the peer
  switch is online. The `upgrade`, `restart` and `set-rollupgrade` commands carry no override
  key (`restart` sends `reboot_type` and `unit_id`), and the 592 error codes the web app knows
  include no critical-operation code, so a console-side refusal is unconfirmed: only synthetic 409 pass-through behaviour has been tested. If the console does refuse, the upgrade and
  restart tools return the refusal as received, once, and offer no override argument.

## alarm_hub_trigger_output

Request body (Protect 7.4.119, POST /v1/alarm-hubs/{id}/outputs/{outputId}/trigger; schema
"inline requestBody schema") is built from scalar parameters. No key is required; send only the
keys to change.
- enable: boolean
- delay: integer (ms)
- duration: integer (ms; 0 = indefinite)

## create_arm_profile

Request body (Protect 7.4.119, POST /v1/arm-profiles; schema "inline requestBody schema") is
passed in `name` + settings (merged; settings must NOT contain name). Required keys — name,
automations, schedules, recordEverything, activationDelay.
- name: string 1-255
- automations: array of string (automation ids)
- schedules: array of armSchedule objects {start: string (cron expression), end: string
  (cron expression)} (both required)
- recordEverything: boolean
- activationDelay: one of 0|60000|300000|600000 (ms)

## create_carrier_subscriber

Request body (Carrier Fabric 1.0.0, POST /v1/carrier/subscribers (createSubscriber); schema
"SubscriberCreate") is built from scalar parameters. Required keys — subscriberNumber.
String length limits are measured in UTF-8 bytes unless noted.
- subscriberNumber: string (1-32 characters, required, not nullable)
- name: string or null (<= 128 UTF-8 bytes)
- email: string(email) or null (<= 255 UTF-8 bytes)
- notes: string or null (<= 4096 UTF-8 bytes)
- serviceAddress: string or null (<= 1024 UTF-8 bytes)
- planId: string(uuid) or null
- metadata: object (serialized JSON <= 8192 UTF-8 bytes)

## create_dns_policy

Request body (Network 11.1.65, POST /v1/sites/{siteId}/dns/policies (createDnsPolicy); schema
"Create or update DNS policy") is passed in `policy`. Required keys — enabled, type.
- enabled: boolean
- type: string
Variants by `type` — AAAA_RECORD requires domain, enabled, ipv6Address, ttlSeconds, type;
A_RECORD requires domain, enabled, ipv4Address, ttlSeconds, type; CNAME_RECORD requires domain,
enabled, targetDomain, ttlSeconds, type; FORWARD_DOMAIN requires domain, enabled, ipAddress,
type; MX_RECORD requires domain, enabled, mailServerDomain, priority, type; SRV_RECORD requires
domain, enabled, port, priority, protocol, serverDomain, service, weight, type; TXT_RECORD
requires domain, enabled, text, type.

## create_hotspot_vouchers

Request body (Network 11.1.65, POST /v1/sites/{siteId}/hotspot/vouchers (createVouchers);
schema "Hotspot voucher creation request") is passed in `voucher_config`. Required keys — name,
timeLimitMinutes.
- authorizedGuestLimit: integer(int64)
- count: integer(int32)
- dataUsageLimitMBytes: integer(int64)
- name: string
- rxRateLimitKbps: integer(int64)
- timeLimitMinutes: integer(int64)
- txRateLimitKbps: integer(int64)

## create_liveview

Request body (Protect 7.4.119, POST /v1/liveviews; schema "inline requestBody schema") is passed
in `name` + `settings` (`name` is a separate required argument merged into the body; `settings`
must NOT contain `name`). Required keys — id, modelKey, name, isDefault, isGlobal, owner, layout, slots.
- id: string
- modelKey: string
- name: string
- isDefault: boolean
- isGlobal: boolean
- owner: string
- layout: number (1-26; the number of slots)
- slots: array of object {cameras: array of string (camera ids), cycleMode:
  enum[motion|time], cycleInterval: number (seconds)} (every item key required)
Spec POST /v1/liveviews body is allOf[liveview] whose required list includes server-side fields
(id, modelKey, owner); tool merges name + settings into the body. Provide layout + slots; treat
id/modelKey/owner requirement as spec-as-published.

## create_traffic_matching_list

Request body (Network 11.1.65, POST /v1/sites/{siteId}/traffic-matching-lists
(createTrafficMatchingList); schema "Create or update traffic matching list") is passed in
`traffic_list`. Required keys — name, type.
- name: string
- type: string
Variants by `type` — IPV4_ADDRESSES requires items, name, type; IPV6_ADDRESSES requires items,
name, type; PORTS requires items, name, type.

## patch_firewall_policy

Request body (Network 11.1.65, PATCH /v1/sites/{siteId}/firewall/policies/{firewallPolicyId}
(patchFirewallPolicy); schema "Patch firewall policy") is passed in `fields`. No key is
required; send only the keys to change.
- loggingEnabled: boolean
- reportFlowEnabled: boolean (report matched traffic in Insights Flows; ignored for the
  predefined Allow Return Traffic, multicast-only and IPv6 neighbor-discovery policies)
Only loggingEnabled and reportFlowEnabled are patchable per spec; enabled/name/action
changes need update_firewall_policy (full PUT).

## set_acl_rule_ordering

Request body (Network 11.1.65, PUT /v1/sites/{siteId}/acl-rules/ordering
(updateAclRuleOrdering) — "Reorder User-Defined ACL Rules"; schema "ACL rule ordering") is
passed in `ordering` (sent verbatim as the body). Required keys — orderedAclRuleIds.
- orderedAclRuleIds: array of string (uuid)
Full replace of the site-wide user-defined ACL rule order. No zone/query params. Read with
get_acl_rule_ordering first.

## update_arm_profile

Request body (Protect 7.4.119, PATCH /v1/arm-profiles/{id}; schema "inline requestBody schema")
is passed in `settings`. No key is required; send only the keys to change.
- name: string
- automations: array of string
- schedules: array of armSchedule objects {start: string (cron expression), end: string
  (cron expression)} (both required)
- recordEverything: boolean
- activationDelay: one of 0|60000|300000|600000 (ms)

## update_carrier_subscriber

Request body (Carrier Fabric 1.0.0, PATCH /v1/carrier/subscribers/{id} (updateSubscriber);
schema "SubscriberPatch") is built from scalar parameters. No single key is required (at
least one field or `clear_fields` must be supplied); send only the keys to change. Pass
explicit `null` or list a field in `clear_fields` (`name`, `email`, `notes`,
`service_address`, `plan_id`) to clear nullable fields (`subscriber_number` cannot be cleared;
`metadata=null` leaves metadata unchanged, pass `metadata={}` to empty it).
- subscriberNumber: string (1-32 characters after trimming, not nullable)
- name: string or null (<= 128 UTF-8 bytes; non-empty after trimming when non-null)
- email: string(email) or null (<= 255 UTF-8 bytes)
- notes: string or null (<= 4096 UTF-8 bytes)
- serviceAddress: string or null (<= 1024 UTF-8 bytes)
- planId: string(uuid) or null
- metadata: object (serialized JSON <= 8192 UTF-8 bytes; pass `{}` to empty)

## update_chime

Request body (Protect 7.4.119, PATCH /v1/chimes/{id}; schema "inline requestBody schema") is
passed in `settings`. No key is required; send only the keys to change.
- name: string
- cameraIds: array of string
- ringSettings: array of object {cameraId: string, repeatTimes: number (1-10),
  ringtoneId: string, volume: number (0-100)} (every item key required)

## update_dns_policy

Request body (Network 11.1.65, PUT /v1/sites/{siteId}/dns/policies/{dnsPolicyId}
(updateDnsPolicy); schema "Create or update DNS policy") is passed in `policy`. Required keys —
enabled, type.
- enabled: boolean
- type: string
Variants by `type` — AAAA_RECORD requires domain, enabled, ipv6Address, ttlSeconds, type;
A_RECORD requires domain, enabled, ipv4Address, ttlSeconds, type; CNAME_RECORD requires domain,
enabled, targetDomain, ttlSeconds, type; FORWARD_DOMAIN requires domain, enabled, ipAddress,
type; MX_RECORD requires domain, enabled, mailServerDomain, priority, type; SRV_RECORD requires
domain, enabled, port, priority, protocol, serverDomain, service, weight, type; TXT_RECORD
requires domain, enabled, text, type.

## update_light

Request body (Protect 7.4.119, PATCH /v1/lights/{id}; schema "inline requestBody schema") is
passed in `settings`. No key is required; send only the keys to change.
- name: string
- isLightForceEnabled: boolean
- lightModeSettings: object {mode: enum[always|motion|off], enableAt:
  enum[fulltime|dark]}
- lightDeviceSettings: object {isIndicatorEnabled: boolean, pirDuration: number,
  milliseconds the light stays on after motion (>= 0, e.g. 30000), pirSensitivity:
  number (0-100), ledLevel: number (1-6)}

## update_network

Request body (Network 11.1.65, PUT /v1/sites/{siteId}/networks/{networkId} (updateNetwork);
schema "Create or update Network") is passed in `network_config` (full-replace PUT; omit no
required field for the variant). Required keys — enabled, management, name, vlanId.
- dhcpGuarding: object (Network DHCP Guarding)
- enabled: boolean
- management: string
- name: string
- vlanId: integer(int32)
- ipv4Configuration, ipv6Configuration: objects; mdnsForwardingEnabled: boolean; zoneId: uuid
- Variant fields: cellularBackupEnabled, deviceId, internetAccessEnabled, isolationEnabled
Variants by `management` — GATEWAY requires cellularBackupEnabled, enabled,
internetAccessEnabled, ipv4Configuration, isolationEnabled, name, vlanId, management; SWITCH
requires cellularBackupEnabled, deviceId, enabled, ipv4Configuration, isolationEnabled, name,
vlanId, management; UNMANAGED requires enabled, name, vlanId, management.

## update_sensor

Request body (Protect 7.4.119, PATCH /v1/sensors/{id}; inline schema) is `settings`.
No required key; send only changed keys.
- name: string
- lightSettings: object {isEnabled: boolean, margin: number, lowThreshold: number or
  null (1-503192), highThreshold: number or null (1-503192)}
- humiditySettings: object {isEnabled: boolean, margin: number, lowThreshold: number or
  null (1-99), highThreshold: number or null (1-99)}
- temperatureSettings: object {isEnabled: boolean, margin: number, lowThreshold: number
  or null (-39-124), highThreshold: number or null (-39-124)}
- motionSettings: object {isEnabled: boolean, sensitivity: number (0-100),
  sensitivityWhenArmed: number (0-100)}
- glassBreakSettings: object {isEnabled: boolean, sensitivity: number (0-100),
  sensitivityWhenArmed: number (0-100)}
- scheduleMode: enum[always|when_armed]
- armProfileIds: array|null
- hasCustomSensitivityWhenArmed: boolean
- alarmSettings: object {isEnabled: boolean}

## update_siren

Request body (Protect 7.4.119, PATCH /v1/sirens/{id}; schema "inline requestBody schema") is
passed in `settings`. No key is required; send only the keys to change.
- name: string
- volume: integer (1-100)
- ledSettings: object {isEnabled: boolean (required inside ledSettings)}

## update_speaker

Request body (Protect 7.4.119, PATCH /v1/speakers/{id}; schema "inline requestBody schema") is
passed in `settings`. No key is required; send only the keys to change.
- name: string
- volume: integer (0-100)
- micVolume: integer (0-100)
- isMicEnabled: boolean

## update_traffic_matching_list

Request body (Network 11.1.65, PUT
/v1/sites/{siteId}/traffic-matching-lists/{trafficMatchingListId} (updateTrafficMatchingList);
schema "Create or update traffic matching list") is passed in `traffic_list`. Required keys —
name, type.
- name: string
- type: string
Variants by `type` — IPV4_ADDRESSES requires items, name, type; IPV6_ADDRESSES requires items,
name, type; PORTS requires items, name, type.

## authorize_guest

Example call (authorize_guest):

    {
      "host": "my-console",
      "site": "Default",
      "client": "02:00:00:00:00:01",
      "time_limit_minutes": 60
    }

Optional limits are sent only when given: `time_limit_minutes` (official range 1-1000000),
`data_limit_mbytes` (1-1048576), `rx_rate_limit_kbps` and `tx_rate_limit_kbps` (2-100000). `ap_mac`
applies to the Classic route only, used for an offline MAC. Revoke with `revoke_guest_access`.

## create_hotspot_package

Example call (create_hotspot_package):

    {
      "host": "my-console",
      "site": "Default",
      "package": {
        "name": "Trial",
        "amount": 0,
        "currency": "USD",
        "trial_duration_minutes": 30,
        "trial_reset": 24
      }
    }

The package is sent verbatim to the Classic route. A zero-amount trial worked on Network 11.0.81
without payments; paid packages failed with InvalidHotspotPackageDuration. The new `_id` is
`data[0]._id`.

## get_client_observability

Example call (get_client_observability):

    {
      "host": "my-console",
      "site": "Default",
      "client": "aa:bb:cc:dd:ee:ff",
      "view": "timeline",
      "start": 1760000000,
      "end": 1760003600
    }

`start`, `end` and `timestamp` are epoch seconds; the server sends them as milliseconds. The
`logs-all`, `timeline` and `timestamps` views need `start` and `end`. The `topology` view takes
`timestamp` instead (pick one from the `timestamps` view and divide it by 1000), for example
`"view": "topology", "timestamp": 1760001800`.

## revoke_guest_access

Example call (revoke_guest_access):

    {
      "host": "my-console",
      "site": "Default",
      "guest": "02:00:00:00:00:01"
    }

`target_type` is `client` (default: a MAC or connected client UUID) or `guest_session`, where
`guest` is the session `_id` from `list_hotspot_authorizations`:

    {
      "host": "my-console",
      "site": "Default",
      "guest": "00000000-0000-0000-0000-000000000001",
      "target_type": "guest_session"
    }

## set_client_fingerprint_override

Example call (set_client_fingerprint_override):

    {
      "host": "my-console",
      "site": "Default",
      "client": "aa:bb:cc:dd:ee:ff",
      "override": {
        "dev_id_override": 4
      }
    }

The request body's `mac` is always the resolved client MAC. A `mac` inside `override` is replaced,
so the body and the route cannot name different clients. Omit `override` to restore detection.

## set_client_icon

Example call (set_client_icon):

    {
      "host": "my-console",
      "site": "Default",
      "target_id": "aa:bb:cc:dd:ee:ff"
    }

Without `icon` this restores the default icon (a DELETE). To set one, pass the icon object the
web app builds: `icon_id`, `icon_set_id`, `request_id`, `selected_index` and `assets`
(`[{url, width, height}]`). `target_type` is `client` (default) or `matter_node`.

## update_dhcp_option

Example call (update_dhcp_option):

    {
      "host": "my-console",
      "site": "Default",
      "option_id": "000000000000000000000107",
      "fields": {
        "name": "tftp-backup"
      }
    }

Take `option_id` from `list_dhcp_options`. Only the fields to change are needed: the stored record
is merged because the Classic PUT rejects partial objects.

## update_hotspot_package

Example call (update_hotspot_package):

    {
      "host": "my-console",
      "site": "Default",
      "package_id": "000000000000000000000107",
      "fields": {
        "amount": 6
      }
    }

Take `package_id` from `list_hotspot_packages`. Only the fields to change are needed: the stored
record is merged because the Classic PUT rejects partial objects.

## update_wan_interface

Example call (update_wan_interface):

    {
      "host": "my-console",
      "site": "Default",
      "wan_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
      "wan": {
        "wan_load_balance_weight": 50
      }
    }

Take `wan_id` from `list_wan_interfaces`. Send only the fields to change: the Classic PUT merges
them into the stored record.

## Client AP lock, device IP, outdoor mode and Teleport settings

- `set_client_fixed_ap` locks a known client to one AP (`enabled: true` with `ap_mac`) or releases it (`enabled: false`). A locked client cannot roam.
- `update_device_ip_settings` merges the keys you give into the device's `config_network`. A wrong static address can strand the device, so preview with `dry_run: true`.
- `set_ap_outdoor_mode` sets `outdoor_mode_override`; `update_device_radio` accepts `antenna_gain` and `antenna_id` per band.
- `get_teleport_settings` and `update_teleport_settings` read and change the Teleport setting. The `subnet_cidr` field name is not confirmed against a controller, so check `_verified`.

## Device LED control

- `set_device_led` sets `led_override` (`"on"`, `"off"`, or `"default"`), `led_override_color`
  (`"#RRGGBB"` hex, normalized to lowercase), and/or `led_override_color_brightness` (`0` to `100`
  integer) on a device via Classic `PUT rest/device/{_id}`.
- Only the supplied LED fields are sent; `led_override_color_brightness` may be set without
  `led_override_color` for PWM-only LED devices. Pass `dry_run: true` to preview the PUT body and
  diff without writing.
