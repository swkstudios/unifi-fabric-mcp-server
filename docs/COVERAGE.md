# Compatibility, testing and coverage

What the server was verified against, what has and has not been run on live hardware, and the known limits. The live-sweep figures in the Compatibility and Tested against sections are refreshed after each release's live sweep and say which sweep they come from.

## Live evidence (historical: build `b5c901fd0277`, 2026-11-14)

<!-- live-evidence: passed=442 writes=205 total=815 build=b5c901fd0277 date=2026-11-14 -->
The live figures below are historical: recorded on build `b5c901fd0277` on 2026-11-14 and not re-measured at the current head.

Every registered tool runs in CI against a simulated upstream. The completed 2026-11-14 live acceptance record on build `b5c901fd0277` records 442 unique passing tools against the console out of 815 registered tools, including 205 passing write tools and 237 passing read tools. Each tool is counted once. These are the accepted final PASS dispositions, after review; empty, partial, skipped, unsupported, expected-refusal, hermetic-only and not-probed results are not counted as passes. Cleanup completed with no outstanding ledger entries and a complete synthetic scan and estate comparison.

Among this release's 839 tools, the stored-backup producer has not been live-verified. The live record belongs to an earlier tested 815-tool build; it is not a claim that every tool passed at the current head. The test console was a single UniFi Dream Machine Pro Max with Network 11.1.47 (early access) and Protect 7.3.74, with one site. It was not a multi-site or multi-organization estate.

The run retained partial or skipped results for unavailable inputs and unsupported console features, including external arm-profile routes requiring Protect 7.4.96. The stored-backup rows were excluded. Passing the acceptance gate does not turn those dispositions into live coverage. Private routes have no published specification; published routes are checked against pinned specifications in [LAST_AUDITED.md](../LAST_AUDITED.md).

### Known limits of the latest live run

- **Network references:** Network 11.0.81–11.1.47 returns HTTP 500 when reading network references for some networks, including Default. Other networks answer normally.
- **Multicast insights:** Network 11.1.47 returns HTTP 404 for the clients view of multicast insights.
- **External alarm-manager arm profiles:** these routes require Protect 7.4.96 or later. Protect 7.3.74 returns HTTP 404.
- **Stored backups:** `create_stored_backup` requests a stored backup with a retention preflight, then re-reads the listing for a new file up to `poll_count` times, `poll_interval_seconds` apart. Live creation, cancellation, deletion and cleanup remain unverified; the earlier live attempt returned HTTP 503 during listing.

The following limitations describe the earlier 2026-11-10 run and are retained as history; they do not override the 2026-11-14 pass figures above.

### Limits of the 2026-11-10 run

- **33 write tools are not proven live; their request bodies are unproven.** The test harness needs a dry-run preview server to approve a request body before it sends the first write, none answered in this run, and so no request was sent for: `apply_test_config`, `batch_delete_acl_rules`, `batch_delete_firewall_policies`, `batch_delete_firewall_zones`, `create_bgp_config`, `create_content_filter`, `create_energy_saving_policy`, `create_nat_rule`, `create_ospf_router`, `create_policy_engine_rule`, `create_qos_rule`, `create_ssl_inspection_profile`, `create_test_config`, `delete_bgp_config`, `delete_content_filter`, `delete_energy_saving_policy`, `delete_nat_rule`, `delete_ospf_router`, `delete_policy_engine_rule`, `delete_qos_rule`, `delete_ssl_inspection_profile`, `delete_test_config`, `preview_policy_engine_rule`, `reorder_qos_rules`, `set_client_fingerprint_override`, `update_bgp_config`, `update_content_filter`, `update_energy_saving_policy`, `update_nat_rule`, `update_ospf_router`, `update_policy_engine_rule`, `update_qos_rule`, `update_ssl_inspection_profile`.
- **Unverified:** `acknowledge_critical_alert`, whose route is bound to PUT in Ubiquiti's Network 11.0.99 server code but which no console has been shown to answer, and `execute_device_action`, `execute_port_action` and `mark_critical_logs_read`, which were excluded from the run. None of the four has a live result.
- **`get_multicast_insights` (`clients` view) is unsupported on Network 11.1.47.** The console does not serve the clients view route: it answers with its HTML 404 page for `insights/multicast/clients`.
- **`export_traffic_flows`:** the console timed out (HTTP 408) on a one-hour export, at the cloud connector's 25-second limit. This is an upstream limit, not a tool failure.
- **`recover_switch_port`:** the documented rejection is confirmed. A port that is merely down answers HTTP 400 `api.err.InvalidTargetPort` and nothing changes, as the tool description says. The positive path is unproven, because the test console has no port blocked by loop detection or BPDU guard.
- **`set_camera_video_codec`:** the write that re-sent the camera's current codec got an HTTP 408 from the connector, which gives up after 25 seconds while Protect holds the request open during the camera's codec switch. The console applied the switch a few seconds after the timeout and the camera's final state matched its original. The run record keeps the tool as not proven (the switch did not settle inside the check window), so it is not in the passed count. The tool does not retry a write after a 408.
- **`update_digital_twin_layout` passed with a console behavior to know:** the write was accepted, and the console dropped a layout element that referenced a device no longer on the site. The dropped element could not be restored through the API.
- **`create_recognition_object_group` is not proven live.** The objects group list answered HTTP 400, so there was no group to borrow or create against; no objects write was sent.

212 write and action tools accept an optional `confirm` argument for compatibility. It is accepted and ignored; it does not authorize a write. Set approval permissions in the MCP client.

## Compatibility

The 2026-11-10 live run used Network 11.1.47 (an early-access build) and Protect 7.3.74 on a UniFi Dream Machine Pro Max running UniFi OS 6.0.17 (whereas the 2026-11-08 and 2026-11-13 beta-channel checks on the same console ran on UniFi OS 6.0.130), as a single console with a single site. UniFi OS 6.0.17, a release candidate, bundles Network 10.6.109; the pinned Network spec is 11.1.65, so fields and routes newer than 10.6.109 can answer 404 on a console that has not updated its Network application. Network 11.1.47 fixes an upstream stall of up to 40 seconds in Integration API requests; a rare stall seen on an older build is that upstream bug, not a hang in this server. The server does not enforce a minimum application version. Compatibility depends on the controller, application version, enabled features and hardware; see [developer.ui.com](https://developer.ui.com) and [LAST_AUDITED.md](../LAST_AUDITED.md).

## Tested against

The live acceptance report distinguishes passing, failed, infrastructure, configuration and untested results. Untested paths include unavailable equipment or applications, missing inputs and deliberately excluded disruptive or irreversible actions. A passing result applies to the tested build and environment.

## Coverage and limitations

**Tool coverage:** The historical 2026-11-14 acceptance run on build `b5c901fd0277` recorded 442 unique passing tools out of 815 registered tools (205 write tools and 237 read tools; the earlier 2026-11-10 run on build `8a86a795f635` recorded 402 passes out of 798, including 170 write tools). Other paths were not established as passing by those runs. Tool code paths are also exercised by hermetic tests in CI. Writes are on by default; `UNIFI_WRITE_POLICY=deny` or a `deny` entry of `UNIFI_WRITE_EXCEPTIONS` refuses them (see [CONFIGURATION.md](CONFIGURATION.md)). Verify a specific write against a non-production console before deploying it.

**Read-only tools with no data:** Several read-only tools were called and returned empty results because the corresponding hardware or feature was not present in the test environment. This reflects a gap in the test environment, not a code defect. Readers with the following equipment should expect these tools to work:

- **Switching:** LAGs, switch stacks, and MC-LAG domains
- **Network services:** DNS policies, traffic routes, traffic rules, and traffic matching lists
- **Identity and access:** dynamic DNS, RADIUS profiles
- **Hotspot:** vouchers and billing packages
- **VPN:** site-to-site tunnels
- **Protect extras:** UniFi lights, chimes, viewers, and configured liveviews
- **Protect alarm/arm & accessories (published Protect Integration API):** arm profiles (with active-profile selection and arm/disarm enable/disable), sirens, fobs, relays, speakers, bridges, link stations, alarm hubs, and Protect users — all reached through UniFi Fabric only (`…/proxy/protect/integration/v1/*`). Availability is firmware/application-version dependent (an unsupported family answers with an upstream 404/501, passed through). Write and physical-action tools honor the `UNIFI_WRITE_EXCEPTIONS` entry `family:protect=deny` (writes on by default); siren play/stop/test, speaker test, relay and alarm-hub output actions, arm enable/disable, and `delete_arm_profile` accept a `confirm` argument and ignore it, POS ingestion carries an `externalId` idempotency key and is never auto-retried, and settings writes read-before, skip on no-op, and read-after to verify. Also added: Protect application metadata (`get_protect_application_info` → `/v1/meta/info`) and the ULP (UniFi account) user directory (`list_ulp_users`/`get_ulp_user` → `/v1/ulp-users`), distinct from Protect users. For live-ish event and device-change data, the bounded-window REST-poll collectors `collect_protect_events` and `collect_protect_device_changes` stand in for the Protect WebSocket subscriptions (`/v1/subscribe/devices`, `/v1/subscribe/events`), which are not reachable over the Fabric cloud connector (verified: an upgrade GET returns 404, never 101) — see "Future and unsupported tools" below. `get_protect_alarm_manager_mode` reports whether a console's Alarm Manager runs in local or global mode; in global mode the Integration arm-profile routes are documented as local-only and the console answered the reads with HTTP 400 (see [Protect global Alarm Manager](#protect-global-alarm-manager) below).
- **InnerSpace:** the application is installed and running on this console with an active floor-plan project. All eight Integration-API InnerSpace read tools were live-verified 2026-08-09 against the documented Integration API (`…/proxy/innerspace/integration/v1/*`) and returned real project geometry — placed devices, shaped floor plans, and plan assets all round-trip correctly. (An earlier probe during the same session returned HTTP 403 for the `innerspace` connector namespace; in that session the documented `/proxy/innerspace/integration/v1/*` path answered instead. The internal `/proxy/innerspace/api/*` routes still serve the five internal-route reads and every InnerSpace write; see [TOOLS.md](TOOLS.md).)
- **Wi-Fi diagnosis:** `diagnose_wifi` is read-only. CI runs it against fixtures built from Wi-Fi reads recorded on the dev console (identifiers replaced). A historical Stage L run at build `b5c901fd` recorded PASS; this does not establish a live result for the current build.
- **Access:** Access is not available through the UniFi Fabric/cloud connector API and has no published spec, so this release has no Access tools; tracked as a future tool.

**Door locks:** `list_door_locks` and `set_door_lock_state` ship with hermetic coverage only. They use the Protect 7.x door-lock routes, `GET /locks` and `POST /locks/{id}/unlock`, which are proven against the Protect 7.x route table but not run against a console: the estate has no door lock. Consoles older than Protect 7.x do not serve these routes.

**Protect database restore:** `restore_protect_database` ships with hermetic coverage only. Its Protect 7.x route, `POST protect/api/nvr/restore-database-backup` with no body, is proven against the Protect 7.x route table and in hermetic tests (route, method, no body, the HTTP 400 passed through unchanged) but not run against a console: it replaces the live Protect database and restarts Protect, so live acceptance excludes it.

**Door lock reads:** `get_door_lock` and `list_door_lock_unlock_events` ship with hermetic coverage only (simulated-only). They use the Protect 7.x door-lock routes, `GET /locks/{id}` and `GET /locks/{id}/unlock/events`, which are proven against the Protect 7.3.74 route table (the unlock-events route takes only `limit` 1 to 100 and `offset` 0 to 10000) but not run against a console: the estate has no door lock. Older Protect releases before 7.x lack these lock read routes.

**Network VPN sessions, packet capture and traffic flow; Protect AI policies, AI Ports and camera zone rename:** `list_remote_user_vpn_sessions`, `download_packet_capture`, `get_traffic_flow`, `list_protect_ai_policies`, `update_protect_ai_policy`, `list_ai_ports`, `list_camera_detection_zones` and `rename_camera_detection_zone` ship with hermetic coverage only (simulated-only). They are exercised in CI against a simulated upstream but not run against a console: no recorded console answer covers them yet, so they are unverified live and are not counted in the acceptance passes.

**IPS suppressions:** `list_ips_suppressions`, `create_ips_suppression` and `delete_ips_suppression` ship with hermetic coverage only (simulated-only). They read and write the `suppression` block of the classic `/rest/setting/ips` document and are exercised in CI against a simulated upstream but not run against a console: no recorded console answer covers them yet, so they are unverified live and are not counted in the acceptance passes.

**Client AP lock, device IP, outdoor mode, device LED and Teleport settings:** `get_teleport_settings`, `set_ap_outdoor_mode`, `set_client_fixed_ap`, `set_device_led`, `update_device_ip_settings` and `update_teleport_settings` ship with hermetic coverage only (simulated-only). They are exercised in CI against a simulated upstream but have not been run against a console, so they are unverified live and are not counted in the acceptance passes.

**Hotspot guests:** `list_hotspot_guests`, `get_hotspot_guest`, `end_hotspot_guest_access`, `end_hotspot_guests_access`, `issue_hotspot_guest_password` and `revoke_hotspot_guest_password` ship with hermetic coverage only (simulated-only). They use the Network Integration API routes `/v1/sites/{siteId}/hotspot/guests`, `/v1/sites/{siteId}/hotspot/guests/{guestId}` and its `personal-wifi-password` subroute, checked against the pinned Network 11.1.65 specification but not run against a console: no recorded console answer covers them yet.

**Added tools: live and simulated evidence:** In the 2026-11-14 442-pass record on build `b5c901fd0277`, `get_hotspot_guest_webhook_delivery`, `get_site_dpi_usage`, `get_client_dpi_usage`, `get_client_wifi_experience`, `get_switch_port_overrides`, `update_switch_port_overrides`, `collect_network_incident_evidence`, `collect_protect_incident_evidence` and `get_server_diagnostic_bundle` passed live against the console. In the same record, `list_port_automations` answered on 11.1.47 with an empty list, while `get_port_automation`, `create_port_automation`, `update_port_automation`, `delete_port_automation`, `wake_client` and `acknowledge_critical_alert` had hermetic coverage only (simulated-only, not counted in the 442 passes); `acknowledge_critical_alert` sends a route that has not been run against a console.

**Write tools tested only against a simulated upstream, by what the console offers:** these tools are registered and exercised in CI against a simulated upstream. A live run on Network 11.0.97 cannot prove them end to end, and none is removed for that.

- **`cancel_controller_backup`, `delete_controller_backup`:** earlier evidence was SKIPPED-NO-INPUT and simulated only. `create_stored_backup` now requests a stored backup, but live creation, cancellation, deletion and cleanup remain unverified. Use only a filename or backup_id proved owned by the invocation; create_backup still produces only a transient file.
- **`list_backups`:** on the development console, UniFi OS 6.1.36 with Network 11.1.58 returned three autobackup entries when checked on 2026-12-03; UniFi OS 6.0.130 with Network 11.1.47 (beta channel) had returned `[]` on 2026-11-13.
- **`export_site`:** its request matches the Network web UI's request (checked against the 11.0.81 web app, not against 11.0.97). The tested console answered HTTP 400 `api.err.BackupFailed` in both earlier releases' live runs; the cause was not established, so a site export is unproven on it. Simulated only.
- **`create_wifi_broadcast`, `update_wifi_broadcast`, `delete_wifi_broadcast`:** the tested access point refused a create with HTTP 400 `too-many-wifi-broadcasts` at its SSID limit for the tested band, even for a disabled SSID. The refusal is Ubiquiti's own capacity check: the Network 11.0.99 server counts the WLANs of the access point's groups on the target band, the new one included, and refuses above 3 (an AP with limited WiFi resources), 4 (a wireless uplink), 7 (element adoption) or otherwise 8, so a valid body is refused when its APs are full on that band. A create with a free slot has not been attempted. Simulated only.
- **`list_external_arm_profiles`, `get_external_arm_profile`, `create_external_arm_profile`, `update_external_arm_profile`, `delete_external_arm_profile`, `arm_external_arm_profile`, `disarm_external_arm_profile`, `stop_speaker_siren`:** Protect 7.4.96 tools. The development console runs Protect 7.3.74 and answered HTTP 404 for these routes on 2026-11-11, and the external arm-profile tools also need a console in global Alarm Manager mode. Simulated only.

**`list_external_arm_profiles` live result:** on the development console at 2026-11-13T19:01Z, Protect 7.3.74 returned HTTP 404 `{"error":"Entity 'endpoint' not found","name":"NOT_FOUND"}` from `GET /proxy/protect/integration/v1/external/arm-profiles`, even with `featureFlags.useExternalAlarmManager` and `featureFlags.externalAlarmManagerReady` both true. These routes first appear in the Protect 7.4.96 spec and require that version or later as well as the external alarm manager.

**`create_backup` is not in that list.** It writes one transient `/dl/backup/*.unf` export and answers its download path, as observed live on Network 11.0.97. It adds no stored backup, so `list_backups` never shows it. The live check is the returned path; the file's contents are never downloaded.

**Deployment matrix:** stdio, streamable-http, and SSE transports were verified end-to-end. Bearer-token auth on both plain HTTP and HTTPS was verified. mTLS was verified as the live production transport for the canonical deployment.

**OAuth:** End-to-end OAuth flow requires a running external identity provider and could not be exercised in this environment. The fail-closed startup behavior — the server refuses to start when required OAuth parameters are missing — is covered by unit tests in CI. See [docs/AUTH-OAUTH.md](AUTH-OAUTH.md) for deployment guidance.

**Multi-key MSP:** The single-key path (`UNIFI_API_KEY`) was fully exercised live. Per-host tools (any tool that accepts a `host` parameter) resolve the API key that owns the target console and route the request on that key, so a console owned by any configured key — not only the first — is reachable; this ownership routing is covered by unit tests. The multi-key tools (`list_hosts`, `list_sites`, `list_all_devices`, `list_all_clients`, `get_fleet_summary`, `search_device_fleet`, `list_devices` without `host`, `list_mobility_workspaces`, `list_carrier_subscribers`, `list_carrier_service_plans` and `list_sdwan_configs`) iterate all keys unless a `key_label` argument names one, and `list_all_sites_aggregated` and `search_across_sites`, which take no `key_label`, always iterate all keys; the workspace-scoped Mobility tools (`list_mobility_admins`, `list_mobility_devices`, `list_mobility_clients`, `get_mobility_device`, `update_mobility_device_name`, `update_mobility_device_network`, `update_mobility_device_wireless`) try each configured key in turn (`first_success`) when `key_label` is omitted rather than aggregating across keys. This fan-out, key resolution, per-key `errors` and shared-console de-duplication are covered by unit tests. See [Multi-key MSP setup](CONFIGURATION.md#multi-key-msp-setup).

## Future and unsupported tools

This section documents API surfaces that are deliberately absent from the current tool set, and why.

### Network single-site gateways and unavailable Classic routes

`create_site` and `delete_site` ship with hermetic/spec-conformance coverage only:
the maintainer's console is a single-site UniFi OS gateway. It rejects `add-site`
with `api.err.NotImplemented`, and its sole site cannot be deleted. Successful
live acceptance requires a console that supports multiple Network sites, such as
UniFi OS Server or a Cloud Key. `rename_site` passed a live no-op rename.

The published Network API has no operation that creates or deletes a site: it lists
sites only (`GET /v1/sites`, checked in the Network 11.0.97, 11.1.61 and 11.1.65 specs).
`create_site` and `delete_site` therefore send the private Classic `cmd/sitemgr`
commands `add-site` and `delete-site`, which can change between Network releases.

Alarms listing/archiving and controller-admin listing are unavailable through the
tested Network 11.0.81 cloud connector routes, so no typed tools are offered for
those operations. Alarm collection routes return 400/404; the archive command
returns 404; admin discovery returns empty data, 400/404, or a users-proxy 403.
Network alerts and events are available through `get_system_log`,
`list_network_events` and `list_ips_events`.

### IPsec security-association state (not buildable)

No IPsec security-association (SA) read tool is offered, and none can be built. `stat/ipsec-sa` answered HTTP 404 on Network 11.1.47, and the strings `ipsec-sa`, `ipsec_sa`, `sa-status` and `vpn/status` are absent from every class of the Network application's `internal-dependencies.jar`, its 153 nested jars and `ace.jar` (a static analysis of the Network 11.0.99 server; the 404 itself was seen on 11.1.47). `get_ipsec_settings` reads the tunnel configuration and `list_vpn_connections` reads runtime tunnel state (`status`, `local_ip`, `remote_ip`, `error_reason`); neither carries SPI, child-SA, IKE-state or byte-counter fields. Re-check at the next Network server release.

### Upstream error signals: replaced criteria

- **HTTP 200 with an error envelope (Network v2):** the original acceptance criterion was a live refused-write capture of a 200 response carrying `{"error":{code,message}}`. That capture does not exist and is recorded as a **replaced criterion, not a PASS**. The source analysis finds no Ubiquiti code that emits the envelope, so the server's 2xx error guard stays as a defence against a proxy or middlebox that rewrites the status. It has not been seen to fire; the proof is static analysis and does not rule out every individual controller.
- **Stats 404 hint:** the hint for an HTML 404 from `/v2/api/stats/*` deliberately does not say "Network 11.0 or later". The same analysis shows the route family in Network 10.6.109 and 11.0.99, so the shipped wording (the Network application does not serve the route) stays.

### UniFi OS backups (not reachable)

No UniFi OS backup schedule or destination read tool is offered: console-root `/api` paths cannot be reached through the Fabric connector.

Status of the names below: **unverified**. Ubiquiti's UniFi OS 6.0.17 release notes (RC,
2026-11-05) say the release adds configurable backup schedules, multiple backup destinations and
local backup management, which is the only published source. The route and field names in the
next paragraph were reported during follow-up research on the backup feature; the capture or firmware file they
came from was not recorded, nothing in this repository holds it, and no request to any of them
can be made through this server to confirm them.

UniFi OS 6.0.17 is reported to serve its own backups from `unifi-core` at
`/api/backup/local/list`, `/api/backup/now`, `/api/backup/local/{id}`,
`/api/cloud/backup/settings/list` and related routes, with the schedule and destination settings
(`autoBackupEnabled`, `backupSchedule` with `frequency`, `dayOfWeek`, `dayOfMonth`, `hour`,
`localRetention`) in the console system object. The Fabric connector forwards only to
`http://127.0.0.1/proxy/[path]` (Site Manager API), so a console-root `/api` route is out of
reach: on 2026-11-11 a read of the existing backup route, of `api/system` and of a route that
does not exist all answered the same HTTP 403 `insufficient permissions for this endpoint`. That
result holds whether or not the names above are right. The Network application's web app has
no OS backup route either. No tool is possible for these routes through this server (blocked by
the connector), and the Network application's own backup tools are unaffected.

### Network traffic rules (legacy)

`list_traffic_rules` is legacy. It reads traffic rules carried over from earlier Network
versions on the v2 `trafficrules` route; the Network 11.0.99 web app no longer shows them.
It answered HTTP 200 on a Network 11.0.97 console. On 2026-11-08 that console answered
HTTP 501 `api.err.NotImplemented` to every traffic-rule write: a POST, and a PUT and a DELETE
on a nonexistent rule id (nothing was changed). The write tools `create_traffic_rule`,
`update_traffic_rule` and `delete_traffic_rule` are therefore removed; build new rules with
`create_firewall_policy`, `create_qos_rule` or `create_traffic_route`.
Upgrading from 0.7.1: see the [migration guide](MIGRATING-0.7.2.md#network-traffic-rule-changes).

### Hotspot guest CSV export and email collection

Hotspot guest CSV export is not provided: a read-only relay probe to the hotspot guest export path returned HTTP 406. Guest email-collection configuration is not implemented or documented as a verified field (`get_hotspot_settings` reads Classic `stat/s/{site}/hotspotconfig` and `get_hotspot_guest_webhook_delivery` reads the last webhook delivery attempt, with no verified email-collection configuration field).

### Network 11.1.47 capture limits

- **STARTTLS:** the 11.1.47 web application has one SSL/TLS switch for outbound SMTP and no separate STARTTLS field, so `send_test_email` and the `super_smtp` setting take no STARTTLS option.
- **Object-oriented network usage statistics:** no usage-statistics field was found in the 11.1.47 web application and the development console has no such object, so none is documented; the tools return whatever the controller sends.

### InnerSpace wall material

`update_innerspace_wall_type` is the shipped InnerSpace wall write (the private `POST .../api/project/wall-type` route). No `set_innerspace_wall_materials` tool exists.

A wall type and the type a wall uses are separate things. The published InnerSpace 1.3.23
API is read-only: `get_innerspace_project` returns the project's wall types (`id`, `name`,
`projectId`), and a wall shape names the type it uses in `wallTypeId`.
`update_innerspace_wall_type` creates or updates a type definition; it does not assign a
type to a particular wall. `transform_innerspace_shapes` sends free-form data to a private
shape route, but no request that changes a wall's type has been captured or tried, so
assigning a wall type is not a supported operation.

### Access

No Access tools are included in this release. UniFi Access is not part of the UniFi Fabric (cloud connector) API this server uses: every `/proxy/access/*` path through the connector returns 403, and the Fabric API documentation lists no Access section. Ubiquiti does publish a separate local Access API, served by the console on the local network and authenticated with its own Access API token. That API sits outside this server's cloud-only design, which has no local network access, so it is not offered. This changes if Ubiquiti exposes Access through the Fabric API.

### Application releases with no new reachable API

Checked on 2026-12-03 against the publisher's release information; none of these releases was
run against a console for this check.

| Release | Status on 2026-12-03 | What it means for this server |
|---|---|---|
| UniFi OS 6.0.19 for Enterprise Firewalls (bundles Network 10.6.109 and Identity Sync 1.8.8) | Generally available since 2026-11-26 | The release notes describe stability work, component security updates and a firewall crash fix and name no API change. No UniFi OS spec is published, and console-root routes are not relayed by the connector. |
| UniFi OS 6.1.8 for Network Attached Storage (bundles UniFi Drive 4.5.7 and Identity Sync 1.8.10) | Release candidate of 2026-12-01 | No API is published for UniFi Drive or Identity Sync. Operating-system features such as SIEM restart events and notification history have no known route through the connector, so no tools are offered for them. |
| UniFi Access 4.3.26 | Early access from 2026-11-24, release candidate on 2026-12-03 | No release notes or API spec were published for it. See [Access](#access); the connector was not probed again on this build. |

### Release dispositions

Recorded on 2026-12-09 and extended on 2026-12-11 for the application builds the release watcher reported since 11.1.47.
The pinned and audited spec versions are in [LAST_AUDITED.md](../LAST_AUDITED.md). No live
capture was taken at any of these versions for this record: a read-only capture is pending,
at the release's live read session, at whatever version the development console has installed
then (that version is recorded with the capture).

| Release | Disposition |
|---|---|
| UniFi Network 11.1.47 (early access, 2026-11-06) | Superseded. The development console has moved past this build, so no capture at 11.1.47 will be taken. Its internal routes were mined from the public 11.1.47 web build (see [Network 11.1.47 capture limits](#network-11147-capture-limits) and the Network 11.1.47 notes in [TOOL-USAGE.md](TOOL-USAGE.md#network-11147-notes)); the Integration API is pinned at 11.1.65. |
| UniFi Network 11.1.56 (early access, 2026-11-23) | Superseded by the 11.1.65 pin and audit; the development console has moved past this build. No capture at 11.1.56. |
| UniFi Network 11.1.58 (release candidate, 2026-11-24) | Superseded by the 11.1.65 pin and audit. The last dated record of the development console shows it on 11.1.58 (2026-12-03, `list_backups` above). Its release notes list the 11.1.47 features (hotspot guest passwords, port automations, Wake-on-LAN, new alarms), which are covered by the tools and notes above. No capture taken at 11.1.58. |
| UniFi Network 11.1.61 (release candidate, 2026-11-30) | Superseded by the 11.1.65 pin and audit; the published 11.1.65 OpenAPI document differs only in `info.version` (all 47 paths and component schemas are unchanged). No capture taken at 11.1.61. |
| UniFi Network 11.1.65 (release candidate) | Pinned and audited (Integration API spec 11.1.65, audited 2026-12-26; differs from 11.1.61 only in `info.version`, with all 47 paths and component schemas unchanged). Live capture: pending, at the release's live read session for Network, at the console's installed version (recorded with the capture). |
| UniFi Network 11.2.48 (early access, 2026-12-17) | Not pinned: developer.ui.com still publishes the 11.1.65 spec, so the pin and [LAST_AUDITED.md](../LAST_AUDITED.md) stay at 11.1.65 and the generated shape hints reflect it. The console's own Integration spec (read through the connector) reports 11.2.48 with the same 79 operations (none added or removed) and three schema changes: (1) firewall policy `source.trafficFilter.type` gains `TAILSCALE`, with an optional `portFilter`, allowed only in the VPN zone; (2) `basicDataRateKbpsByFrequencyGHz` gains the key `"6"` (6000, 7300, 12000, 14600, 21900, 24000, 29300, 43900, 58500, 65800, 73100); (3) switch stack `units.minItems` drops from 2 to 1 (the stack tools pass reads through and set no local minimum). The first two are described in `create_firewall_policy`, `update_firewall_policy`, `create_wifi_broadcast` and `update_wifi_broadcast` and in [TOOL-USAGE.md](TOOL-USAGE.md); the tools send the body unchanged. Web-app routes, 11.1.65 to 11.2.48 (inventory baseline `inventory_network_11.2.48.json`; the 11.1.65 mine had two missing chunks, so its removed rows are weak evidence): 57 new operations, 13 removed, 10 changed, none breaking for a shipped tool. New private route families: IoT (devices, areas, scenes, automations, device groups, thread border routers, Matter settings), Device Guard, file sandboxing, Tailscale, and smaller routes (zone batch reorder, fingerprint override, shared resources, switch stack unit delete). Connector reach: `device-guard/capabilities`, `iot/devices`, `iot/areas` and `sandboxing/setting` answered 200 on the development console; the other new routes were not probed. No typed tools are offered for any of them yet, and none is shown to be unreachable through the connector, so nothing is added to the private future-tools list. The miner read 11.2.48 only after `parse_runtime_chunks` learned its single-map webpack runtime (maintainers' private API watch notes). |
| UniFi Protect 7.4.110 (spec published 2026-11-27) | Superseded by the 7.4.119 pin and audit; the spec was not pinned or audited on its own. No capture at 7.4.110. |
| UniFi Protect 7.4.112 (spec published 2026-11-30) | Superseded by the 7.4.119 pin and audit; the spec was not pinned or audited on its own. No capture at 7.4.112. |
| UniFi Protect 7.4.114 (spec published 2026-12-02) | Superseded by the 7.4.119 pin and audit; the published 7.4.119 OpenAPI document is byte-identical. No capture taken at 7.4.114. |
| UniFi Protect 7.4.118 (general availability) | Superseded by the 7.4.119 pin and audit. Its OpenAPI spec differs from 7.4.119 only in example text, with no added, removed or changed paths or schemas. No capture taken at 7.4.118. |
| UniFi Protect 7.4.119 (general availability) | Pinned and audited (spec 7.4.119, audited 2026-12-17; byte-identical to the 7.4.114 spec). Live capture: pending, at the release's live read session for Protect, at the console's installed version (recorded with the capture). |
| UniFi OS 6.1.7 (early access, 2026-11-28) | No release notes or UniFi OS spec were published, and console-root routes are not relayed by the connector, so no tool changes. Not run against a console. |
| UniFi OS 6.1.11 (early access) | No release notes or UniFi OS spec were published, and console-root routes are not relayed, so no tool changes. Not run against a console. |
| UniFi Access 4.3.25 (early access, 2026-11-23) | Not offered: no Access tools are included (see [Access](#access)). No release notes or API spec were published for 4.3.25, and the connector was not probed on it. |
| UniFi Access 4.3.31 (early access, 2026-12-09) | Not offered, as for 4.3.25. No release notes or API spec were published for 4.3.31, and the connector was not probed on it. |
| UniFi Access 4.3.32 (early access) | Not offered, as for 4.3.25. No release notes or API spec were published, and the connector was not probed on it. |

### Carrier Fabric spec no longer published

On 2026-12-03 developer.ui.com listed OpenAPI specs for Network, Protect, Site Manager,
Mobility and InnerSpace only. The Carrier Fabric 1.0.0 spec was no longer listed and its
address answered HTTP 404. The 11 Carrier Fabric tools (4 reads, 7 writes) are disabled by default
and remain available in the full catalog via `UNIFI_FAMILY_ALLOW=default,carrier`,
`UNIFI_FAMILY_ALLOW=all`, or an explicit allowlist naming `carrier` (see
[Opting in to Carrier Fabric](CONFIGURATION.md#opting-in-to-carrier-fabric)). They are still
checked against the copy of the 1.0.0 spec kept in this repository; whether the service itself
changed is not known.

### Site Manager `GET /v1/whoami`

The Site Manager 1.0.0 specification was republished on 2026-12-17 at the same version and now
lists `GET /v1/whoami`, which reports the calling key's type, owner, granted scopes and
reachable API surfaces (never the secret). `get_api_key_access` calls it. It has no live
acceptance record: it is verified only against the simulated upstream and the pinned spec. Of the
other changes in the republished copy, the `/v1/sd-wan-configs` schema differences are enum
re-ordering only and the tags were renamed, so no tool behaviour changes. The pinned copy in
`tests/fixtures/openapi/` is the republished one.

### UniFi OS console reboot

On Network 11.0.99, `reboot_unifi_os_console` reaches an absent route; a supported route on another version could reboot the console. UniFi OS reboots a
console at the console root, `POST /api/system/reboot` (UniFi OS 6.0.17), which the Fabric
connector does not relay: it relays `/proxy/<application>/` paths only and answers console-root
paths with HTTP 403. The tool posts to `/proxy/network/api/system/reboot`, which reaches the
Network application, and Network 11.0.99 has no console reboot route, so the application refuses
the call and no console is rebooted. The tool has never been run against a console, because it
is a write; the finding rests on Ubiquiti's own code, and a read-only request to the neighbouring
`/proxy/network/api/system` path answered the Network application's HTTP 401
`api.err.NoSiteContext`. Reboot a console from its UniFi OS interface.

### Protect global Alarm Manager

When a console runs the UniFi OS global Alarm Manager (adopting UniFi sensors, fobs,
relays or an alarm hub can turn it on), the Protect Integration
API documents the arm-profile routes (`list_arm_profiles`, `enable_arm`, `disable_arm` and
the rest) as available only with the local Alarm Manager. The console was observed
answering the arm-profile reads with HTTP 400 "This operation is not available when global
alarm manager is enabled". The write and arm/disarm routes were not exercised in global mode,
so what they answer is not known. A `sent` result from `enable_arm` or `disable_arm` is not
proof of the arm state on its own (the route answers an empty 204), so both read the NVR's
`armMode` back and report `verified`: true when `armMode.status` is `arming`, `armed` or
`breach` after an enable, or `disabled` after a disable; false for any other status (read the
NVR again, since the console may not have applied it yet); null with `readAfterError` when the
read-back itself failed. `get_protect_alarm_manager_mode` returns the same `body.armMode`. The
global Alarm Manager's own API (`/api/v2/alarms`: alarm rules, alarm profiles and
profile arm/disarm actions) is served at the console root, outside the
`/proxy/<application>/` paths the Fabric connector relays. The connector answers it
with HTTP 403 `forbidden` ("insufficient permissions for this endpoint"), the same
answer it gives any unknown console-root path, while unknown paths under
`/proxy/protect/` reach the console and get its own 404. So this server offers no
global alarm rule tools. The arm profiles of the external Alarm Manager are a
separate API that Protect 7.4.96 publishes under `/proxy/protect/integration/v1/external/arm-profiles`
(its `nvrArmMode` description: when `featureFlags.useExternalAlarmManager` is true, read the
external profile state there); `list_external_arm_profiles`, `get_external_arm_profile`,
`create_external_arm_profile`, `update_external_arm_profile`, `delete_external_arm_profile`,
`arm_external_arm_profile` and `disarm_external_arm_profile` cover them on a console running
Protect 7.4.96 or later. `get_protect_alarm_manager_mode`
returns the NVR object unchanged plus an additive `_alarmManager` summary: the mode
(from the console's `featureFlags.useExternalAlarmManager`; null with a reason when the read
fails), which alarm operations are available and the external arm-profile tools; the
arm-profile tools append the same guidance to the console's 400. Manage global alarm rules in
the UniFi Protect app. Evidence recorded
2026-11-08 with read-only requests on a global-mode console running Protect 7.3.70.

This compatibility gate is kept, not lifted: no `/api/v2/alarms` tool is
offered, and nothing here claims support. It would re-open only if the gateway began to relay
console-root paths, so a read-only canary watches it by sending three GETs
through the connector and fails if `/api/v2/alarms/profiles` stops answering the gateway's own
403, if an invented console-root path stops answering the same 403, or if
`/proxy/protect/api/v2/alarms/profiles` stops answering the console's own 404. A server that
talked to the console directly (on the local network, with a local SuperAdmin session) could
reach the v2 API, but that is a different transport and credential model from this cloud-only
server; that stays a pending transport and credential decision, as it does for the local Access API
above, and is not offered.

Local-mode detection is simulated. `get_protect_alarm_manager_mode` reporting `local`, and
the arm-profile tools working on such a console, are exercised only against simulated
upstream responses, because no console running the local Alarm Manager has been available
for a live check. This needs live testing on a Protect console in local mode; the global-mode
behaviour above was read live.

### Live event streams (Network and Protect)

Network and Protect publish live events only over WebSocket, and this server reaches consoles only through the Fabric cloud connector, which forwards requests with plain HTTP methods and does not carry the WebSocket upgrade. Compatibility is recorded per product, and neither stream is offered:

| Product | Stream | Checked through the connector (read-only, 2026-11-08; UniFi OS 6.0.130, Network Integration API v11.0.97, Protect 7.3.74) | Status |
| --- | --- | --- | --- |
| Network | Network application event socket `wss/s/{site}/events` | WebSocket handshake answered HTTP 404 (the Network application's not-found page); the console system socket `api/ws/system` answered 403. The published Network Integration API defines no event stream. | Not supported |
| Protect | Integration API `GET /v1/subscribe/events` and `GET /v1/subscribe/devices` | Both answered HTTP 404 `Entity 'endpoint' not found`; the private update socket `ws/updates` answered a 302 redirect to the login page. | Not supported |

A WebSocket handshake to a plain REST route (`protect/integration/v1/meta/info`) answered 200 with the REST body, so the connector drops the upgrade rather than refusing these paths. No direct local-network transport is assumed.

`get_event_stream_status` reports this compatibility, the evidence and the state of every listener, and `read_recent_events` reads one console's (and Network site's) recent-event buffer. Both read the server's own state; `read_recent_events` first resolves its console (and Network site), so an unknown one fails with the valid choices. For an unsupported product they open no stream, report state `unsupported` with no `events` list and name the history and polling tools. For Network, those are `list_network_events`, `get_system_log` and `list_ips_events`; for Protect, `list_protect_events`, `collect_protect_events` and `collect_protect_device_changes`. On a product whose stream is supported, the buffer holds 1,000 events per console and site, evicts the oldest first, keeps nothing by age, and reports evicted events (`missed`) and disconnected periods (`gaps`). Reading a buffer never subscribes the MCP client to notifications; the server sends no MCP push notifications for events.

### UniFi OS per-application memory

No tool reports per-application memory (UniFi OS memory by application, such as Network or
Protect), and none can be built on this server. UniFi OS serves the figures on its own console
`/api` router, as the `SYSTEM_STATS` object (per slice and per service `memoryMB`,
`memoryLimitMB`, `memoryUtilization`, `rssMB` and `oomKillCount`): over the WebSocket
`api/ws/systemStats` and, in UniFi OS 6.0.17, also over HTTP at `GET /api/system/stats`, next to
`GET /api/system`. UniFi OS 5.1.35, the earlier evidence, showed only the WebSocket. This
server is cloud-only: every request goes to `/v1/connector/consoles/{id}/…`, and the Fabric
connector relays plain HTTP to `/proxy/<application>/` paths only, so the console root is out
of reach. The Site Manager v1.0.0 OpenAPI says the same for each method of
`/v1/connector/consoles/{id}/*path`: "The request is proxied through `api.ui.com` cloud
endpoint to the remote console at `http://127.0.0.1/proxy/[path]`." Read-only requests on
2026-11-11 to a console running UniFi OS 6.0.x answered HTTP 403 `forbidden`
("insufficient permissions for this endpoint") for `/api/system/stats` and for
`/proxy/<name>/api/system/stats` with `<name>` one of `users`, `core`, `unifi-core`, `ucore`,
`system` and `ucs`. The path `/proxy/network/api/system/…` is not UniFi OS: it is the Network
application's namespace, which answered `/proxy/network/api/system/stats` and
`/proxy/network/api/system` with HTTP 401 `api.err.NoSiteContext` (Protect answered 404). No
published API carries the figures. Evidence: UniFi OS 6.0.17 `usr/share/unifi-core/app/service.js`
registers `GET /system/stats` on the router mounted at `/api`, with a handler that returns the
object the WebSocket sends. This changes if the connector relays console-root `/api` routes,
Ubiquiti publishes the figures in an official API, or this server gains a local-console
transport.

### Protect persistent WebSocket subscription

The Protect Integration API documents three WebSocket subscription endpoints: `GET /v1/subscribe/devices`, `GET /v1/subscribe/events` and, from Protect 7.4.96, `GET /v1/subscribe/updates` (changes to models chosen by `modelKeys`, including the new `externalArmProfile`). A *persistent* subscription to any of them is not available through this server because it is not reachable over the Fabric cloud connector — the connector is a unary request/response relay. Verified live (read-only canary): a GET carrying the WebSocket upgrade headers through `…/proxy/protect/integration/v1/subscribe/events` returns an upstream HTTP 404 (`Entity 'endpoint' not found`), never a `101 Switching Protocols`. The development console runs Protect 7.3.74 and answered HTTP 404 to a plain GET of `subscribe/updates` on 2026-11-11, as it does for the 7.4.96 `external/arm-profiles` routes, so the 7.4.96 tools listed in the changelog need a live check once a console runs Protect 7.4.96 or later. A true persistent stream needs local console (`wss://`) access, which this cloud-only server does not have. For live-ish data without a persistent socket, use the bounded-window REST-poll collectors `collect_protect_events` and `collect_protect_device_changes` (see the Protect tools above), which return the same event and device-change data assembled over a polling window.

## Carrier Fabric archived specification

Ubiquiti removed the Carrier Fabric 1.0.0 OpenAPI specification from the published
developer.ui.com index (observed 2026-12-03). Its URL returns 404 and no replacement is
published. The following tools are checked against the last published 1.0.0 copy kept in
this repository: `list_carrier_subscribers`, `get_carrier_subscriber`,
`list_carrier_service_plans`, `get_carrier_service_plan`, `create_carrier_subscriber`,
`update_carrier_subscriber`, `attach_carrier_subscriber_host`,
`detach_carrier_subscriber_host`, `assign_carrier_subscriber_plan`,
`suspend_carrier_subscriber`, and `resume_carrier_subscriber`.

The `carrier` family is disabled by default and excluded from discovery,
full-mode listings and execution unless opted in with `UNIFI_FAMILY_ALLOW=default,carrier`,
`UNIFI_FAMILY_ALLOW=all`, or an explicit family list including `carrier` (see
[Opting in to Carrier Fabric](CONFIGURATION.md#opting-in-to-carrier-fabric)).

On 2026-12-03, the `/v1/carrier` routes on api.ui.com still answered as live endpoints
(401 without a key, rather than 404). These tools are not live-verified or counted as
passes: they require an ISP API key with Carrier permissions, and the test console
answers 403. If Ubiquiti retires the routes, calls return the upstream error. The drift
watcher flags the specification if it returns to the published index.
