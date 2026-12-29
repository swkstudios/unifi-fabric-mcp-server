# Migrating to 0.8.1

0.8.1 removes experimental read-only Code Mode (and its `pydantic-monty` sandbox dependency) and the dead WebSocket event-stream stubs (`get_event_stream_status`, `read_recent_events`). It also removes the unused `confirm` argument from tool schemas and refuses `confirm=false` where the write would have run. Callers that use `discovery` or `full` mode with polling tools need no change.

## Code Mode removed

`UNIFI_TOOL_MODE=codemode` (experimental read-only Code Mode) and the `pydantic-monty` dependency are removed in 0.8.1. Starting the server with `UNIFI_TOOL_MODE=codemode` now fails startup with a migration error.

- **Use `UNIFI_TOOL_MODE=discovery` (the default):** advertises compact discovery meta-tools (`search_tools`, `describe_tool`, `call_read_tool`, `call_write_tool`, `list_tool_families`; `call_write_tool` is hidden with `UNIFI_WRITE_POLICY=deny`).
- **Or use `UNIFI_TOOL_MODE=full`:** advertises every selected domain tool directly in `tools/list`.
- **Read-only deployments:** combine `UNIFI_TOOL_MODE=discovery` (or `full`) with `UNIFI_WRITE_POLICY=deny`.
- **`UNIFI_AUDIT_HMAC_KEY`:** still supported and required when `UNIFI_AUDIT_HMAC_IDENTIFIERS=true`. If you set `UNIFI_AUDIT_HMAC_KEY` only for Code Mode and do not use `UNIFI_AUDIT_HMAC_IDENTIFIERS=true`, you may unset it.

## The confirm argument

Write tools no longer declare `confirm`. Up to 0.8.0 it was accepted and ignored on every write, so a caller that sent `confirm=false` to hold a write back had it run.

- **`confirm=true`:** still accepted and ignored under the default `UNIFI_WRITE_POLICY=allow`. A client that validates arguments against `tools/list` must drop it.
- **`confirm=false`:** refused on a write under `allow`, before any request is sent. Omit `confirm` to run the write.
- **To preview a write before it runs:** set the new `UNIFI_WRITE_POLICY=confirm`. A write then returns a preview and runs when the same call is repeated with `confirm=true`. See [Confirm before writing](CONFIGURATION.md#confirm-before-writing).

## Dead WebSocket event-stream stubs removed

`get_event_stream_status` and `read_recent_events` are removed in 0.8.1. The Fabric cloud connector relays plain HTTP requests and does not carry WebSocket upgrades, so both tools always reported `unsupported`. Calling either name now returns a coded `tool_removed` error pointing at the working polling tools.

| Removed in 0.8.1 | Use instead |
| --- | --- |
| `get_event_stream_status` | `list_network_events`, `get_system_log`, or `list_ips_events` for Network; `list_protect_events`, `collect_protect_events`, or `collect_protect_device_changes` for Protect |
| `read_recent_events` | `list_network_events`, `get_system_log`, or `list_ips_events` for Network; `list_protect_events`, `collect_protect_events`, or `collect_protect_device_changes` for Protect |

Protect camera snapshots (`get_camera_snapshot`), RTSPS stream tools (`get_rtsps_stream`, `create_rtsps_stream`, `delete_rtsps_stream`), and bounded live-polling collectors (`collect_protect_events`, `collect_protect_device_changes`) remain unchanged.
