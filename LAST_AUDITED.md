# API Audit Baseline — UniFi Fabric MCP Server

This document records manually reviewed audit results. The machine-readable baseline is
`tests/fixtures/spec_drift/baseline_snapshot.json`. After running
`scripts/check_spec_drift.py --live --update-baseline`, update this table's versions,
dates and notes manually from the reviewed results; the command updates only the JSON
baseline.

## Audited surfaces

| Surface | Audited version | Audit date | Notes |
|---------|-----------------|------------|-------|
| Network Integration API | 11.1.65 | 2026-12-26 | The published 11.1.65 OpenAPI document differs from 11.1.61 only in `info.version` (all 47 paths and component schemas are unchanged). The 11.1.61 audit against 11.0.97 stands: firewall policy bodies add the source DOMAIN filter and network references add WAN, both documented; six hotspot guest operations are covered by typed tools |
| Protect | 7.4.119 | 2026-12-17 | The published 7.4.119 OpenAPI document is byte-identical to the 7.4.114 one (same SHA-256), so no endpoint or field changed. The 7.4.114 audit against 7.4.102 stands: external arm profile writes add `pin_codes` (documented; read back as `has_pin`); the added read fields (arm profile PIN flags, fob keypad indicators) are returned unchanged |
| InnerSpace | 1.3.23 | 2026-10-07 | GET surface fully covered; write surface absent from published spec |
| Carrier Fabric | 1.0.0 (archived pin) | 2026-10-07 | Removed from Ubiquiti's published index (observed 2026-12-03); checked against the committed last-published copy; not live-verified |
| Site Manager | 1.0.0 (re-pinned 2026-12-17) | 2026-12-17 | Same version, republished: every operation compared with the 2026-10-07 copy. New `GET /v1/whoami` is covered by `get_api_key_access` (not live-verified; disposition in `docs/COVERAGE.md`). The `/v1/sd-wan-configs` schema changes are enum re-ordering only (same values; no value added or removed); the four tags were renamed (`Hosts & Sites`, `ISP Metrics`, `SD-WAN Configs`, `Connector`). Stable `/v1/` surface; EA (`/ea/`) endpoints listed below as unaudited |
| Mobility | 1.0.0 | 2026-10-07 | All implemented endpoints verified against spec |

## Known-unaudited surfaces

| Surface | Status | Reason |
|---------|--------|--------|
| Access | No spec available | Ubiquiti does not publish a machine-readable OpenAPI spec for Access; cloud connector returns 403 for all access proxy paths |
| Site Manager EA (`/ea/` endpoints) | Unaudited | EA namespace carries weaker contract guarantees and may change without notice; tracked separately from the stable `/v1/` surface |

## Audit procedure

Audit the live published specs by running:

```bash
python scripts/check_spec_drift.py --live
```

A clean run (exit 0) means all tracked services match the committed baseline in
`tests/fixtures/spec_drift/baseline_snapshot.json`. Exit 1 means VERSION_DRIFT or
endpoint changes were found and must be triaged before advancing the baseline.

To view the current baseline summary and coverage gaps without a live fetch:

```bash
python scripts/check_spec_drift.py --emit
```

To advance the baseline after a reviewed drift finding (this rewrites only the JSON
baseline; update the tables above by hand from the reviewed results):

```bash
python scripts/check_spec_drift.py --live --update-baseline
```

## Audit cadence and ownership

The spec-drift watcher is available for manual runs; no weekly schedule is shipped
in this repository. The audit owner for each release cycle is the release lead for
that cycle. A manual audit must be performed as part of every release gate
(a pre-publication step).

Newly published surfaces and deferred capabilities (such as Access and Protect
WebSocket streams) are tracked in the project's issue tracker.
