# Retry and backoff

What the server retries, how it backs off, and what it never retries. See [PAGINATION.md](PAGINATION.md) for paging.

## Retry & Backoff Behavior

**One rule:** only a read via `GET` is retried, and only on HTTP 429. Every other request
is sent **exactly once**, and a 429 is raised at once with the upstream body: `POST`, `PUT`,
`PATCH` and `DELETE` in every product area (the read-only query POSTs and the
`fabric_connector_*` relays included), and a `GET` of a route the upstream acts on. Those
state-changing `GET` routes are the four listed for `fabric_connector_get` in
[the shared registry](../src/unifi_fabric/read_only.py): the camera-control routes (`protect/api/cameras/{id}/enable-control` and
`protect/api/cameras/{id}/disable-control`) and the export-preparation routes
(`protect/api/edge-recording/{id}/prepare` and
`protect/api/cases/{id}/export/prepare`); the server treats
such a `GET` as a write, whether a typed Protect tool or `fabric_connector_get` sends it. A 429 does not prove the request was not acted on, so an automatic
retry could apply a write, an action or a physical actuation twice; no write is ever sent
twice. The rule is set in one place (`UniFiClient.request`); no tool raises it (the camera
control `GET` passes `max_retries=0`, the rule's own value for it). Retry a write yourself only once you know the first one did not take effect.

Requests are paced in three rate-limit buckets, each with its own trailing 60 second window
(see [Connector pacing](#connector-pacing)): every console on its own connector budget, every
other `/v1/*` route (host discovery `GET /v1/hosts` included) on one process-wide budget of 9,000
requests per minute (the 10,000 limit with headroom), and every `/ea/*` route on one
process-wide budget of 80 requests per minute. A 429 starts back-off on the bucket that
received it and increments that bucket's `throttled_429` count only.

## Rate Limit Handling (HTTP 429) for a read via GET

When the UniFi API answers a read via `GET` with HTTP 429 (Too Many Requests), the server waits and retries. On a Site Manager route, if the response carries a usable `Retry-After` header the wait is exactly that long (up to 64 seconds); otherwise the server falls back to **exponential backoff + jitter**. A read through the Fabric connector (`/v1/connector/consoles/{id}/...`) follows [Connector pacing](#connector-pacing) instead: the `Retry-After` exactly, or one 60 second window, within 120 seconds per call.

- **`Retry-After`**: the pinned Site Manager API spec declares this header on the 429 response of 14 operations, the five `/v1/connector/consoles/{id}/*path` verbs among them. The value is either delay-seconds (`Retry-After: 7`) or an HTTP date (`Retry-After: Sun, 08 Nov 2026 12:00:30 GMT`; a date already past is a zero wait). It replaces the backoff and jitter for that wait, up to the server's own backoff ceiling of 64 seconds. A longer `Retry-After` is not slept: the read stops and the `RateLimitError` shows the header value so the caller can retry after it (on a Fabric connector route the wait follows [Connector pacing](#connector-pacing) instead). A missing, empty, negative or unparsable value is ignored and the backoff below applies. On a Site Manager route the attempt count is unchanged (6 attempts); a connector read follows [Connector pacing](#connector-pacing).
- **When the retries are used up**, or for any 429 on a request that is never retried, the `RateLimitError` message ends with the upstream body verbatim followed by a `Retry-After: <value>` line when the upstream sent one, so the caller knows how long to wait before trying again.

The backoff used on a Site Manager route when there is no usable `Retry-After` (a connector read waits one 60 second window instead, see [Connector pacing](#connector-pacing)):

- **Max retries**: 5 (6 total attempts)
- **Backoff formula**: `delay = min(2^attempt, 32) + random_jitter`, where `attempt` is 0-based (0 for the sleep before the 2nd request, 1 before the 3rd, etc.)
  - Attempt 1: immediate
  - Attempt 2: 1-2 seconds (`2^0=1` + jitter 0-1)
  - Attempt 3: 2-4 seconds (`2^1=2` + jitter 0-2)
  - Attempt 4: 4-8 seconds (`2^2=4` + jitter 0-4)
  - Attempt 5: 8-16 seconds (`2^3=8` + jitter 0-8)
  - Attempt 6: 16-32 seconds (`2^4=16` + jitter 0-16)

  > **Note:** With the default `max_retries=5` (6 total attempts), Attempt 6 is the final request. On a 429 at Attempt 6 the client raises `RateLimitError` immediately without sleeping. The highest sleep actually reached before exhaustion is therefore 16-32 seconds (the wait before Attempt 6, which is `base_delay=16` plus up to 16 seconds of jitter). The 32-second **base delay** cap requires `attempt>=5` and is only reachable if `max_retries` is increased beyond 5; however, the total sleep (base + jitter) already reaches 32 seconds with the default `max_retries=5` due to jitter.

- **Jitter**: Uniform random(0, base_delay) added to avoid "thundering herd" — coordinated retries from multiple clients hitting the API at the same moment.

After all retries are exhausted, a `RateLimitError` is raised. This is expected behavior when hitting API quotas; users should back off before retrying.

**Never auto-retried:** every non-GET request and every state-changing `GET` listed for
`fabric_connector_get`, by the one
rule above. That includes the
physical actions (`restart_device`, `execute_device_action`, `execute_port_action`,
`locate_device`, `upgrade_device`, `forget_device`, `unadopt_device`, the Protect PTZ,
talkback, siren, speaker, relay, alarm-hub and arm actions), the client actions
(`execute_client_action`, `reconnect_client`, ...), creates (`create_network`,
`create_hotspot_vouchers`, ...), updates and deletes, `pos_ingest_transaction`, the camera
control `GET` that `set_camera_control_enabled` sends, and every
`fabric_connector_*` mutation. A tool's read-before and read-after GETs keep the GET retry.

## Fabric connector limits (HTTP 408, 429, 502)

The pinned Site Manager API spec documents four limits on every `/v1/connector/consoles/{id}/*path` route (the GET, POST, PUT, PATCH and DELETE operations; sections Requirements, Rate Limit and Limits of each operation's description, and the 408, 429 and 502 responses). Every connector error keeps its upstream status and body verbatim; when it matches a limit, a hint follows the body (the relay carries it as `_hint`). Nothing is retried or rewritten.

| Limit (spec wording) | Status | Hint |
| --- | --- | --- |
| Each proxied request must complete within 25 seconds, otherwise it is terminated and a timeout error is returned | 408 | The request exceeded the connector's 25 second limit, or the console is offline or restarting, or its firmware is below the minimum; check the console with `list_hosts`; for a wide read send a smaller window or page size |
| Console firmware version must be 5.0.3 or later | 408 | Named in the same hint |
| Each console is limited to 100 requests per minute | 429 | The connector limits each console to 100 requests per minute; wait for the window to reopen and prefer fewer, larger requests (a bigger page size) |
| The upstream response body is limited to 10 MB; larger responses are not supported | 502 | A 502 on a connector route can mean the console is unreachable or the response is over the 10 MB limit; send a smaller window or page size. The spec names no status for this limit, so the hint says "possible" |

HTTP 408 is not retried. A 408 (or 502) on a write is reported as **outcome unknown**, like a 503 or 504: the connector may have forwarded the request, so the change may or may not have applied. The write is not retried; read the resource back (the error names the read to use) before sending it again. A 429 follows the rule above: a read waits the upstream `Retry-After` and retries, a write is sent once; the hint is appended to the raised error.

### Connector pacing

The server keeps one send log per console id, shared by every tool call in the process, and sends to a console only while fewer than `UNIFI_CONNECTOR_MAX_RPM` (default 95, allowed 1 to 100) requests went out in the trailing 60 seconds. An admitted request holds its place in that budget until its headers leave, and is counted from that moment, so a wait for a concurrency slot or a connection cannot push more than the cap into one window. A request cancelled or failing before it leaves gives its place back and is not counted. The budget is per process: another server process that sends to the same console has its own, and the caps of processes that run together must add up to 95 or less. There is no burst credit. A write (POST, PUT, PATCH or DELETE that is not a read-POST) starts only when the count is at most 5 below that cap (90 of 95 by default) and the console had no 429 in the last 60 seconds; while a write waits, reads stop at that line, so the write takes the next open place. At a cap of 5 or less that line is 0: reads wait until the waiting write has started. A write is still sent once, never retried. A call that needs more sends than the cap allows therefore takes longer, in steps of up to 60 seconds, instead of being answered with 429s.

The same limiter serves two process-wide buckets that have no console: every other `/v1/*` route shares one at 9,000 requests per minute, and every `/ea/*` route one at 80 per minute. A path is placed by its decoded form (percent-encoding is decoded up to 8 rounds and the query is ignored), so an encoded connector route can never draw on the 9,000 bucket; any other path is not paced. In those buckets the write line, the back-off drop and floor, its climb per minute and the read-retry line scale with the cap in the connector's proportions (5 %, 10 %, 60 %, 5 %, 90 % of the cap). Under a Stage L send state (`UNIFI_STAGEL_SEND_STATE`) only console sends enter the console send window and the harness's cap proofs; a send in the other buckets does not, but a 429 or an unmatched 5xx on one still latches the stop.

Guarded writes validate before registering for writer priority and taking the process-wide
mutation sequencer for their console. All connector mutations take the same sequencer, including
action GETs classified on the merged request URL. The sequencer is released when the origin
headers finish writing or the handoff fails. A separate evidence fence stays active until the
mutation settles. A proven-unsent failure clears the fence without advancing the evidence version.
A definite response advances the version, so a guarded write must validate again before sending
with earlier evidence. Stage L shares the pending records and versions across participants and
checks the version between validation reads and again at handoff.

A disconnect after possible handoff, HTTP 202, or an outcome-unknown response (408, 502, 503 or
504) also advances the version, so a guarded write reads the console again before it is sent. It
does not block later writes. The server logs a `write outcome unknown` warning with the console,
method, masked path and status or `no response`, when logging or the audit stream is on; it never
logs the query, body or credentials. An unchanged read alone cannot establish that a delayed
operation has stopped, so confirm the earlier change before repeating it.

Under a Stage L send state, the same outcomes refuse every later guarded write on that console
(`mutation-unreconciled`). Confirm at the upstream controller that the operation completed or cannot
still apply, stop all participants of the run, then provision a fresh authority for the next run. A
crashed participant can leave a pending record that requires the same reconciliation.

An update that writes a whole record back holds that record's lock from its read to its write, so
edits of one record in this process run one at a time. If another write to the console was pending
or completed after the read, or the write waited for budget, the record is read again just before
sending, and a changed record refuses the write as proven unsent (`WriteNotSentError.reason ==
"conflict"` in Python). An uncontested write sends no extra read. Edits made outside this process
are found only by such a second read.

The pre-handoff guard has one 15-minute deadline (`GUARD_CAPACITY_SECONDS`) covering validation,
capacity, connection setup and the header write. Capacity and settlement waits hold no request
slot or budget reservation. Waiting writers keep priority during sequencing, including at 1 request
per minute. A writer releases its registration before it waits for settlement or reads again.
Three superseded validation attempts produce a proven-unsent refusal
(`WriteNotSentError.reason == "evidence-superseded"` in Python). Stage L polls busy authority and
admits its logical and physical budgets together with the local console budget. That poll always
waits in real time, never on the connector pacing clock, and leaves the authority lock free while
another sender records its observed response. A stop latched during that wait ends it, and the
sender is refused with the stop. Ordinary validation
GETs with a usable `Retry-After` wait within the guard deadline without spending a validation
attempt. Stage L still stops on its first upstream 429. A mutation's own 429 is a sent request and
is raised without replay. If the deadline expires before handoff begins, the refusal is proven
unsent (`WriteNotSentError.reason == "capacity-deadline"` in Python). Over MCP, every proven-unsent
refusal returns an error tool result (`isError: true`) whose `meta` carries only
`{"unifi-fabric/request-disposition": "unsent"}`; the `WriteNotSentError.reason` codes
(`evidence-superseded`, `capacity-deadline`, `mutation-unreconciled`, `authority`, `conflict`) are in-process
Python attributes and are not sent as separate `meta` fields (the refusal explanation is in the
error text). An interrupted header write has uncertain disposition and raises an error without
`unifi-fabric/request-disposition` in `meta`. Response processing proceeds outside the mutation
lock and the pre-handoff deadline.

A 429 backs the console off: the cap drops to the trailing count minus 10 (never below 60) and climbs 5 per minute back to the configured cap. A read via `GET` that gets a 429 waits the `Retry-After` value exactly (longer only if the trailing count needs more time to fall below 90), then retries. It never re-sends before that time: when the `Retry-After` is longer than what is left of the 120 seconds a call may wait, it raises `RateLimitError` at once, without sleeping, and the error shows the header. With no `Retry-After` the wait is at least one 60 second window (and at most 64 seconds), because a 429 at a low own count means another sender filled the console; it is never re-sent at once. A connector read that keeps getting 429 with no `Retry-After` therefore makes 3 sends (the first and two retries, 120 seconds of waiting) before it raises. `/v1/sites`, host discovery (`/v1/hosts`) and the other Site Manager routes draw on the 9,000 per minute `/v1` bucket, and `/ea/*` routes on the 80 per minute bucket (above); neither follows the connector's retry rule.

A caller may tag a call with `X-UF-Lane: <run-id>/<unit-id>`; the upstream request log line and the write audit record then carry `lane=<run-id>/<unit-id>` so live-test accounting can count writes per lane. The tag only labels: it changes no policy, credential or write gate. A malformed or repeated header refuses the call before any upstream request.

## HTTP 200 carrying an error (Network v2)

A Network v2 reply (`network/v2/api/...`) with a 2xx status and a body whose only member is an `error` object carrying a `code` and a `message`, for example `{"error": {"code": 400, "message": "api.err.InvalidPayload"}}`, is classified as an upstream error, never as a success: a typed tool raises with the complete body verbatim and a write is audited with outcome `upstream_error_body`. The generic `fabric_connector_*` relays keep reporting the status and body and add `_upstreamError` with the reason, and draw no `noOp` or `changed` verdict. The same rule covers Ubiquiti's bulk partial failure: a v2 reply with HTTP 207 and `{"success": [...], "errors": [non-empty]}` (the rolling-upgrade eligibility and time-estimate routes, `ucore/devices/update`) is an upstream error with the body untouched, while a 207 whose `errors` is empty is a success. The `error` envelope is an error at every 2xx status, 207 included. The outcome is classified from the reply as received, before `UNIFI_REDACT_SECRETS` masks a success body: a whole-body credential download (a device support file, an OpenVPN client profile) that answers with an `error` envelope in any charset still raises, and a relay keeps `_upstreamError` beside its masked body. Only those exact shapes are matched; a response that holds an `error` field beside other fields or deeper in a record is passed through unchanged. Nothing is retried. Ubiquiti's own code was checked and does not send the `{"error": {"code", "message"}}` envelope with a 2xx status: UniFi OS 6.0.17 sends it only with the same 4xx or 5xx status, and the Network 11.0.99 v2 API reports errors as a flat `{code, errorCode, message}` body with a 4xx or 5xx status, except a bulk partial failure, which answers HTTP 207 with `{success, errors}`. The Classic API answers one error with a 2xx: the pending two-factor check (`api.err.WaitingForUiVerifyAuthenticator`) is HTTP 202 with `meta.rc: error`, which the Classic `meta.rc` rule already treats as an error. The envelope guard therefore covers a proxy or middlebox that rewrites the status, and has not been seen to fire.

## Network Errors (No Retry)

The following errors are **not retried** and raise immediately:

- **Transport timeout**: A peer, proxy, or custom transport reports a timeout. Connector mutations also have the pre-handoff guard deadline described above.
- **Connection failed**: Network unreachable, DNS failure, refused connection
- **HTTP errors**: non-429 4xx (auth, not found), 408 and 5xx (server error) are raised immediately without retry

These are considered non-transient and retrying would not help. See the [configuration reference](CONFIGURATION.md) for related settings.

## Configuration

- **Request completion**: lifecycle cancellation remains available throughout the request. The connector mutation guard is limited to the pre-handoff phase. `UNIFI_REQUEST_TIMEOUT_SECONDS` is removed; nonempty legacy values fail startup and must be deleted before upgrading.
- **Max retries**: 5 for a read via GET, 0 for a state-changing GET listed for `fabric_connector_get` and every other method (the one rule above), set in the client
- **Max concurrency**: `UNIFI_MAX_CONCURRENCY` (default: `10`) — limits parallel requests to prevent overwhelming the API
