# Docker deployment

The server ships as a Docker image. When pinning deployments for production use,
reference the image by digest rather than a mutable tag to ensure reproducibility
and guard against tag mutation:

<!-- install-case: readme-docker-01 mode=non-executable reason=client-interaction-or-deployment-step-requires-user-setup -->
<!-- doc-provenance: source=file:scripts/extract_install_cases.py@sha256:d3cdd7bf7d715a6d55d3db2caca3d1b177cc3209c71cd6621ee58cee36064291 case=readme-docker-01 -->
```bash
# Pull by digest instead of :latest or a version tag
docker pull ghcr.io/swkstudios/unifi-fabric-mcp-server@sha256:<digest>
```

You can find the digest for a given release on the package page or via (the image must be present locally; run `docker pull` first):

<!-- install-case: readme-docker-02 mode=non-executable reason=client-interaction-or-deployment-step-requires-user-setup -->
<!-- doc-provenance: source=file:scripts/extract_install_cases.py@sha256:d3cdd7bf7d715a6d55d3db2caca3d1b177cc3209c71cd6621ee58cee36064291 case=readme-docker-02 -->
```bash
docker pull ghcr.io/swkstudios/unifi-fabric-mcp-server:latest
docker inspect --format='{{index .RepoDigests 0}}' ghcr.io/swkstudios/unifi-fabric-mcp-server:latest
```

### Where the release image is built

The release image is built in the public repository, after the release is approved, on GitHub-hosted runners: `linux/amd64` on an amd64 runner and `linux/arm64` on a native arm64 runner, with no emulation. The image name and tags are unchanged.

### Stateless Design (No Persistent Volumes)

**By design, this container is stateless and does not require persistent volumes.** These statements describe the default deployment; an enabled audit log (`UNIFI_AUDIT_LOG`) needs writable storage (see below). The MCP server:

- Makes API calls to the UniFi Fabric API in Ubiquiti's cloud (`api.ui.com`)
- Does not maintain local state between requests
- Does not store credentials, configurations, or cached data on disk
- Uses in-memory caching only: the host/site registry and the device MAC -> id lookups (`UNIFI_CACHE_TTL_SECONDS`, default 900 seconds; `0` disables both)
- Has no dependencies on local storage, databases, or filesystem persistence

**Why stateless?** With the image default, MCP requests do not depend on server-side MCP session state. UniFi data is reached through the UniFi Fabric API in Ubiquiti's cloud. Configure storage for any files you choose to keep, such as optional audit logs.

**Audit log.** Audit logging is best-effort: an I/O failure produces a warning on stderr and the tool call continues. Create a writable parent directory before enabling it. For Docker, mount a persistent directory writable by uid 10001 (the image's `mcp` user); otherwise every record is lost with only a stderr warning.

**Implications:**
- Cache is reset on container restart (this is safe and expected)
- Multiple server instances can run in parallel (streamable-http is stateless in the image; `sse` and `FASTMCP_STATELESS_HTTP=false` keep per-client sessions, so a load balancer needs sticky sessions). They do not coordinate their UniFi connector requests: the send budget (`UNIFI_CONNECTOR_MAX_RPM`, default 95 per console per minute) is kept per process, while Ubiquiti's limit is 100 per console per minute across all callers. When replicas share a console, set each replica's `UNIFI_CONNECTOR_MAX_RPM` so the values add up to 95 or less (for example 47 each for two replicas); see [Connector pacing](RETRY.md#connector-pacing)
- The container is stateless except the opt-in audit file (`UNIFI_AUDIT_LOG`): replacing it loses only audit history that is not on a persistent volume
- Scaling is stateless and simple


### Track B: Docker (HTTP)

Run the server as a container. The MCP client connects over HTTP to the `/mcp` endpoint and sends a bearer token, so only clients that hold the token can use your UniFi key.

<!-- install-case: readme-install-24 mode=docker -->
<!-- doc-provenance: source=file:scripts/extract_install_cases.py@sha256:d3cdd7bf7d715a6d55d3db2caca3d1b177cc3209c71cd6621ee58cee36064291 case=readme-install-24 -->
<!-- BEGIN GENERATED: install-pins-1 -->
```bash
# Generate a random token once and keep it: the server checks it and your MCP client sends it.
export MCP_BEARER_TOKEN="$(openssl rand -hex 32)"
printf 'UniFi API key: '; read -rs UNIFI_API_KEY; echo; export UNIFI_API_KEY
docker run -e UNIFI_API_KEY -e MCP_AUTH_MODE=bearer -e MCP_BEARER_TOKEN \
  -p 127.0.0.1:3000:3000 ghcr.io/swkstudios/unifi-fabric-mcp-server:0.7.7
```
<!-- END GENERATED -->

The third line prompts for your UniFi key without echoing it or saving it in your shell history. `-e UNIFI_API_KEY` and `-e MCP_BEARER_TOKEN` with no `=value` pass both variables from your shell, so neither the key nor the token is written into the command. `-p 127.0.0.1:3000:3000` publishes the port on this machine only; use `-p 3000:3000` to serve other machines, and add TLS for anything beyond a trusted LAN ([AUTH-TLS.md](AUTH-TLS.md)).

> **Tip:** The explicit image tag above pins this release. `:latest` and the short form `:X.Y` move **only** when a clean release tag (`vX.Y.Z`, no pre-release suffix) is published; a pre-release tag never moves them. For production deployments, pin by digest instead, as shown at the top of this guide.

For Claude Code, put this in `.mcp.json` at your project root (Claude Code asks you to approve it on first use, and expands `${MCP_BEARER_TOKEN}` from the environment it starts in). For all projects, use the user-scoped configuration supported by your client, keeping the token in the environment rather than passing its value as a command argument. Supported locations are documented by [Claude Code](https://code.claude.com/docs/en/mcp). The entry holds no credential value: `${MCP_BEARER_TOKEN}` is read from your environment, and the UniFi API key stays in the container's environment (`-e UNIFI_API_KEY`), never in the client entry. The server listens at `/mcp` on the published port, and the entry's `type` is `http`. Other clients take the same `Authorization` header in their HTTP server entry.

<!-- install-case: readme-install-25 mode=docker -->
<!-- doc-provenance: source=file:scripts/extract_install_cases.py@sha256:d3cdd7bf7d715a6d55d3db2caca3d1b177cc3209c71cd6621ee58cee36064291 case=readme-install-25 -->
```json
{
  "mcpServers": {
    "unifi-fabric": {
      "type": "http",
      "url": "http://localhost:3000/mcp",
      "headers": { "Authorization": "Bearer ${MCP_BEARER_TOKEN}" }
    }
  }
}
```

**Verify it works:**

<!-- install-case: readme-install-26 mode=non-executable reason=client-interaction-or-deployment-step-requires-user-setup -->
<!-- doc-provenance: source=file:scripts/extract_install_cases.py@sha256:d3cdd7bf7d715a6d55d3db2caca3d1b177cc3209c71cd6621ee58cee36064291 case=readme-install-26 -->
```bash
curl -s -w "\nHTTP:%{http_code}\n" \
  -X POST -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -H @<(printf "%s\n" "Authorization: Bearer $MCP_BEARER_TOKEN") \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"0.1.0"}}}' \
  http://localhost:3000/mcp
```

`HTTP:200` on the last line confirms the server is up and accepted the token; `HTTP:401` means the token is missing or differs from the server's. The `data:` line above it will contain a JSON object with `"protocolVersion":"2024-11-05"`. (A bare GET to `/mcp` is not a health check: with the image default `FASTMCP_STATELESS_HTTP=true` it returns `405 Method Not Allowed`, and with sessions on (`FASTMCP_STATELESS_HTTP=false`) `400 Bad Request`. Always use this POST form for smoke tests.) Then ask your AI assistant to run `list_hosts` to get live data from your UniFi console.

See [`config/mcp-server.example.json`](../config/mcp-server.example.json) for examples covering plain-HTTP, SSE, HTTPS, and bearer-auth client configurations, including environment-variable substitution forms (e.g. `${MCP_BEARER_TOKEN}`) for use in templated deployments.

A browser page on another site cannot drive the server: a request whose `Origin` header is not loopback, the `MCP_OAUTH_BASE_URL` origin or listed in `MCP_ALLOWED_ORIGINS` gets `403` ([Host and Origin validation](AUTH-TLS.md#host-and-origin-validation)). Clients that send no `Origin` (every desktop and CLI client) are unaffected.

#### Unauthenticated HTTP (trusted network only)

Without `MCP_AUTH_MODE` and `MCP_BEARER_TOKEN` the server accepts every request: anyone who can reach the port can call every tool, writes included, with your UniFi key. Use it only on loopback or on a network where every host is trusted. When it serves HTTP on a non-loopback address with no auth (the image binds `0.0.0.0`), the server prints a startup `WARNING` naming the fix.

<!-- install-case: readme-install-27 mode=docker -->
<!-- doc-provenance: source=file:scripts/extract_install_cases.py@sha256:d3cdd7bf7d715a6d55d3db2caca3d1b177cc3209c71cd6621ee58cee36064291 case=readme-install-27 -->
<!-- BEGIN GENERATED: install-pins-2 -->
```bash
printf 'UniFi API key: '; read -rs UNIFI_API_KEY; echo; export UNIFI_API_KEY
docker run -e UNIFI_API_KEY -p 127.0.0.1:3000:3000 ghcr.io/swkstudios/unifi-fabric-mcp-server:0.7.7
```
<!-- END GENERATED -->

The client entry is the one above without `headers`, and the `curl` check without the `Authorization` line.

> **Network deployments:** By default the MCP server listens on plain HTTP. For non-localhost deployments, run it behind a TLS-terminating reverse proxy (e.g., Traefik, Caddy, nginx) or turn on in-server TLS with `MCP_TLS_MODE=https` or `mtls` ([AUTH-TLS.md](AUTH-TLS.md)).

### Trace export in a container

The release image does not include the OpenTelemetry packages, because the feature serves only operators who run a collector. Build a derived image that adds the `otel` extra (HTTP/protobuf, no `grpcio`) in a build stage and copies it next to the server's packages:

<!-- install-case: docker-otel-image mode=non-executable reason=deployment-or-client-interaction -->
<!-- doc-provenance: source=file:Dockerfile@sha256:563d6f481160ca4e2116223ae3c07d5d81ec1d2f89b1fff0ea371b0daed158d8 citation=file:Dockerfile@sha256:563d6f481160ca4e2116223ae3c07d5d81ec1d2f89b1fff0ea371b0daed158d8 -->
<!-- BEGIN GENERATED: install-pins-3 -->
```dockerfile
FROM python:3.12-slim-bookworm AS otel
RUN pip install --no-cache-dir --target /otel \
    "opentelemetry-sdk>=1.30" "opentelemetry-exporter-otlp-proto-http>=1.30"

FROM ghcr.io/swkstudios/unifi-fabric-mcp-server:0.7.7
COPY --from=otel /otel /venv/lib/python3.12/site-packages
```
<!-- END GENERATED -->

Use the Python version the release image was built with for the `FROM` line and the `site-packages` path. Set `OTEL_EXPORTER_OTLP_ENDPOINT` as described in [Trace export](CONFIGURATION.md#trace-export-otlp).

### Reverse proxies and sidecars

FastMCP 4.2.10 rejects a non-loopback Host with `421` on an unauthenticated loopback server. With bearer or OAuth authentication, or native mTLS requiring a client certificate (`MCP_TLS_MODE=mtls`, `MCP_TLS_CERT_REQS` unset or `required`), the server accepts the proxy Host header by default, including when FASTMCP_HOST=127.0.0.1 behind a sidecar. The HTTP Host describes the client-facing endpoint, not the loopback socket. Keep authentication enabled and forward the client Authorization header. Browser Origin validation stays on; configure `MCP_ALLOWED_ORIGINS` for a browser client.

For an explicit Host restriction, set `MCP_ALLOWED_HOSTS` to the host name the proxy actually forwards, such as `mcp.example.com` or `mcp-proxy`. Only the host name is compared: a `:port` in the entry or in the forwarded `Host` is ignored, so `MCP_ALLOWED_HOSTS` does not restrict the port. An unauthenticated loopback server, including one behind an external mTLS sidecar such as Ghostunnel (the server never sees the client certificate), still requires a loopback Host unless you set this allowlist: for example `MCP_ALLOWED_HOSTS=mcp.example.com` when the sidecar forwards `Host: mcp.example.com`. These rules apply to both stateless and stateful streamable HTTP. See [Host and Origin validation](AUTH-TLS.md#host-and-origin-validation).
