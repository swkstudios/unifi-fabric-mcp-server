# OAuth 2.0 Authorization (`MCP_AUTH_MODE=oauth`)

This server can run as an **OAuth 2.0 / MCP protected resource** (an OAuth *resource
server*). In this mode it verifies the bearer JWT on every incoming MCP request against
an **external OIDC identity provider** (IdP) that you already operate.

The server **does not** issue tokens, host a login or consent screen, or implement
dynamic client registration. All of that is the identity provider's job. This server
only:

1. validates the access token's signature against the IdP's published JWKS,
2. checks the `iss` (issuer) and `aud` (audience) claims, requires an `exp` (expiry)
   claim and rejects an expired token, and rejects a token whose `nbf` (not before) or
   `iat` (issued at) lies more than 60 seconds in the future,
3. enforces any required scopes (and, opt-in, a write scope for write tools), and
4. advertises itself via the standard protected-resource discovery document so MCP
   clients can find the authorization server.

## When to use which auth mode

| Mode | Use when |
|---|---|
| `none` | Transport-level access control already exists (loopback, private VPN) and no per-request auth is needed. |
| `bearer` | A single shared secret is acceptable (LAN/VPN); see [AUTH-TLS.md](AUTH-TLS.md). Not a standalone public-internet boundary. |
| `oauth` | You front the server with a real IdP and want per-client, scoped, expiring access tokens — the recommended posture for shared or internet-exposed deployments. |

## Requirements

- An HTTP transport. OAuth applies to HTTP transports only; set
  `FASTMCP_TRANSPORT=streamable-http` (or `sse`). Selecting an auth mode while the
  transport is `stdio` fails closed at startup.
- TLS is strongly recommended for any non-loopback deployment — see
  [`TLS.md`](TLS.md). Bearer tokens travelling in cleartext can be replayed.
- An OIDC identity provider that publishes a JWKS endpoint and issues RS256 (or your
  configured algorithm) signed JWT access tokens.

## Configuration

Set `MCP_AUTH_MODE=oauth` and the resource-server descriptor. With `MCP_AUTH_MODE` unset or set to another mode, startup fails when any of these is set: `MCP_OAUTH_ISSUER`, `MCP_OAUTH_JWKS_URI`, `MCP_OAUTH_AUDIENCE`, `MCP_OAUTH_BASE_URL`, `MCP_OAUTH_REQUIRED_SCOPES` or `MCP_OAUTH_AUTHORIZATION_SERVERS` (non-empty), `MCP_OAUTH_ALGORITHM` (other than the default `RS256`) or `MCP_OAUTH_WRITE_SCOPE`. Earlier validation errors take precedence (for example, bearer mode without a token names `MCP_BEARER_TOKEN`). After earlier validation succeeds, the OAuth-settings error names `MCP_OAUTH_WRITE_SCOPE` when it is set; otherwise it names the other settings found above. So the server never starts without the OAuth check it was configured for:

| Env var | Required | Description |
|---|---|---|
| `MCP_AUTH_MODE` | yes | Set to `oauth`. |
| `MCP_OAUTH_ISSUER` | yes | The IdP issuer URL. Must equal the `iss` claim of issued tokens (e.g. `https://idp.example.com/realms/main` for Keycloak-style IdPs; other providers use different issuer path shapes — derive from `/.well-known/openid-configuration`). |
| `MCP_OAUTH_JWKS_URI` | yes | The IdP's JWKS endpoint used to fetch signing keys; use `https://` (`http://` is accepted only for loopback hosts; non-loopback `http://` is rejected at startup) — a JWKS document over 1 MiB is refused (e.g. `https://idp.example.com/realms/main/protocol/openid-connect/certs` for Keycloak; for Auth0/Okta-style IdPs, use the `jwks_uri` from `/.well-known/openid-configuration`). |
| `MCP_OAUTH_AUDIENCE` | yes | The audience (or comma-separated list of audiences, e.g. `https://mcp.example.com/mcp,unifi-fabric-mcp` for RFC 8707 resource indicators) this server accepts. A single audience is opaque (spaces are preserved); comma-separated values trim whitespace around commas and refuse empty entries. A control character is refused at startup. It must match the token's `aud` claim. When `aud` is a **JSON array**, the check is membership (at least one configured audience must appear). When `aud` is a **plain string**, it must equal one of the configured audiences byte-for-byte. **This is the most common point of misconfiguration — see below.** |
| `MCP_OAUTH_BASE_URL` | yes | The public base URL clients use to reach this server (e.g. `https://mcp.example.com`). Published in the discovery document. |
| `MCP_OAUTH_REQUIRED_SCOPES` | no | Comma-separated scopes a token must carry to be accepted (e.g. `fabric:read,fabric:write`). Empty means no scope requirement. Each scope must be a valid OAuth scope token (printable ASCII, no space, `"` or `\`). |
| `MCP_OAUTH_ALGORITHM` | no | JWT signing algorithm to accept. Default `RS256`. |
| `MCP_OAUTH_WRITE_SCOPE` | no | One scope a token must also carry to call write tools (e.g. `fabric:write`). Unset: every accepted token can call every tool. Set with `MCP_AUTH_MODE` other than `oauth`, startup fails. See [Scopes and write access](#scopes-and-write-access). |
| `MCP_OAUTH_AUTHORIZATION_SERVERS` | no | Comma-separated authorization-server URLs to advertise. Defaults to `[MCP_OAUTH_ISSUER]`; advertised URLs preserve the configured trailing slash (or its absence). |

### Scopes and write access

**Every token the server accepts can call every tool, writes included.** OAuth scopes control
admission to the whole server. `MCP_OAUTH_REQUIRED_SCOPES` decides which tokens get in: a scope named
`fabric:read` does not disable write tools.
All admitted clients share the deployment's tool catalog and write settings; a client can tighten them for its
own calls with the [request policy headers](CONFIGURATION.md#request-policy-headers) (for example `X-UniFi-Write-Policy: deny`),
never loosen them. In the default key mode they also share its configured UniFi key(s); with
`UNIFI_KEY_MODE=header` each call sends its own ([Header key mode](CONFIGURATION.md#header-key-mode-unifi_key_mode)).

To separate readers from writers on one instance, set `MCP_OAUTH_WRITE_SCOPE` (opt-in, unset by
default). A write tool (any tool not annotated `readOnlyHint`), and a `fabric_connector_get` call to a
known state-changing GET route (see `fabric_connector_get` for all four registered action GETs), is then refused
before it runs with **HTTP 403 `insufficient_scope`** and a `WWW-Authenticate` step-up challenge naming the required admission scopes plus `MCP_OAUTH_WRITE_SCOPE` and `resource_metadata` (per MCP 2025-11-25), unless the caller's token also carries that scope;
read tools need only the admission scopes. The refusal is written to `UNIFI_AUDIT_LOG` like the other operator refusals, including the OAuth principal fields (`auth_mode`, `oauth_sub`, `oauth_client_id`) when audit logging is enabled.

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d citation=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d -->
<!-- install-case: docs-auth-oauth-1 mode=non-executable reason=deployment-or-client-interaction -->
```bash
export MCP_OAUTH_REQUIRED_SCOPES="fabric:read"   # every caller
export MCP_OAUTH_WRITE_SCOPE="fabric:write"      # callers that may change your network
```

For read-only access with no write path at all, run an instance with `UNIFI_WRITE_POLICY=deny`; use separate
instances and keys when callers need different UniFi permissions, or run with `UNIFI_KEY_MODE=header` so each
caller sends a key that carries only its own UniFi permissions.

All four required fields are validated **fail-closed** at startup: if any of issuer,
JWKS URI, audience, or base URL is missing, the server refuses to start with an explicit
error rather than running without verification.

### Example (environment)

`FASTMCP_HOST` and `FASTMCP_PORT` control the **local bind address and port** (the
socket the server listens on). `MCP_OAUTH_BASE_URL` is the **public URL** a
TLS-terminating reverse proxy maps to that local socket — the two are independent.
When running directly (not via Docker), FastMCP defaults to `127.0.0.1:8000`; the
Docker image sets `0.0.0.0:3000`.

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d citation=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d -->
<!-- install-case: docs-auth-oauth-2 mode=non-executable reason=deployment-or-client-interaction -->
```bash
export FASTMCP_TRANSPORT=streamable-http
export FASTMCP_HOST=127.0.0.1   # local bind address
export FASTMCP_PORT=8000         # local bind port (proxy maps this to the public URL)
export MCP_AUTH_MODE=oauth
export MCP_OAUTH_ISSUER="https://idp.example.com/realms/main"          # Keycloak-style
export MCP_OAUTH_JWKS_URI="https://idp.example.com/realms/main/protocol/openid-connect/certs"
export MCP_OAUTH_AUDIENCE="unifi-fabric-mcp"
export MCP_OAUTH_BASE_URL="https://mcp.example.com"   # public URL your proxy fronts
export MCP_OAUTH_REQUIRED_SCOPES="fabric:read"
```

### Example (Docker Compose)

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d citation=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d -->
<!-- install-case: docs-auth-oauth-3 mode=non-executable reason=deployment-or-client-interaction -->
<!-- BEGIN GENERATED: install-pins-1 -->
```yaml
services:
  unifi-fabric-mcp:
    image: ghcr.io/swkstudios/unifi-fabric-mcp-server:0.7.6
    environment:
      UNIFI_API_KEY: "your-api-key"
      FASTMCP_TRANSPORT: streamable-http
      MCP_AUTH_MODE: oauth
      MCP_OAUTH_ISSUER: "https://idp.example.com/realms/main"
      MCP_OAUTH_JWKS_URI: "https://idp.example.com/realms/main/protocol/openid-connect/certs"
      MCP_OAUTH_AUDIENCE: "unifi-fabric-mcp"
      MCP_OAUTH_BASE_URL: "https://mcp.example.com"
      MCP_OAUTH_REQUIRED_SCOPES: "fabric:read"
    ports:
      - "3000:3000"
```
<!-- END GENERATED -->

> **Tip:** The image tag above pins this release. For production deployments, pin by digest instead — see the [Docker deployment guide](DOCKER.md).

### Example — OAuth + in-server HTTPS (Recommended for internet-exposed)

The matrix labels `oauth + https` as the recommended public posture. Add the
`MCP_TLS_*` variables to any OAuth config above:

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d citation=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d -->
<!-- install-case: docs-auth-oauth-4 mode=non-executable reason=deployment-or-client-interaction -->
<!-- BEGIN GENERATED: install-pins-2 -->
```yaml
services:
  unifi-fabric-mcp:
    image: ghcr.io/swkstudios/unifi-fabric-mcp-server:0.7.6
    environment:
      UNIFI_API_KEY: "your-api-key"
      FASTMCP_TRANSPORT: streamable-http
      MCP_AUTH_MODE: oauth
      MCP_OAUTH_ISSUER: "https://idp.example.com/realms/main"
      MCP_OAUTH_JWKS_URI: "https://idp.example.com/realms/main/protocol/openid-connect/certs"
      MCP_OAUTH_AUDIENCE: "unifi-fabric-mcp"
      MCP_OAUTH_BASE_URL: "https://mcp.example.com"
      MCP_OAUTH_REQUIRED_SCOPES: "fabric:read"
      MCP_TLS_MODE: https
      MCP_TLS_CERTFILE: /certs/cert.pem
      MCP_TLS_KEYFILE: /certs/key.pem
    volumes:
      - /path/to/certs:/certs:ro
    ports:
      - "3000:3000"
```
<!-- END GENERATED -->

`MCP_OAUTH_BASE_URL` reflects what external clients see (e.g. after a proxy); it
is independent of `MCP_TLS_MODE`. Setting `MCP_TLS_MODE=https` means the server
terminates TLS itself on port 3000. If you prefer to terminate TLS at a reverse
proxy and have the proxy forward plain HTTP to the server, omit the `MCP_TLS_*`
variables and set `MCP_OAUTH_BASE_URL` to the proxy's `https://` address.

### Example — OAuth + mTLS (Zero-trust / multi-tenant — maximum assurance)

For the highest-assurance posture, combine OAuth JWT validation with mutual TLS:

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d citation=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d -->
<!-- install-case: docs-auth-oauth-5 mode=non-executable reason=deployment-or-client-interaction -->
<!-- BEGIN GENERATED: install-pins-3 -->
```yaml
services:
  unifi-fabric-mcp:
    image: ghcr.io/swkstudios/unifi-fabric-mcp-server:0.7.6
    environment:
      UNIFI_API_KEY: "your-api-key"
      FASTMCP_TRANSPORT: streamable-http
      MCP_AUTH_MODE: oauth
      MCP_OAUTH_ISSUER: "https://idp.example.com/realms/main"
      MCP_OAUTH_JWKS_URI: "https://idp.example.com/realms/main/protocol/openid-connect/certs"
      MCP_OAUTH_AUDIENCE: "unifi-fabric-mcp"
      MCP_OAUTH_BASE_URL: "https://mcp.example.com"
      MCP_OAUTH_REQUIRED_SCOPES: "fabric:read"
      MCP_TLS_MODE: mtls
      MCP_TLS_CERTFILE: /certs/server-cert.pem
      MCP_TLS_KEYFILE: /certs/server-key.pem
      MCP_TLS_CA_CERTS: /certs/ca-cert.pem
    volumes:
      - /path/to/certs:/certs:ro
    ports:
      - "3000:3000"
```
<!-- END GENERATED -->

mTLS gates the transport (client certificate required at handshake); OAuth gates
each request (JWT validated per-call). See [`TLS.md`](TLS.md) for mTLS
certificate generation and the HEALTHCHECK requirement under mTLS.

## Discovery endpoint

When `oauth` mode is active the server automatically serves an
[RFC 9728](https://www.rfc-editor.org/info/rfc9728/) **protected-resource metadata**
document. Compliant MCP clients fetch it to learn which authorization server to obtain
a token from.

The metadata is published at a **path-aware** well-known URI derived from the resource
mount path:

| Transport | Mount path | Discovery URI |
|---|---|---|
| `streamable-http` | `/mcp` | `/.well-known/oauth-protected-resource/mcp` |
| `sse` | `/sse` | `/.well-known/oauth-protected-resource/sse` |

The `resource` field in each document names `MCP_OAUTH_BASE_URL + <mount path>` — for
example `https://mcp.example.com/mcp` or `https://mcp.example.com/sse`. For MCP 2025-11-25
compatibility, the server also serves the same metadata document at the bare
`/.well-known/oauth-protected-resource` path, while `WWW-Authenticate` challenges advertise
the path-aware `resource_metadata` URI.

## Worked example (Keycloak-style IdP)

> **Prerequisites:** `curl` and `jq` must be installed. `jq` is used to extract the access token from the token response and to pretty-print discovery documents. Install via your package manager (e.g. `brew install jq`, `apt install jq`).

> **Non-Keycloak IdPs:** The token endpoint path below (`/protocol/openid-connect/token`) is Keycloak-specific. For Auth0, Okta, or other IdPs, derive the correct `TOKEN_ENDPOINT` from your IdP's discovery document before running Step 2: `curl -s "${ISSUER}/.well-known/openid-configuration" | jq -r .token_endpoint`.

This section walks the full token-acquire → connect flow using `curl`. Replace
`$ISSUER`, `$CLIENT_ID`, and `$CLIENT_SECRET` with your IdP's values.

### Step 1 — Configure your IdP

Create an API resource / application in your IdP:

- Set its **identifier** (audience) to `unifi-fabric-mcp`.
- Add a scope named `fabric:read`.
- If your IdP supports explicit audience claims (e.g. an "audience mapper"), configure
  it to stamp `unifi-fabric-mcp` into the `aud` field of every issued access token.
- Create a *client credentials* client (machine-to-machine) and note its `client_id`
  and `client_secret`.

### Step 2 — Acquire a token

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d citation=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d -->
<!-- install-case: docs-auth-oauth-6 mode=non-executable reason=deployment-or-client-interaction -->
```bash
ISSUER="https://idp.example.com/realms/main"   # your IdP's issuer URL — no trailing slash
CLIENT_ID="my-mcp-client"
CLIENT_SECRET="my-client-secret"

TOKEN=$(curl -s -X POST \
  "${ISSUER}/protocol/openid-connect/token" \
  -d grant_type=client_credentials \
  -d "client_id=${CLIENT_ID}" \
  -d "client_secret=${CLIENT_SECRET}" \
  -d scope=fabric:read \
  | jq -r .access_token)

# Verify the token was acquired before proceeding.
# If the request failed, jq outputs "null" and subsequent steps will fail
# with a confusing "invalid token" error rather than a clear "token request
# failed" message.
echo "Token prefix: ${TOKEN:0:20}"   # should start with "ey" for a JWT
```

> **IdP-specific notes:**
>
> - **Trailing slash in ISSUER:** Do not include a trailing slash. `ISSUER="https://idp.example.com/realms/main/"` produces a double-slash URL (`…/main//protocol/…`) that Keycloak resolves as a 404 with no clear error message.
>
> - **Audience claim:** The `audience=` body parameter is an **Auth0-specific extension** and is **silently ignored by Keycloak**. On Keycloak, set the token audience via a **protocol mapper** (Client → Mappers → Add mapper → Audience): configure it to add `unifi-fabric-mcp` to the `aud` claim of every issued access token. Auth0 and similar providers accept the `audience=` body parameter directly. Note: RFC 8707 ("Resource Indicators for OAuth 2.0") defines a separate `resource=` request parameter — this is distinct from the `audience=` extension. If tokens are rejected for audience mismatch, decode the JWT and check the `aud` claim — if it is missing or does not contain `unifi-fabric-mcp`, the audience was not stamped at issuance.

### Step 3 — Verify discovery

`streamable-http` transport:

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d citation=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d -->
<!-- install-case: docs-auth-oauth-7 mode=non-executable reason=deployment-or-client-interaction -->
```bash
curl -s http://127.0.0.1:8000/.well-known/oauth-protected-resource/mcp | jq .
```

Expected `200 OK` response (`scopes_supported` lists the deduplicated union of `MCP_OAUTH_REQUIRED_SCOPES` and `MCP_OAUTH_WRITE_SCOPE`, and is empty when neither is set):

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d citation=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d -->
<!-- install-case: docs-auth-oauth-8 mode=non-executable reason=deployment-or-client-interaction -->
```json
{
  "resource": "https://mcp.example.com/mcp",
  "authorization_servers": ["https://idp.example.com/realms/main"],
  "scopes_supported": ["fabric:read"],
  "bearer_methods_supported": ["header"]
}
```

`sse` transport (`FASTMCP_TRANSPORT=sse`):

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d citation=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d -->
<!-- install-case: docs-auth-oauth-9 mode=non-executable reason=deployment-or-client-interaction -->
```bash
curl -s http://127.0.0.1:8000/.well-known/oauth-protected-resource/sse | jq .
```

Expected `200 OK` response:

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d citation=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d -->
<!-- install-case: docs-auth-oauth-10 mode=non-executable reason=deployment-or-client-interaction -->
```json
{
  "resource": "https://mcp.example.com/sse",
  "authorization_servers": ["https://idp.example.com/realms/main"],
  "scopes_supported": ["fabric:read"],
  "bearer_methods_supported": ["header"]
}
```

### Step 4 — Authenticated MCP call (`streamable-http`)

POST an `initialize` message to confirm the server is up and the token is accepted.
(A bare GET to `/mcp` with a valid token is not a session start: it returns
`405 Method Not Allowed` in stateless mode, the container image default, and
`400 Bad Request` in stateful mode, the default when running from source. The
streamable-http protocol requires a POST to open a session.)

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d citation=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d -->
<!-- install-case: docs-auth-oauth-11 mode=non-executable reason=deployment-or-client-interaction -->
```bash
curl -s -w "\nHTTP:%{http_code}\n" \
  -X POST -H "Content-Type: application/json" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"0.1.0"}}}' \
  http://127.0.0.1:8000/mcp
```

`HTTP:200` on the last line confirms the token is accepted; the `data:` line will
contain `"protocolVersion":"2024-11-05"`. A `401` means the token failed
validation — see [Troubleshooting 401s](#troubleshooting-401s) below.
Issuer, audience, scope and expiry rejections are already logged to stderr at the default level; `UNIFI_LOG_LEVEL=DEBUG` adds signature and token-format failures.

### Alternative — SSE transport (`FASTMCP_TRANSPORT=sse`)

The SSE transport model is fundamentally different — a client opens a long-lived
GET to `/sse` rather than posting to `/mcp`. The `Authorization: Bearer` header
is identical; only the endpoint changes:

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d citation=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d -->
<!-- install-case: docs-auth-oauth-12 mode=non-executable reason=deployment-or-client-interaction -->
```bash
curl --include --no-buffer --silent --show-error \
  -H "Authorization: Bearer ${TOKEN}" \
  http://127.0.0.1:8000/sse
```

An `HTTP 200` response header and the initial SSE endpoint event confirm the token is
accepted. The stream continues delivering events until the connection closes or you stop
it with Ctrl-C after inspecting the response. A `401` means the token failed validation.

## MCP client configuration for OAuth

How you configure your MCP client depends on whether it understands the
[MCP authorization flow](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization).

### OAuth-aware clients

An OAuth-aware MCP client (one that implements the MCP authorization spec) can
discover the authorization server automatically via the protected-resource metadata
document (see [Discovery endpoint](#discovery-endpoint) above). The client config is
minimal — no token or header injection needed:

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d citation=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d -->
<!-- install-case: docs-auth-oauth-13 mode=non-executable reason=deployment-or-client-interaction -->
```json
{
  "mcpServers": {
    "unifi-fabric": {
      "type": "http",
      "url": "https://mcp.example.com/mcp"
    }
  }
}
```

The client fetches `/.well-known/oauth-protected-resource/mcp`, discovers the
authorization server, performs the OAuth flow, and injects the resulting token
automatically. For `sse` transport, point at `/sse` instead.

### Non-OAuth-aware clients (manual token injection)

Most MCP clients today are not OAuth-aware. The operator must obtain a token out-of-band
(e.g. with the `curl` flow in Step 2 above) and inject it via `headers`. Note that
OAuth tokens are **short-lived** — the client cannot refresh them automatically; the
operator must rotate the injected token before it expires.

**`streamable-http` transport:**

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d citation=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d -->
<!-- install-case: docs-auth-oauth-14 mode=non-executable reason=deployment-or-client-interaction -->
```json
{
  "mcpServers": {
    "unifi-fabric": {
      "type": "http",
      "url": "https://mcp.example.com/mcp",
      "headers": { "Authorization": "Bearer <your-access-token>" }
    }
  }
}
```

**`sse` transport:**

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d citation=file:src/unifi_fabric/transport_security.py@sha256:1a78077a9b897c9e347f6b750e1c51c25d3cc1104bbb0cdbd19b86e36706de2d -->
<!-- install-case: docs-auth-oauth-15 mode=non-executable reason=deployment-or-client-interaction -->
```json
{
  "mcpServers": {
    "unifi-fabric": {
      "type": "sse",
      "url": "https://mcp.example.com/sse",
      "headers": { "Authorization": "Bearer <your-access-token>" }
    }
  }
}
```

Replace `<your-access-token>` with a freshly acquired token from your IdP.

## Most common misconfiguration: audience mismatch

`MCP_OAUTH_AUDIENCE` must match the `aud` claim the IdP stamps into its access
tokens. For RFC 8707 Resource Indicators (MCP 2025-11-25), set `MCP_OAUTH_AUDIENCE` to the
resource URI (e.g. `https://mcp.example.com/mcp`), or pass a comma-separated list (e.g.
`https://mcp.example.com/mcp,unifi-fabric-mcp`) during migration. The `aud` claim may be a
**string** or a **JSON array**:

- When `aud` is a **JSON array**: at least one configured audience in `MCP_OAUTH_AUDIENCE`
  must appear in the array (membership check).
- When `aud` is a **plain string**: it must equal one of the configured audiences in
  `MCP_OAUTH_AUDIENCE` byte-for-byte (not substring matching).

This is the single most frequent cause of "everything is configured but every request
returns 401".

Identity providers vary in how the audience is set:

- Some default the `aud` to the client ID, the token endpoint, or the IdP's own URL.
- Many require you to attach an explicit *audience* / *resource* / *API identifier*
  (often via a scope, an "audience mapper", or a resource-indicator parameter) for the
  token's `aud` to contain your API's identifier.

If valid-looking tokens are rejected, decode the token (e.g. paste the JWT into a local
decoder) and confirm `MCP_OAUTH_AUDIENCE` appears in its `aud` claim. Then confirm `iss`
equals `MCP_OAUTH_ISSUER` and that the required scopes are present in the `scope` claim.

## Troubleshooting 401s

The server returns a `401` with a `WWW-Authenticate: Bearer` header. The response body's
`error_description` and the header name the claim in two cases: a token whose `exp`, `nbf`
or `iat` is not a finite number (`claim 'exp' must be a finite NumericDate ...`) is rejected
before its signature is checked, so this happens for an unsigned or wrongly signed token
too (the check only rejects, it never admits a token); and a correctly signed token that
fails a time-claim check (for example `claim 'exp' is required`). Every other rejection is
a generic `invalid_token`. The server log carries more: issuer, audience, scope and expiry
rejections are logged at the default level, and `UNIFI_LOG_LEVEL=DEBUG` adds signature and
token-format failures.

| Diagnostic category | Likely cause | Fix |
|---|---|---|
| Every request 401 with a valid-looking token | `MCP_OAUTH_AUDIENCE` not found in token `aud` | Configure the IdP to issue the correct audience; align `MCP_OAUTH_AUDIENCE`. |
| Issuer mismatch | Token `iss` ≠ `MCP_OAUTH_ISSUER` | Use the exact issuer string the IdP advertises (watch for trailing slashes / realm paths). |
| HTTP 403 `insufficient_scope` | Token lacks a scope in `MCP_OAUTH_REQUIRED_SCOPES` (admission) or `MCP_OAUTH_WRITE_SCOPE` (write step-up) | Follow the `WWW-Authenticate` `scope` and `resource_metadata` parameters to request a token with the required scope(s), or relax the requirement. |
| Token expired | Clock skew or stale token | Refresh the token; ensure server and IdP clocks are in sync. |
| `claim 'exp' is required` | The IdP issued a token with no expiry | Configure the IdP to set an access-token lifetime; a token without `exp` is never accepted. |
| `claim 'nbf'` / `claim 'iat'` is in the future | The IdP's clock or this server's clock is more than 60 s off | Sync both clocks (NTP). |
| JWKS endpoint unreachable | `MCP_OAUTH_JWKS_URI` is wrong or outbound egress to the IdP is blocked | Verify the URI and network path from the server to the IdP. |
| Requests hang while others authenticate | The IdP accepted a JWKS download and has not answered; a key download has no time limit, so a request that needs fresh keys waits for one | Fix the IdP or the network path; no restart is needed. A later request starts a new download (at most one every 30 s, and at most four open at once), and when one answers, every waiting request continues. |
| `kid` not found after IdP key rotation | IdP rotated signing keys; cached JWKS is stale | No restart is needed: a token with a `kid` the server does not know makes it fetch the JWKS again, at most once every 30 seconds, so a request in the first 30 seconds after the previous fetch can still be rejected. Retry after 30 seconds; if it keeps failing, check that the IdP publishes the new key at `MCP_OAUTH_JWKS_URI`. |
| Algorithm mismatch | Token `alg` ≠ `MCP_OAUTH_ALGORITHM` (default `RS256`) | Set `MCP_OAUTH_ALGORITHM` to match the algorithm your IdP uses for signing. |
| Server refuses to start | A required descriptor field is unset | Provide issuer + JWKS URI + audience + base URL. |
| Startup error on `stdio` | Auth is HTTP-only — `stdio` + any auth mode fails closed at startup | Set `FASTMCP_TRANSPORT=streamable-http` or `sse`. |

## Browser clients, CORS, and RFC 9728 discovery

Browser-based MCP clients perform two cross-origin phases:

1. **Protected-resource discovery (`/.well-known/oauth-protected-resource/*`).** `GET`, `HEAD`, and `OPTIONS` requests to `/.well-known/oauth-protected-resource` and its subpaths are exempted from the `Origin` guard and bypass the MCP CORS middleware so the SDK's `Access-Control-Allow-Origin: *` discovery handler answers from any browser origin without duplicate CORS headers.
2. **MCP requests (`/mcp`).** Add each browser client's origin to `MCP_ALLOWED_ORIGINS` (loopback origins and the origin of `MCP_OAUTH_BASE_URL` are allowed automatically). Allowed origins pass `OPTIONS` preflight before authentication and receive `Access-Control-Expose-Headers: Mcp-Session-Id, WWW-Authenticate` so browser code can read both the session ID and `401` OAuth challenges.

## What this server is *not*

This is a resource server, not an identity provider. It does not:

- issue, refresh, or revoke tokens,
- render login or consent UI,
- implement OAuth dynamic client registration,
- manage client redirect URIs.

Operate those concerns in your OIDC provider; point this server at it via the env vars
above.
