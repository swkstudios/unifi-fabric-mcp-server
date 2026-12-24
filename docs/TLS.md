# In-server TLS (HTTPS)

The server can terminate TLS itself when run over an HTTP transport
(`streamable-http` or `sse`). This is selected with the `MCP_TLS_*` environment
variables and is independent of the auth selector (`MCP_AUTH_MODE`).

TLS applies to HTTP transports only. With `FASTMCP_TRANSPORT=stdio`, setting any
`MCP_TLS_MODE` other than `none` is a configuration error and the server refuses
to start (fail-closed) — stdio has no socket to wrap.

> **Production PKI is out of scope for this repository.** The instructions below
> generate a throwaway self-signed certificate for **local development and
> testing only**. For any real deployment, obtain certificates from your own CA
> or ACME provider and mount them into the runtime; never commit key material to
> the repo.

## Modes

`MCP_TLS_MODE` selects the TLS posture:

| Mode     | Server cert | Client cert (mTLS) | Typical use                          |
| -------- | ----------- | ------------------ | ------------------------------------ |
| `none`   | no          | no                 | default; terminate TLS at a proxy    |
| `https`  | yes         | no                 | in-server HTTPS, server-auth only    |
| `mtls`   | yes         | yes (verified)     | mutual TLS — client cert required at handshake |

## Environment variables

| Variable                         | Required when                           | Purpose                                                                           |
| -------------------------------- | --------------------------------------- | --------------------------------------------------------------------------------- |
| `MCP_TLS_MODE`                   | always (to enable)                      | `none` \| `https` \| `mtls`                                                       |
| `MCP_TLS_CERTFILE`               | `https`, `mtls`                         | Path to the server certificate (PEM).                                             |
| `MCP_TLS_KEYFILE`                | `https`, `mtls`                         | Path to the server private key (PEM).                                             |
| `MCP_TLS_KEY_PASSWORD`           | optional                                | Password for an encrypted private key.                                            |
| `MCP_TLS_MIN_VERSION`            | optional (`https`, `mtls`)              | Minimum TLS version: `1.2` (default) or `1.3`. Rejected when `MCP_TLS_MODE=none`. |
| `MCP_TLS_CA_CERTS`               | `mtls`                                  | Client CA bundle used to verify client certificates.                              |
| `MCP_TLS_CERT_REQS`              | optional (`mtls` only)                  | `none` \| `optional` \| `required` client-cert checking (`none` rejected).        |
| `MCP_TLS_CRL_FILE`               | optional (`mtls` only)                  | Path to a PEM-encoded CRL for leaf revocation checking (`VERIFY_CRL_CHECK_LEAF`). |
| `MCP_TLS_ALLOWED_CNS`            | optional (`mtls` only)                  | Comma-separated allowlist of exact client certificate Subject Common Names.       |
| `MCP_TLS_ALLOWED_SANS`           | optional (`mtls` only)                  | Comma-separated typed SAN allowlist (`DNS:`, `URI:`, `IP:`, `email:`).            |
| `MCP_TLS_ALLOWED_FINGERPRINTS`   | optional (`mtls` only)                  | Comma-separated SHA-256 cert fingerprints (hex or base64url `x5t#S256`).          |
| `MCP_OAUTH_REQUIRE_MTLS_BINDING` | optional (`oauth` + `mtls`)             | `true` requires RFC 8705 `cnf.x5t#S256` certificate-bound OAuth access tokens.    |
| `MCP_HEALTH_PORT`                | optional (HTTP + `MCP_HEALTH_ROUTE=on`) | Loopback-only (`127.0.0.1`) plain HTTP port serving only `GET /health`.           |

### `MCP_TLS_CERT_REQS` (mTLS only)

`MCP_TLS_CERT_REQS` controls how strictly client certificates are verified and
only applies to `mtls`:

- `required` (the default under `mtls`) — every client must present a valid
  certificate that chains to `MCP_TLS_CA_CERTS`.
- `optional` — a client certificate is verified if presented, but not demanded.
- `none` — **rejected under `mtls`.** mTLS exists to verify client certificates,
  so disabling the check while advertising mTLS is a fail-closed error; the
  server refuses to start. Use `MCP_TLS_MODE=https` if you do not want client
  certificates at all.

Under `MCP_TLS_MODE=https` the server never requests a client certificate (the
effective level is `CERT_NONE`); the selector is ignored.

### Protocol hardening (TLS 1.2+ floor and renegotiation)

When `MCP_TLS_MODE` is `https` or `mtls`, the server builds a hardened
`ssl.SSLContext` instead of using default protocol settings:

- **Minimum TLS version (`MCP_TLS_MIN_VERSION`):** defaults to TLS 1.2 (`1.2`),
  rejecting TLS 1.0 and TLS 1.1. Set `MCP_TLS_MIN_VERSION=1.3` to require TLS 1.3
  only. Setting `MCP_TLS_MIN_VERSION` when `MCP_TLS_MODE=none` is rejected at
  startup.
- **No renegotiation or compression:** sets `ssl.OP_NO_RENEGOTIATION` and
  `ssl.OP_NO_COMPRESSION`.
- **Cipher suites:** restricts TLS 1.2 ciphers to forward-secret AEAD suites
  (`ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:!aNULL:!eNULL:!MD5:!DSS:!RC4:!3DES`).

### Docker UID `10001` (`mcp:mcp`) key file permissions

The container image runs as non-root user `mcp` (UID `10001`, GID `10001`). A
private key created on the host with mode `0600` owned by root or another user
cannot be opened by the server process.

Before starting the container, grant read access to UID `10001` while keeping
the key private:

<!-- doc-provenance: source=file:src/unifi_fabric/tls.py@sha256:8718b9cebd03fde4fb2dae79bf4b84f811ae84af000f19248437c6af9c6f0a26 citation=file:src/unifi_fabric/tls.py@sha256:8718b9cebd03fde4fb2dae79bf4b84f811ae84af000f19248437c6af9c6f0a26 -->
<!-- install-case: docs-tls-uid-10001 mode=non-executable reason=deployment-or-client-interaction -->
```sh
sudo chown 10001:10001 /path/to/certs/server-key.pem
sudo chmod 0400 /path/to/certs/server-key.pem
```

If another local process must share read access, set group `10001` with mode
`0440` (or `0640`). Certificate files (`MCP_TLS_CERTFILE`), CA bundles
(`MCP_TLS_CA_CERTS`), and CRL files (`MCP_TLS_CRL_FILE`) contain public data and
may use mode `0444` or `0644`. If any configured TLS file is missing, is a
directory, or is unreadable by UID `10001`, the server exits cleanly with status
`1` and an actionable error naming the variable and permission fix (no raw
`PermissionError` traceback and no key password logged).

## Generate a self-signed cert/key for dev/testing

A single self-signed certificate (no separate CA) is enough to exercise
`https` locally. Generate one valid for `localhost` / `127.0.0.1`:

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:242ab6c2b480b8ef5c8eb4618dc95a00a3f4e7123a4b26bc34c2004be5a06427 citation=file:src/unifi_fabric/transport_security.py@sha256:242ab6c2b480b8ef5c8eb4618dc95a00a3f4e7123a4b26bc34c2004be5a06427 -->
<!-- install-case: docs-tls-1 mode=non-executable reason=deployment-or-client-interaction -->
```sh
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout dev-key.pem -out dev-cert.pem \
  -days 7 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign,digitalSignature"
```

This writes an unencrypted `dev-key.pem` and a matching `dev-cert.pem`. Keep
both out of version control (they are dev throwaways).

> **Python 3.13+:** Python 3.13 enforces CA key-usage extensions when a certificate
> is used as a trust anchor. The `basicConstraints` and `keyUsage` extensions above are
> required — without them, Python 3.13 fails with
> `CA cert does not include key usage extension (_ssl.c:1029)`. Earlier Python versions
> accept certs without these extensions.

## Run with in-server HTTPS

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:242ab6c2b480b8ef5c8eb4618dc95a00a3f4e7123a4b26bc34c2004be5a06427 citation=file:src/unifi_fabric/transport_security.py@sha256:242ab6c2b480b8ef5c8eb4618dc95a00a3f4e7123a4b26bc34c2004be5a06427 -->
<!-- install-case: docs-tls-2 mode=non-executable reason=deployment-or-client-interaction -->
```sh
export FASTMCP_TRANSPORT=streamable-http
export FASTMCP_HOST=127.0.0.1
export FASTMCP_PORT=3000
export MCP_TLS_MODE=https
export MCP_TLS_CERTFILE="$PWD/dev-cert.pem"
export MCP_TLS_KEYFILE="$PWD/dev-key.pem"
export UNIFI_API_KEY=...        # your Site Manager API key

unifi-fabric-mcp
```

The server now listens for HTTPS on the configured host/port. Because the
certificate is self-signed, clients must trust it explicitly — point the client
at the certificate (or its issuing CA) rather than disabling verification:

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:242ab6c2b480b8ef5c8eb4618dc95a00a3f4e7123a4b26bc34c2004be5a06427 citation=file:src/unifi_fabric/transport_security.py@sha256:242ab6c2b480b8ef5c8eb4618dc95a00a3f4e7123a4b26bc34c2004be5a06427 -->
<!-- install-case: docs-tls-3 mode=non-executable reason=deployment-or-client-interaction -->
```sh
# Smoke-test the TLS handshake against the MCP endpoint.
# Wait for the handshake and response to complete. A sessionless GET returns HTTP 400
# in stateful mode or 405 in stateless mode; either confirms TLS negotiation.
curl --cacert dev-cert.pem \
  -H "Accept: application/json, text/event-stream" \
  -s -o /dev/null -w "%{http_code}\n" \
  https://127.0.0.1:3000/mcp
```

The automated proof of this path lives in `tests/test_tls_socket.py`: it stands
up the server over a real ephemeral socket with an in-memory CA, confirms a
client trusting the right CA completes the handshake and a live MCP request,
and confirms a client trusting the wrong CA is rejected.

## Container HEALTHCHECK requirement when HTTPS is enabled

> **Important — read this before enabling in-server HTTPS in a container.**

The published image's default `HEALTHCHECK` is a bare TCP-connect probe, which
keeps working under TLS because it only opens a socket. **However, if you
override the healthcheck with an application-level (HTTP) probe, that probe must
match the actual listener** — both the scheme **and** the port:

- Use `https://` (not `http://`) once `MCP_TLS_MODE=https` is set. An `http://`
  probe against a TLS port fails the handshake and the container is marked
  unhealthy even though the server is fine.
- Target the **bound** port (`FASTMCP_PORT`), not a stale hard-coded one. A
  scheme/port-mismatched healthcheck was a real defect caught in review; do not
  reintroduce it.
- The self-signed dev certificate will not validate against system trust, so an
  HTTP-level probe must point at the cert/CA (e.g. `curl --cacert ...`) or the
  probe itself will fail closed.

Example override (adjust the port to your `FASTMCP_PORT`). A sessionless GET to
`/mcp` does not demonstrate a successful MCP operation (it answers 400 or 405, see
above). Use a TLS handshake probe to verify certificate trust and listener availability
without depending on MCP session state. In non-dev deployments replace `'127.0.0.1'` with the DNS name your cert was issued for (e.g. `'mcp.example.com'`):

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:242ab6c2b480b8ef5c8eb4618dc95a00a3f4e7123a4b26bc34c2004be5a06427 citation=file:src/unifi_fabric/transport_security.py@sha256:242ab6c2b480b8ef5c8eb4618dc95a00a3f4e7123a4b26bc34c2004be5a06427 -->
<!-- install-case: docs-tls-4 mode=non-executable reason=deployment-or-client-interaction -->
```dockerfile
HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
  CMD python3 -c "\
import ssl, socket; \
ctx = ssl.create_default_context(cafile='/certs/cert.pem'); \
s = ctx.wrap_socket(socket.create_connection(('127.0.0.1', 3000)), \
    server_hostname='127.0.0.1'); \
s.close()" || exit 1
```

This confirms the TLS handshake succeeds (correct certificate, server is up)
without making an HTTP request.

[Docker controls the healthcheck runtime](https://docs.docker.com/reference/dockerfile/#healthcheck);
the probe itself adds no socket deadline.

The default `Dockerfile` is intentionally left on the TCP probe and is not
changed by enabling these variables — switching the healthcheck is the operator's
responsibility when they front the server with in-server HTTPS.

## Mutual TLS (mTLS): require a client certificate

`MCP_TLS_MODE=mtls` builds on `https` and additionally **requires every client to
present a certificate that chains to a CA bundle you control** (`MCP_TLS_CA_CERTS`).
The TLS handshake is rejected for any client that presents no certificate or a
certificate signed by an untrusted CA. By default the client-cert check is
`required` (see [`MCP_TLS_CERT_REQS`](#mcp_tls_cert_reqs-mtls-only) above);
`MCP_TLS_CERT_REQS=none` is rejected fail-closed under `mtls`.

> **Never rely on CA-only checks under a shared internal CA.** Verifying only
> that a client certificate chains to `MCP_TLS_CA_CERTS` admits *every* leaf
> certificate signed by that CA. Always configure at least one peer identity
> allowlist (`MCP_TLS_ALLOWED_CNS`, `MCP_TLS_ALLOWED_SANS`, or
> `MCP_TLS_ALLOWED_FINGERPRINTS`) in production. When `MCP_TLS_MODE=mtls` starts
> without an identity allowlist, the server prints a startup warning. Combine
> `mtls` with `MCP_AUTH_MODE=oauth` and RFC 8705 certificate binding
> (`MCP_OAUTH_REQUIRE_MTLS_BINDING=true`) when you also need per-user scopes and
> token expiry (see [`docs/AUTH-TLS.md`](AUTH-TLS.md#auth--tls-deployment-matrix)).

### Client certificate identity enforcement

After OpenSSL verifies the client certificate chain against `MCP_TLS_CA_CERTS`
(and optional `MCP_TLS_CRL_FILE`), the server extracts the peer certificate's
Subject Common Names, Subject Alternative Names, and SHA-256 thumbprint and
enforces any configured allowlists fail-closed:

- `MCP_TLS_ALLOWED_CNS` — comma-separated exact Subject Common Names (for
  example `MCP_TLS_ALLOWED_CNS=gateway-a,gateway-b`).
- `MCP_TLS_ALLOWED_SANS` — comma-separated typed SAN entries using explicit
  prefixes: `DNS:<host>`, `URI:<uri>` (including SPIFFE IDs such as
  `URI:spiffe://example.org/ns/default/sa/gateway`), `IP:<addr>` (canonicalized),
  or `email:<addr>`.
- `MCP_TLS_ALLOWED_FINGERPRINTS` — comma-separated SHA-256 fingerprints of the
  DER certificate in 64-character hex (optional `sha256:` prefix and/or `:`
  separators) or 43-character unpadded base64url RFC 8705 `x5t#S256` form,
  compared in constant time.

When more than one allowlist variable is set, a certificate is admitted if it
matches **any** configured entry (OR semantics). A certificate signed by the
trusted CA that does not match any configured allowlist entry — or a request
missing a verified client certificate when any allowlist is set or
`MCP_TLS_CERT_REQS=required` — is rejected with HTTP `403`
(`{"error": "mtls_identity_rejected", ...}`), logged as a warning, and recorded
in the audit stream when audit logging is enabled.

When audit logging is active, requests over mTLS attach `auth_mode`,
`mtls_subject` (the certificate Subject DN), and `mtls_fingerprint` (the
base64url `x5t#S256` thumbprint) to `audit`, `call`, and `error` records. Raw
certificates and private keys are never logged.

### Certificate revocation (`MCP_TLS_CRL_FILE`)

Set `MCP_TLS_CRL_FILE` (only valid with `MCP_TLS_MODE=mtls`) to a PEM-encoded
Certificate Revocation List signed by the client CA. The server loads the CRL
into the verification store and enables `ssl.VERIFY_CRL_CHECK_LEAF`, rejecting
revoked leaf certificates during the TLS handshake while unrevoked sibling
certificates continue to succeed.

### Zero-downtime hot reload (`SIGHUP`)

The server registers a POSIX `SIGHUP` handler on the running event loop when
`MCP_TLS_MODE` is `https` or `mtls`. After atomically replacing certificate,
key, CA bundle, or CRL files on disk, send `SIGHUP` to reload them without
restarting the process or dropping active connections:

<!-- doc-provenance: source=file:src/unifi_fabric/tls.py@sha256:8718b9cebd03fde4fb2dae79bf4b84f811ae84af000f19248437c6af9c6f0a26 citation=file:src/unifi_fabric/tls.py@sha256:8718b9cebd03fde4fb2dae79bf4b84f811ae84af000f19248437c6af9c6f0a26 -->
<!-- install-case: docs-tls-sighup mode=non-executable reason=deployment-or-client-interaction -->
```sh
kill -HUP <pid>
# or in Docker:
docker kill --signal=HUP <container>
```

The new `SSLContext` takes effect on the next TLS handshake (including
connections to IP literals without an SNI hostname). If any file is missing,
unreadable, or invalid during reload, the server logs a warning and keeps the
previous `SSLContext` active.

### RFC 8705 certificate-bound OAuth tokens

When `MCP_AUTH_MODE=oauth` is combined with `MCP_TLS_MODE=mtls`, the JWT
verifier inspects the RFC 8705 confirmation claim (`cnf.x5t#S256`):

- If a verified access token contains `cnf.x5t#S256`, the server compares it in
  constant time against the presented client certificate's SHA-256 thumbprint
  (`base64url(sha256(cert_der))`, unpadded). A mismatch — or presenting a
  certificate-bound token without a verified client certificate — fails with
  HTTP `401 invalid_token`.
- By default, tokens without a `cnf` claim remain accepted. Set
  `MCP_OAUTH_REQUIRE_MTLS_BINDING=true` (valid only with `MCP_AUTH_MODE=oauth`
  and `MCP_TLS_MODE=mtls`) to fail closed and reject any token that omits
  `cnf.x5t#S256`.

## Generate a CA + server cert + client cert for dev/testing

Production PKI is out of scope (see the warning at the top of this doc). The
commands below mint a throwaway local CA and issue a server cert (for
`localhost` / `127.0.0.1`) and a client cert from it — enough to exercise `mtls`
locally. Nothing here is committed; keep every `*.pem`, `*.csr`, and `*.srl`
file out of version control.

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:242ab6c2b480b8ef5c8eb4618dc95a00a3f4e7123a4b26bc34c2004be5a06427 citation=file:src/unifi_fabric/transport_security.py@sha256:242ab6c2b480b8ef5c8eb4618dc95a00a3f4e7123a4b26bc34c2004be5a06427 -->
<!-- install-case: docs-tls-5 mode=non-executable reason=deployment-or-client-interaction -->
```bash
# These commands use <(...) process substitution, supported by bash and zsh.
# POSIX sh/dash do not support it. Run the examples in bash or zsh.

# 1. A throwaway local CA (root key + self-signed cert).
#    The basicConstraints and keyUsage extensions are required for Python 3.13+,
#    which enforces these when the cert is used as a trust anchor.
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout ca-key.pem -out ca-cert.pem \
  -days 7 -subj "/CN=Dev Local CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

# 2. Server key + CSR, signed by the CA. SAN must cover the address clients use.
openssl req -newkey rsa:2048 -nodes \
  -keyout server-key.pem -out server.csr \
  -subj "/CN=localhost"
openssl x509 -req -in server.csr -CA ca-cert.pem -CAkey ca-key.pem -CAcreateserial \
  -out server-cert.pem -days 7 \
  -extfile <(printf "subjectAltName=DNS:localhost,IP:127.0.0.1")

# 3. Client key + CSR, signed by the SAME CA. The subject is cosmetic — mTLS here
#    is transport admission, not application identity.
openssl req -newkey rsa:2048 -nodes \
  -keyout client-key.pem -out client.csr \
  -subj "/CN=dev-mtls-client"
openssl x509 -req -in client.csr -CA ca-cert.pem -CAkey ca-key.pem -CAcreateserial \
  -out client-cert.pem -days 7
```

`ca-cert.pem` is the bundle the **server** uses to verify client certificates
(`MCP_TLS_CA_CERTS`); it is also what the **client** trusts to verify the server
cert. In a real deployment the server cert and the client-signing CA are often
different CAs — split them as needed.

## Run with in-server mTLS

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:242ab6c2b480b8ef5c8eb4618dc95a00a3f4e7123a4b26bc34c2004be5a06427 citation=file:src/unifi_fabric/transport_security.py@sha256:242ab6c2b480b8ef5c8eb4618dc95a00a3f4e7123a4b26bc34c2004be5a06427 -->
<!-- install-case: docs-tls-6 mode=non-executable reason=deployment-or-client-interaction -->
```sh
export FASTMCP_TRANSPORT=streamable-http
export FASTMCP_HOST=127.0.0.1
export FASTMCP_PORT=3000
export MCP_TLS_MODE=mtls
export MCP_TLS_CERTFILE="$PWD/server-cert.pem"
export MCP_TLS_KEYFILE="$PWD/server-key.pem"
export MCP_TLS_CA_CERTS="$PWD/ca-cert.pem"   # CA that signed the client cert(s)
export UNIFI_API_KEY=...        # your Site Manager API key

unifi-fabric-mcp
```

The server now demands a client certificate during the TLS handshake. A client
must present its cert/key **and** trust the server CA:

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:242ab6c2b480b8ef5c8eb4618dc95a00a3f4e7123a4b26bc34c2004be5a06427 citation=file:src/unifi_fabric/transport_security.py@sha256:242ab6c2b480b8ef5c8eb4618dc95a00a3f4e7123a4b26bc34c2004be5a06427 -->
<!-- install-case: docs-tls-7 mode=non-executable reason=deployment-or-client-interaction -->
```sh
# Succeeds: presents a client cert that chains to MCP_TLS_CA_CERTS.
# Wait for the handshake and response to complete. A sessionless GET returns HTTP 400
# in stateful mode or 405 in stateless mode; either confirms TLS negotiation.
curl --cacert ca-cert.pem \
  --cert client-cert.pem --key client-key.pem \
  -H "Accept: application/json, text/event-stream" \
  -s -o /dev/null -w "%{http_code}\n" \
  https://127.0.0.1:3000/mcp

# Rejected at the handshake: no client certificate presented.
curl --cacert ca-cert.pem \
  -H "Accept: application/json, text/event-stream" \
  https://127.0.0.1:3000/mcp
```

A certificate signed by any other (untrusted) CA is rejected the same way.

The automated proof of this path lives in `tests/test_mtls_socket.py`: it stands
the server up over a real ephemeral socket with an in-memory CA, then asserts
that a **valid** client cert completes the handshake and a live MCP `initialize`,
while a request with **no** client cert and a request with a **foreign-CA** client
cert are both rejected (the two reject cases are the security-load-bearing checks
and run in CI by default — no runtime skip).

## Container HEALTHCHECK requirement under mTLS

The published image's default `HEALTHCHECK` is a bare TCP-connect probe. It keeps
working under `mtls` because it only opens a socket and **never starts the TLS
handshake**, so `CERT_REQUIRED` is never triggered — no client cert is needed.

**If you override the healthcheck with an application-level probe, that probe
must itself present a client certificate**, or the server will reject it and the
container will be marked unhealthy while the server is fine. A sessionless GET to
`/mcp` does not demonstrate a successful MCP operation (it answers 400 or 405), so
use a TLS handshake probe that presents the client cert without issuing any HTTP
request. The handshake probe must present a trusted client certificate. In non-dev deployments replace `'127.0.0.1'` with the DNS name your server cert was issued for (e.g. `'mcp.example.com'`):

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:242ab6c2b480b8ef5c8eb4618dc95a00a3f4e7123a4b26bc34c2004be5a06427 citation=file:src/unifi_fabric/transport_security.py@sha256:242ab6c2b480b8ef5c8eb4618dc95a00a3f4e7123a4b26bc34c2004be5a06427 -->
<!-- install-case: docs-tls-8 mode=non-executable reason=deployment-or-client-interaction -->
```dockerfile
HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
  CMD python3 -c "\
import ssl, socket; \
ctx = ssl.create_default_context(cafile='/certs/ca-cert.pem'); \
ctx.load_cert_chain('/certs/client-cert.pem', '/certs/client-key.pem'); \
s = ctx.wrap_socket(socket.create_connection(('127.0.0.1', 3000)), \
    server_hostname='127.0.0.1'); \
s.close()" || exit 1
```

This confirms the mTLS handshake succeeds (server cert trusted, client cert
accepted) without making an HTTP request.

[Docker controls the healthcheck runtime](https://docs.docker.com/reference/dockerfile/#healthcheck);
the probe itself adds no socket deadline.

**Dedicated loopback health port (`MCP_HEALTH_PORT`).** If you want an HTTP
`GET /health` liveness probe (checking lifespan state and audit sink writability)
without giving the container healthcheck a client certificate, set both
`MCP_HEALTH_ROUTE=on` and `MCP_HEALTH_PORT=8081` (any unused port `1..65535`).
The server starts a minimal secondary plain-HTTP listener bound strictly to
`127.0.0.1:<MCP_HEALTH_PORT>` that serves **only** `GET /health`, while the main
listener keeps `MCP_TLS_CERT_REQS=required` and full peer identity enforcement:

<!-- doc-provenance: source=file:src/unifi_fabric/health.py@sha256:4a25fc6b44829eac63cb03d0aa15dabd5000f499019f781e38d0a019deeee0ba citation=file:src/unifi_fabric/health.py@sha256:4a25fc6b44829eac63cb03d0aa15dabd5000f499019f781e38d0a019deeee0ba -->
<!-- install-case: docs-tls-health-port mode=non-executable reason=deployment-or-client-interaction -->
```dockerfile
HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8081/health')" || exit 1
```

As with HTTPS, the default `Dockerfile` is left on the TCP probe and is not
changed by enabling `mtls`. Either keep the TCP probe, enable `MCP_HEALTH_PORT`
on loopback, or use an mTLS handshake probe as above — switching the healthcheck
is the operator's responsibility.

## MCP client configuration when TLS is enabled

### HTTPS (`MCP_TLS_MODE=https`)

Once in-server HTTPS is active, the client URL must change from `http://` to `https://`. No `Authorization` header is required when `MCP_AUTH_MODE=none` (the server enforces no application-layer auth; network-level access control is assumed):

`streamable-http` transport:

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:242ab6c2b480b8ef5c8eb4618dc95a00a3f4e7123a4b26bc34c2004be5a06427 citation=file:src/unifi_fabric/transport_security.py@sha256:242ab6c2b480b8ef5c8eb4618dc95a00a3f4e7123a4b26bc34c2004be5a06427 -->
<!-- install-case: docs-tls-9 mode=non-executable reason=deployment-or-client-interaction -->
```json
{
  "mcpServers": {
    "unifi-fabric": {
      "type": "http",
      "url": "https://localhost:3000/mcp"
    }
  }
}
```

`sse` transport (`FASTMCP_TRANSPORT=sse`):

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:242ab6c2b480b8ef5c8eb4618dc95a00a3f4e7123a4b26bc34c2004be5a06427 citation=file:src/unifi_fabric/transport_security.py@sha256:242ab6c2b480b8ef5c8eb4618dc95a00a3f4e7123a4b26bc34c2004be5a06427 -->
<!-- install-case: docs-tls-10 mode=non-executable reason=deployment-or-client-interaction -->
```json
{
  "mcpServers": {
    "unifi-fabric": {
      "type": "sse",
      "url": "https://localhost:3000/sse"
    }
  }
}
```

When adding bearer auth on top (`MCP_AUTH_MODE=bearer`), include `"headers": { "Authorization": "Bearer <token>" }` in either block above.

**Certificate trust:** The client must trust the server certificate.

- **Publicly trusted CA** (e.g. Let's Encrypt, your corporate CA): no extra client-side
  steps; the certificate chains to a root the client already trusts.
- **Self-signed cert** (dev/testing only): most MCP clients have no mechanism to supply a
  custom CA bundle. The connection will fail with a certificate-verification error unless
  you either:
  - import the self-signed certificate (or its issuing CA) into the system trust store
    of the machine running the MCP client, or
  - use a TLS-terminating reverse proxy (e.g. Traefik, Caddy, nginx) that terminates TLS
    with a publicly trusted certificate and proxies plain HTTP to the server.

For any deployment where clients cannot be configured to trust a self-signed cert, use a
publicly trusted certificate or run the server behind a TLS-terminating proxy.

### mTLS (`MCP_TLS_MODE=mtls`)

mTLS requires each *client* to present a certificate during the TLS handshake. Most MCP
clients (including Claude Code, Cline, and similar tools) have no built-in mechanism to
supply a client certificate. In practice this means:

- **Direct mTLS from an MCP client is not supported** by most clients.
- **The recommended path** is a TLS-terminating reverse proxy that presents a client
  certificate on behalf of the downstream MCP clients. The proxy handles mTLS toward the
  server; MCP clients connect to the proxy over plain HTTP or standard HTTPS.

If your MCP client does support custom TLS configuration (e.g. a programmatic client), it
must supply both the client certificate/key and trust the server certificate:

<!-- doc-provenance: source=file:src/unifi_fabric/transport_security.py@sha256:242ab6c2b480b8ef5c8eb4618dc95a00a3f4e7123a4b26bc34c2004be5a06427 citation=file:src/unifi_fabric/transport_security.py@sha256:242ab6c2b480b8ef5c8eb4618dc95a00a3f4e7123a4b26bc34c2004be5a06427 -->
<!-- install-case: docs-tls-11 mode=non-executable reason=deployment-or-client-interaction -->
```bash
# curl equivalent of what a properly configured client would do
# Wait for the handshake and response to complete. A sessionless GET returns HTTP 400
# in stateful mode or 405 in stateless mode; either confirms TLS negotiation.
curl --cacert ca-cert.pem \
  --cert client-cert.pem --key client-key.pem \
  -H "Accept: application/json, text/event-stream" \
  -s -o /dev/null -w "%{http_code}\n" \
  https://localhost:3000/mcp
```

The JSON client config would point at `https://` and rely on the system trust store for
the server CA; client-cert injection is outside the MCP client config spec and must be
handled at the operating-system or proxy level.
