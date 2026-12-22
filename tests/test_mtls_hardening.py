"""Real-socket loopback tests for production-grade native mTLS hardening.

Covers:
- Same-CA allowlisted leaf passes (HTTP 200 MCP initialize) vs non-allowlisted leaf
  from the same CA rejected with HTTP 403 (mtls_identity_rejected).
- SAN allowlists (DNS, URI/SPIFFE, IP, email) and SHA-256/x5t#S256 fingerprint allowlists.
- TLS 1.2+ floor, OP_NO_RENEGOTIATION, OP_NO_COMPRESSION, and MCP_TLS_MIN_VERSION=1.3
  rejecting TLS 1.2 clients.
- CRL revocation rejecting revoked leaf at handshake while unrevoked sibling succeeds.
- SIGHUP zero-downtime hot reload swapping server cert/key and client CA/CRL, and
  retaining the previous context when reload fails.
- RFC 8705 OAuth + mTLS token binding (cnf.x5t#S256 match, mismatch, optional default,
  and MCP_OAUTH_REQUIRE_MTLS_BINDING=true).
- Audit attribution (auth_mode, mtls_subject, mtls_fingerprint) with no raw cert/key material.
- Unreadable key file producing a clean startup error (no raw PermissionError traceback).
- Optional MCP_HEALTH_PORT answering GET /health on 127.0.0.1 while the main mTLS
  listener enforces CERT_REQUIRED.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import datetime
import hashlib
import ipaddress
import json
import os
import signal
import socket
import ssl
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import httpx2
import pytest
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from joserfc import jwk, jwt

import unifi_fabric.server as srv
from unifi_fabric.audit import AuditStream, FileSink, audit_call
from unifi_fabric.config import MCPTransportSettings, Settings
from unifi_fabric.tls import (
    PeerCertIdentity,
    TLSConfigError,
    TLSContextManager,
    bind_peer_cert,
    build_ssl_context,
)

HTTP = "streamable-http"
MCP_INIT_PAYLOAD = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2024-11-05",
        "capabilities": {},
        "clientInfo": {"name": "mtls-hardening-test", "version": "0.0.1"},
    },
}
MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for key in list(os.environ):
        if key.startswith(("MCP_", "FASTMCP_")):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(srv, "_mcp_transport", None)
    yield
    monkeypatch.setattr(srv, "_mcp_transport", None)


# ---------------------------------------------------------------------------
# X.509 CA / cert / CRL builder using cryptography
# ---------------------------------------------------------------------------


class _IssuedCert:
    def __init__(
        self, cert: x509.Certificate, key: ec.EllipticCurvePrivateKey, prefix: Path
    ) -> None:
        self.cert = cert
        self.key = key
        self.cert_path = Path(f"{prefix}-cert.pem")
        self.key_path = Path(f"{prefix}-key.pem")
        self.der = cert.public_bytes(serialization.Encoding.DER)
        self.sha256_hex = hashlib.sha256(self.der).hexdigest()
        self.thumbprint_s256 = (
            base64.urlsafe_b64encode(hashlib.sha256(self.der).digest()).rstrip(b"=").decode("ascii")
        )
        self.cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        self.key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )


class _TestPKI:
    def __init__(self, tmp: Path, name: str = "Test CA") -> None:
        self.tmp = tmp
        self.tmp.mkdir(parents=True, exist_ok=True)
        now = datetime.datetime.now(datetime.UTC)
        self.ca_key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        self.ca_cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(self.ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(hours=1))
            .not_valid_after(now + datetime.timedelta(days=7))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(self.ca_key, hashes.SHA256())
        )
        self.ca_path = self.tmp / "ca.pem"
        self.ca_path.write_bytes(self.ca_cert.public_bytes(serialization.Encoding.PEM))

    def issue_server(self, filename: str = "server") -> _IssuedCert:
        now = datetime.datetime.now(datetime.UTC)
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")]))
            .issuer_name(self.ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(hours=1))
            .not_valid_after(now + datetime.timedelta(days=7))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.SubjectAlternativeName(
                    [
                        x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                        x509.DNSName("localhost"),
                    ]
                ),
                critical=False,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                critical=False,
            )
            .sign(self.ca_key, hashes.SHA256())
        )
        return _IssuedCert(cert, key, self.tmp / filename)

    def issue_client(
        self,
        cn: str,
        filename: str,
        *,
        dns: list[str] | None = None,
        uris: list[str] | None = None,
        ips: list[str] | None = None,
        emails: list[str] | None = None,
    ) -> _IssuedCert:
        now = datetime.datetime.now(datetime.UTC)
        key = ec.generate_private_key(ec.SECP256R1())
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .issuer_name(self.ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(hours=1))
            .not_valid_after(now + datetime.timedelta(days=7))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=False,
            )
        )
        san_entries: list[x509.GeneralName] = []
        for item in dns or ():
            san_entries.append(x509.DNSName(item))
        for item in uris or ():
            san_entries.append(x509.UniformResourceIdentifier(item))
        for item in ips or ():
            san_entries.append(x509.IPAddress(ipaddress.ip_address(item)))
        for item in emails or ():
            san_entries.append(x509.RFC822Name(item))
        if san_entries:
            builder = builder.add_extension(
                x509.SubjectAlternativeName(san_entries), critical=False
            )
        cert = builder.sign(self.ca_key, hashes.SHA256())
        return _IssuedCert(cert, key, self.tmp / filename)

    def write_crl(self, revoked: list[_IssuedCert], filename: str = "crl.pem") -> Path:
        now = datetime.datetime.now(datetime.UTC)
        builder = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(self.ca_cert.subject)
            .last_update(now - datetime.timedelta(hours=1))
            .next_update(now + datetime.timedelta(days=1))
        )
        for item in revoked:
            builder = builder.add_revoked_certificate(
                x509.RevokedCertificateBuilder()
                .serial_number(item.cert.serial_number)
                .revocation_date(now - datetime.timedelta(minutes=5))
                .build()
            )
        crl = builder.sign(self.ca_key, hashes.SHA256())
        path = self.tmp / filename
        path.write_bytes(crl.public_bytes(serialization.Encoding.PEM))
        return path


def _free_localhost_socket() -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen()
    return sock


def _free_localhost_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _make_settings(monkeypatch, **env: str) -> MCPTransportSettings:
    monkeypatch.setenv("FASTMCP_TRANSPORT", HTTP)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    cfg = MCPTransportSettings()
    monkeypatch.setattr(srv, "_mcp_transport", cfg)
    return cfg


def _client_ssl_context(
    ca_path: Path,
    client_cert: _IssuedCert | None = None,
    *,
    max_version: ssl.TLSVersion | None = None,
) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=str(ca_path))
    if client_cert is not None:
        ctx.load_cert_chain(str(client_cert.cert_path), str(client_cert.key_path))
    if max_version is not None:
        ctx.maximum_version = max_version
    return ctx


@contextlib.contextmanager
def _serve_fabric_mtls(cfg: MCPTransportSettings, *, auth_provider: Any = None) -> Iterator[str]:
    """Run a minimal FabricMCP app over real loopback TLS using production wiring."""
    test_mcp = srv.FabricMCP("mtls-hardening-test")
    test_mcp.auth = auth_provider

    @test_mcp.tool
    def ping_tool() -> str:
        return "pong"

    app = test_mcp.http_app(stateless_http=True, json_response=True)
    uv_cfg = srv.build_uvicorn_config(cfg)
    sock = _free_localhost_socket()
    port = sock.getsockname()[1]

    config = uvicorn.Config(app, log_level="warning", **uv_cfg)
    ready = threading.Event()
    failures: list[BaseException] = []

    class _ReadyServer(uvicorn.Server):
        @contextlib.contextmanager
        def capture_signals(self):
            yield

        async def startup(self, sockets=None):
            await super().startup(sockets=sockets)
            ready.set()

    server = _ReadyServer(config)

    def _run() -> None:
        try:
            server.run(sockets=[sock])
        except BaseException as exc:
            failures.append(exc)
        finally:
            ready.set()

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    ready.wait()
    if failures:
        thread.join()
        sock.close()
        raise RuntimeError("TLS server failed during startup") from failures[0]
    try:
        yield f"https://127.0.0.1:{port}/mcp"
    finally:
        server.should_exit = True
        thread.join()
        sock.close()


# ---------------------------------------------------------------------------
# 1. CN, SAN, and fingerprint allowlist enforcement over real loopback mTLS
# ---------------------------------------------------------------------------


@pytest.mark.tls
def test_same_ca_allowlisted_cn_succeeds_and_non_allowlisted_returns_403(monkeypatch, tmp_path):
    pki = _TestPKI(tmp_path)
    server_cert = pki.issue_server()
    allowed_client = pki.issue_client("gateway-allowed", "allowed")
    denied_client = pki.issue_client("gateway-denied", "denied")

    cfg = _make_settings(
        monkeypatch,
        MCP_TLS_MODE="mtls",
        MCP_TLS_CERTFILE=str(server_cert.cert_path),
        MCP_TLS_KEYFILE=str(server_cert.key_path),
        MCP_TLS_CA_CERTS=str(pki.ca_path),
        MCP_TLS_ALLOWED_CNS="gateway-allowed",
    )

    with _serve_fabric_mtls(cfg) as url:
        # Allowed leaf succeeds (and keep-alive second request keeps peer cert info).
        with httpx.Client(verify=_client_ssl_context(pki.ca_path, allowed_client)) as client:
            r1 = client.post(url, json=MCP_INIT_PAYLOAD, headers=MCP_HEADERS)
            assert r1.status_code == 200
            assert "result" in r1.json()
            r2 = client.post(url, json=MCP_INIT_PAYLOAD, headers=MCP_HEADERS)
            assert r2.status_code == 200

        # Non-allowlisted leaf from the SAME CA passes TLS handshake but is rejected 403.
        with httpx.Client(verify=_client_ssl_context(pki.ca_path, denied_client)) as client:
            r_denied = client.post(url, json=MCP_INIT_PAYLOAD, headers=MCP_HEADERS)
            assert r_denied.status_code == 403
            body = r_denied.json()
            assert body["error"] == "mtls_identity_rejected"


@pytest.mark.tls
@pytest.mark.parametrize(
    ("allow_san", "client_kwargs"),
    [
        ("DNS:gateway.example.test", {"dns": ["gateway.example.test"]}),
        (
            "URI:spiffe://example.org/ns/default/sa/gateway",
            {"uris": ["spiffe://example.org/ns/default/sa/gateway"]},
        ),
        ("IP:192.0.2.10", {"ips": ["192.0.2.10"]}),
        ("email:svc@example.test", {"emails": ["svc@example.test"]}),
    ],
)
def test_san_allowlist_matches_and_rejects_same_ca_sibling(
    monkeypatch, tmp_path, allow_san, client_kwargs
):
    pki = _TestPKI(tmp_path)
    server_cert = pki.issue_server()
    good = pki.issue_client("san-good", "good", **client_kwargs)
    bad = pki.issue_client("san-bad", "bad", dns=["other.example.test"])

    cfg = _make_settings(
        monkeypatch,
        MCP_TLS_MODE="mtls",
        MCP_TLS_CERTFILE=str(server_cert.cert_path),
        MCP_TLS_KEYFILE=str(server_cert.key_path),
        MCP_TLS_CA_CERTS=str(pki.ca_path),
        MCP_TLS_ALLOWED_SANS=allow_san,
    )

    with _serve_fabric_mtls(cfg) as url:
        with httpx.Client(verify=_client_ssl_context(pki.ca_path, good)) as client:
            resp = client.post(url, json=MCP_INIT_PAYLOAD, headers=MCP_HEADERS)
            assert resp.status_code == 200
        with httpx.Client(verify=_client_ssl_context(pki.ca_path, bad)) as client:
            resp = client.post(url, json=MCP_INIT_PAYLOAD, headers=MCP_HEADERS)
            assert resp.status_code == 403
            assert resp.json()["error"] == "mtls_identity_rejected"


@pytest.mark.tls
@pytest.mark.parametrize("fmt", ["hex_colon", "b64url"])
def test_fingerprint_allowlist_matches_and_rejects_same_ca_sibling(monkeypatch, tmp_path, fmt):
    pki = _TestPKI(tmp_path)
    server_cert = pki.issue_server()
    good = pki.issue_client("fp-good", "good")
    bad = pki.issue_client("fp-bad", "bad")

    if fmt == "hex_colon":
        pairs = [good.sha256_hex[i : i + 2] for i in range(0, 64, 2)]
        allow_fp = "sha256:" + ":".join(pairs).upper()
    else:
        allow_fp = good.thumbprint_s256

    cfg = _make_settings(
        monkeypatch,
        MCP_TLS_MODE="mtls",
        MCP_TLS_CERTFILE=str(server_cert.cert_path),
        MCP_TLS_KEYFILE=str(server_cert.key_path),
        MCP_TLS_CA_CERTS=str(pki.ca_path),
        MCP_TLS_ALLOWED_FINGERPRINTS=allow_fp,
    )

    with _serve_fabric_mtls(cfg) as url:
        with httpx.Client(verify=_client_ssl_context(pki.ca_path, good)) as client:
            assert client.post(url, json=MCP_INIT_PAYLOAD, headers=MCP_HEADERS).status_code == 200
        with httpx.Client(verify=_client_ssl_context(pki.ca_path, bad)) as client:
            r_bad = client.post(url, json=MCP_INIT_PAYLOAD, headers=MCP_HEADERS)
            assert r_bad.status_code == 403
            assert r_bad.json()["error"] == "mtls_identity_rejected"


# ---------------------------------------------------------------------------
# 2. TLS 1.2+ floor, OP_NO_RENEGOTIATION, OP_NO_COMPRESSION, TLS 1.3-only
# ---------------------------------------------------------------------------


@pytest.mark.tls
def test_tls_floor_options_and_min_version_13_rejects_tls12(monkeypatch, tmp_path):
    pki = _TestPKI(tmp_path)
    server_cert = pki.issue_server()
    client_cert = pki.issue_client("gateway-tls", "client")

    cfg_12 = _make_settings(
        monkeypatch,
        MCP_TLS_MODE="mtls",
        MCP_TLS_CERTFILE=str(server_cert.cert_path),
        MCP_TLS_KEYFILE=str(server_cert.key_path),
        MCP_TLS_CA_CERTS=str(pki.ca_path),
        MCP_TLS_ALLOWED_CNS="gateway-tls",
    )
    ctx_12 = build_ssl_context(cfg_12)
    assert ctx_12.minimum_version == ssl.TLSVersion.TLSv1_2
    assert ctx_12.options & ssl.OP_NO_RENEGOTIATION
    assert ctx_12.options & ssl.OP_NO_COMPRESSION

    cfg_13 = _make_settings(
        monkeypatch,
        MCP_TLS_MODE="mtls",
        MCP_TLS_CERTFILE=str(server_cert.cert_path),
        MCP_TLS_KEYFILE=str(server_cert.key_path),
        MCP_TLS_CA_CERTS=str(pki.ca_path),
        MCP_TLS_MIN_VERSION="1.3",
        MCP_TLS_ALLOWED_CNS="gateway-tls",
    )
    ctx_13 = build_ssl_context(cfg_13)
    assert ctx_13.minimum_version == ssl.TLSVersion.TLSv1_3

    with _serve_fabric_mtls(cfg_13) as url:
        # TLS 1.2 client MUST be rejected by TLS 1.3-only server.
        tls12_ctx = _client_ssl_context(
            pki.ca_path, client_cert, max_version=ssl.TLSVersion.TLSv1_2
        )
        with httpx.Client(verify=tls12_ctx) as client:
            with pytest.raises(httpx.TransportError):
                client.post(url, json=MCP_INIT_PAYLOAD, headers=MCP_HEADERS)

        # Control: TLS 1.3 client succeeds.
        with httpx.Client(verify=_client_ssl_context(pki.ca_path, client_cert)) as client:
            resp = client.post(url, json=MCP_INIT_PAYLOAD, headers=MCP_HEADERS)
            assert resp.status_code == 200


# ---------------------------------------------------------------------------
# 3. CRL revocation checking
# ---------------------------------------------------------------------------


@pytest.mark.tls
def test_crl_revocation_rejects_revoked_leaf_and_allows_sibling(monkeypatch, tmp_path):
    pki = _TestPKI(tmp_path)
    server_cert = pki.issue_server()
    good_leaf = pki.issue_client("gateway-crl", "good")
    revoked_leaf = pki.issue_client("gateway-crl", "revoked")
    crl_path = pki.write_crl([revoked_leaf])

    cfg = _make_settings(
        monkeypatch,
        MCP_TLS_MODE="mtls",
        MCP_TLS_CERTFILE=str(server_cert.cert_path),
        MCP_TLS_KEYFILE=str(server_cert.key_path),
        MCP_TLS_CA_CERTS=str(pki.ca_path),
        MCP_TLS_CRL_FILE=str(crl_path),
        MCP_TLS_ALLOWED_CNS="gateway-crl",
    )

    with _serve_fabric_mtls(cfg) as url:
        with httpx.Client(verify=_client_ssl_context(pki.ca_path, revoked_leaf)) as client:
            with pytest.raises(httpx.TransportError):
                client.post(url, json=MCP_INIT_PAYLOAD, headers=MCP_HEADERS)

        with httpx.Client(verify=_client_ssl_context(pki.ca_path, good_leaf)) as client:
            resp = client.post(url, json=MCP_INIT_PAYLOAD, headers=MCP_HEADERS)
            assert resp.status_code == 200


# ---------------------------------------------------------------------------
# 4. SIGHUP zero-downtime hot reload (server cert + client CA + invalid reload)
# ---------------------------------------------------------------------------


@pytest.mark.tls
@pytest.mark.asyncio
async def test_sighup_hot_reload_swaps_cert_and_ca_and_retains_on_error(monkeypatch, tmp_path):
    pki1 = _TestPKI(tmp_path / "pki1", name="CA One")
    pki2 = _TestPKI(tmp_path / "pki2", name="CA Two")
    s1 = pki1.issue_server()
    c1 = pki1.issue_client("gateway-rot", "c1")
    s2 = pki2.issue_server()
    c2 = pki2.issue_client("gateway-rot", "c2")

    live = tmp_path / "live"
    live.mkdir()
    live_cert = live / "server-cert.pem"
    live_key = live / "server-key.pem"
    live_ca = live / "ca.pem"
    live_cert.write_bytes(s1.cert_path.read_bytes())
    live_key.write_bytes(s1.key_path.read_bytes())
    live_ca.write_bytes(pki1.ca_path.read_bytes())

    cfg = _make_settings(
        monkeypatch,
        MCP_TLS_MODE="mtls",
        MCP_TLS_CERTFILE=str(live_cert),
        MCP_TLS_KEYFILE=str(live_key),
        MCP_TLS_CA_CERTS=str(live_ca),
        MCP_TLS_ALLOWED_CNS="gateway-rot",
    )

    test_mcp = srv.FabricMCP("mtls-sighup-test")

    @test_mcp.tool
    def ping_tool() -> str:
        return "pong"

    app = test_mcp.http_app(stateless_http=True, json_response=True)
    uv_cfg = srv.build_uvicorn_config(cfg)
    manager = uv_cfg["ssl_context_factory"].__self__
    assert isinstance(manager, TLSContextManager)

    sock = _free_localhost_socket()
    port = sock.getsockname()[1]
    url = f"https://127.0.0.1:{port}/mcp"

    started = asyncio.Event()

    class _AsyncServer(uvicorn.Server):
        @contextlib.contextmanager
        def capture_signals(self):
            yield

        async def startup(self, sockets=None):
            await super().startup(sockets=sockets)
            started.set()

    server = _AsyncServer(uvicorn.Config(app, log_level="warning", **uv_cfg))
    loop = asyncio.get_running_loop()
    assert manager.install_sighup_handler(loop)
    task = asyncio.create_task(server.serve(sockets=[sock]))
    await started.wait()

    try:
        # Phase 1: CA1 works.
        async with httpx.AsyncClient(verify=_client_ssl_context(pki1.ca_path, c1)) as client:
            r1 = await client.post(url, json=MCP_INIT_PAYLOAD, headers=MCP_HEADERS)
            assert r1.status_code == 200

        # Atomically replace server cert, server key, and client CA with PKI2.
        for dst, src in (
            (live_cert, s2.cert_path),
            (live_key, s2.key_path),
            (live_ca, pki2.ca_path),
        ):
            tmp_file = dst.with_suffix(".tmp")
            tmp_file.write_bytes(src.read_bytes())
            os.replace(tmp_file, dst)

        prev_ctx = manager.active_context
        os.kill(os.getpid(), signal.SIGHUP)
        while manager.active_context is prev_ctx:
            await asyncio.sleep(0.01)

        # Phase 2: CA2 server cert AND CA2 client cert succeed without server restart.
        async with httpx.AsyncClient(verify=_client_ssl_context(pki2.ca_path, c2)) as client:
            r2 = await client.post(url, json=MCP_INIT_PAYLOAD, headers=MCP_HEADERS)
            assert r2.status_code == 200

        # Old CA1 client cert is now rejected by the swapped CA2 store.
        async with httpx.AsyncClient(verify=_client_ssl_context(pki2.ca_path, c1)) as client:
            with pytest.raises(httpx.TransportError):
                await client.post(url, json=MCP_INIT_PAYLOAD, headers=MCP_HEADERS)

        # Phase 3: Invalid reload retains the previous working CA2 context.
        live_key.write_text("not-a-valid-pem-key", encoding="utf-8")
        assert manager.reload() is False
        async with httpx.AsyncClient(verify=_client_ssl_context(pki2.ca_path, c2)) as client:
            r3 = await client.post(url, json=MCP_INIT_PAYLOAD, headers=MCP_HEADERS)
            assert r3.status_code == 200
    finally:
        manager.remove_sighup_handler()
        server.should_exit = True
        await task
        sock.close()


# ---------------------------------------------------------------------------
# 5. RFC 8705 cnf.x5t#S256 certificate-bound OAuth tokens over real mTLS
# ---------------------------------------------------------------------------


@pytest.mark.tls
def test_rfc8705_oauth_token_binding_over_real_mtls(monkeypatch, tmp_path):
    pki = _TestPKI(tmp_path)
    server_cert = pki.issue_server()
    client_cert = pki.issue_client("gateway-oauth", "client")

    rsa_key = jwk.RSAKey.generate_key(2048, parameters={"kid": "mtls-test-kid", "use": "sig"})
    jwks_body = json.dumps({"keys": [rsa_key.as_dict(private=False)]}).encode("utf-8")

    async def _jwks_handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200,
            headers={"content-type": "application/json"},
            content=jwks_body,
        )

    mock_http_client = httpx2.AsyncClient(transport=httpx2.MockTransport(_jwks_handler))
    monkeypatch.setattr(srv, "capped_jwks_client", lambda: mock_http_client)

    def _mint_jwt(cnf: Any = None, *, include_cnf: bool = False) -> str:
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": "https://idp.example.test",
            "aud": "https://mcp.example.test",
            "sub": "user-42",
            "iat": now,
            "exp": now + 300,
            "scope": "mcp:read",
        }
        if include_cnf:
            claims["cnf"] = cnf
        return jwt.encode({"alg": "RS256", "kid": "mtls-test-kid"}, claims, rsa_key)

    base_env = {
        "MCP_AUTH_MODE": "oauth",
        "MCP_OAUTH_ISSUER": "https://idp.example.test",
        "MCP_OAUTH_JWKS_URI": "https://idp.example.test/jwks",
        "MCP_OAUTH_AUDIENCE": "https://mcp.example.test",
        "MCP_OAUTH_BASE_URL": "https://mcp.example.test",
        "MCP_TLS_MODE": "mtls",
        "MCP_TLS_CERTFILE": str(server_cert.cert_path),
        "MCP_TLS_KEYFILE": str(server_cert.key_path),
        "MCP_TLS_CA_CERTS": str(pki.ca_path),
        "MCP_TLS_ALLOWED_CNS": "gateway-oauth",
    }

    # Mode A: binding optional (default) — bound token must match; unbound token passes.
    cfg_opt = _make_settings(monkeypatch, **base_env)
    auth_opt = srv.build_auth(cfg_opt)
    with _serve_fabric_mtls(cfg_opt, auth_provider=auth_opt) as url:
        with httpx.Client(verify=_client_ssl_context(pki.ca_path, client_cert)) as client:
            tok_match = _mint_jwt({"x5t#S256": client_cert.thumbprint_s256}, include_cnf=True)
            r_ok = client.post(
                url,
                json=MCP_INIT_PAYLOAD,
                headers={**MCP_HEADERS, "Authorization": f"Bearer {tok_match}"},
            )
            assert r_ok.status_code == 200

            tok_wrong = _mint_jwt({"x5t#S256": "A" * 43}, include_cnf=True)
            r_mismatch = client.post(
                url,
                json=MCP_INIT_PAYLOAD,
                headers={**MCP_HEADERS, "Authorization": f"Bearer {tok_wrong}"},
            )
            assert r_mismatch.status_code == 401
            assert "x5t#S256" in r_mismatch.text

            tok_unbound = _mint_jwt(include_cnf=False)
            r_unbound = client.post(
                url,
                json=MCP_INIT_PAYLOAD,
                headers={**MCP_HEADERS, "Authorization": f"Bearer {tok_unbound}"},
            )
            assert r_unbound.status_code == 200

    # Mode B: MCP_OAUTH_REQUIRE_MTLS_BINDING=true — unbound token rejected 401.
    cfg_req = _make_settings(monkeypatch, **base_env, MCP_OAUTH_REQUIRE_MTLS_BINDING="true")
    auth_req = srv.build_auth(cfg_req)
    with _serve_fabric_mtls(cfg_req, auth_provider=auth_req) as url:
        with httpx.Client(verify=_client_ssl_context(pki.ca_path, client_cert)) as client:
            tok_unbound = _mint_jwt(include_cnf=False)
            r_req_fail = client.post(
                url,
                json=MCP_INIT_PAYLOAD,
                headers={**MCP_HEADERS, "Authorization": f"Bearer {tok_unbound}"},
            )
            assert r_req_fail.status_code == 401
            assert "MCP_OAUTH_REQUIRE_MTLS_BINDING" in r_req_fail.text

            tok_match = _mint_jwt({"x5t#S256": client_cert.thumbprint_s256}, include_cnf=True)
            r_req_ok = client.post(
                url,
                json=MCP_INIT_PAYLOAD,
                headers={**MCP_HEADERS, "Authorization": f"Bearer {tok_match}"},
            )
            assert r_req_ok.status_code == 200


# ---------------------------------------------------------------------------
# 6. Audit attribution with mTLS identity (and zero raw cert/key material)
# ---------------------------------------------------------------------------


def test_audit_records_include_mtls_identity_and_no_raw_cert(tmp_path):
    pki = _TestPKI(tmp_path)
    leaf = pki.issue_client("audit-peer", "peer")
    identity = PeerCertIdentity.from_der(leaf.der)

    log = tmp_path / "audit.jsonl"
    stream = AuditStream(sink=FileSink(str(log)), fmt="json", level="normal", calls=True)

    with bind_peer_cert(identity, auth_mode="oauth+mtls"):
        with audit_call("list_hosts"):
            stream.record(
                method="POST",
                path="/proxy/network/api/s/default/rest/wlanconf",
                outcome="ok",
                status=200,
            )
            stream.call("list_hosts", {})
            stream.error("list_hosts", RuntimeError("boom"))

    raw = log.read_text(encoding="utf-8")
    assert "BEGIN CERTIFICATE" not in raw
    assert "BEGIN RSA PRIVATE KEY" not in raw
    assert "BEGIN PRIVATE KEY" not in raw

    rows = [json.loads(line) for line in raw.splitlines()]
    assert len(rows) == 3
    for row in rows:
        assert row["auth_mode"] == "oauth+mtls"
        assert row["mtls_subject"] == "CN=audit-peer"
        assert row["mtls_fingerprint"] == leaf.thumbprint_s256


# ---------------------------------------------------------------------------
# 7. Unreadable key file produces clean startup error (no PermissionError traceback)
# ---------------------------------------------------------------------------


def test_unreadable_keyfile_produces_clean_startup_error(monkeypatch, tmp_path, capsys):
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        pytest.skip("chmod 0000 is still readable by root")
    pki = _TestPKI(tmp_path)
    server_cert = pki.issue_server()
    os.chmod(server_cert.key_path, 0o000)
    try:
        cfg = _make_settings(
            monkeypatch,
            MCP_TLS_MODE="https",
            MCP_TLS_CERTFILE=str(server_cert.cert_path),
            MCP_TLS_KEYFILE=str(server_cert.key_path),
            MCP_TLS_KEY_PASSWORD="top-secret-password-never-shown",
        )
        with pytest.raises(TLSConfigError) as exc:
            build_ssl_context(cfg)
        msg = str(exc.value)
        assert "MCP_TLS_KEYFILE" in msg
        assert "10001" in msg
        assert "top-secret-password-never-shown" not in msg

        # End-to-end main() path: clean stderr line, exit 1, no raw traceback.
        monkeypatch.setenv("UNIFI_API_KEY", "k" * 24)
        monkeypatch.setattr(
            srv.mcp,
            "run",
            lambda **kw: build_ssl_context(cfg),
        )
        with pytest.raises(SystemExit) as sys_exc:
            srv.main()
        assert sys_exc.value.code == 1
        err = capsys.readouterr().err
        assert "MCP_TLS_KEYFILE" in err
        assert "Traceback" not in err
        assert "PermissionError" not in err
        assert "top-secret-password-never-shown" not in err
    finally:
        os.chmod(server_cert.key_path, 0o600)


# ---------------------------------------------------------------------------
# 8. Optional loopback MCP_HEALTH_PORT alongside main mTLS CERT_REQUIRED listener
# ---------------------------------------------------------------------------


@pytest.mark.tls
@pytest.mark.asyncio
async def test_health_port_serves_loopback_health_while_main_mtls_enforces_cert(
    monkeypatch, tmp_path
):
    pki = _TestPKI(tmp_path)
    server_cert = pki.issue_server()
    allowed_client = pki.issue_client("gateway-health", "client")

    health_port = _free_localhost_port()
    main_sock = _free_localhost_socket()
    main_port = main_sock.getsockname()[1]

    cfg = _make_settings(
        monkeypatch,
        MCP_TLS_MODE="mtls",
        MCP_TLS_CERTFILE=str(server_cert.cert_path),
        MCP_TLS_KEYFILE=str(server_cert.key_path),
        MCP_TLS_CA_CERTS=str(pki.ca_path),
        MCP_TLS_ALLOWED_CNS="gateway-health",
        MCP_HEALTH_ROUTE="on",
        MCP_HEALTH_PORT=str(health_port),
    )
    monkeypatch.setattr(srv, "_settings", Settings(api_key="k" * 24))
    monkeypatch.setattr(srv, "_client", object())

    test_mcp = srv.FabricMCP("mtls-health-port-test")

    @test_mcp.tool
    def ping_tool() -> str:
        return "pong"

    started = asyncio.Event()
    orig_startup = uvicorn.Server.startup

    async def _track_startup(self, sockets=None):
        await orig_startup(self, sockets=sockets)
        if self.config.ssl is not None:
            started.set()

    servers: list[uvicorn.Server] = []
    orig_init = uvicorn.Server.__init__

    def _track_init(self, config):
        orig_init(self, config)
        servers.append(self)

    monkeypatch.setattr(uvicorn.Server, "startup", _track_startup)
    monkeypatch.setattr(uvicorn.Server, "__init__", _track_init)
    monkeypatch.setattr(uvicorn.Server, "capture_signals", contextlib.nullcontext)

    run_task = asyncio.create_task(
        test_mcp.run_http_async(
            show_banner=False,
            transport="streamable-http",
            host="127.0.0.1",
            port=main_port,
            stateless_http=True,
            json_response=True,
            sockets=[main_sock],
            uvicorn_config=srv.build_uvicorn_config(cfg),
        )
    )
    await started.wait()

    try:
        # Plain HTTP loopback health port answers 200 ok with no client cert.
        async with httpx.AsyncClient() as plain:
            r_health = await plain.get(f"http://127.0.0.1:{health_port}/health")
            assert r_health.status_code == 200
            assert r_health.text == "ok\n"
            assert r_health.headers.get("cache-control") == "no-store"
            assert r_health.headers.get("x-content-type-options") == "nosniff"
            assert "strict-transport-security" not in r_health.headers
            assert "server" not in r_health.headers
            # Only /health is exposed on the health port.
            r_mcp = await plain.get(f"http://127.0.0.1:{health_port}/mcp")
            assert r_mcp.status_code == 404

        # Main mTLS port still demands a client cert.
        async with httpx.AsyncClient(verify=_client_ssl_context(pki.ca_path, None)) as no_cert:
            with pytest.raises(httpx.TransportError):
                await no_cert.post(
                    f"https://127.0.0.1:{main_port}/mcp",
                    json=MCP_INIT_PAYLOAD,
                    headers=MCP_HEADERS,
                )

        # Allowlisted mTLS client succeeds on the main port.
        async with httpx.AsyncClient(
            verify=_client_ssl_context(pki.ca_path, allowed_client)
        ) as ok_client:
            r_ok = await ok_client.post(
                f"https://127.0.0.1:{main_port}/mcp",
                json=MCP_INIT_PAYLOAD,
                headers=MCP_HEADERS,
            )
            assert r_ok.status_code == 200
    finally:
        for s in servers:
            s.should_exit = True
        await run_task
        main_sock.close()


# ---------------------------------------------------------------------------
# 9. Edge-case regressions: encrypted key without password, optional
#    mTLS audit mode without peer cert, and non-ASCII RFC 8705 cnf.x5t#S256
# ---------------------------------------------------------------------------


def _write_encrypted_pkcs8_key(path: Path, key: Any, passphrase: bytes) -> None:
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(passphrase),
        )
    )


def test_encrypted_key_without_password_fails_closed_at_startup_and_reload(monkeypatch, tmp_path):
    pki = _TestPKI(tmp_path)
    server_cert = pki.issue_server()
    enc_key_path = tmp_path / "server-encrypted.key"
    _write_encrypted_pkcs8_key(enc_key_path, server_cert.key, b"never-prompt-stdin")

    # Startup fails closed immediately with TLSConfigError (never prompts OpenSSL stdin).
    cfg_enc = _make_settings(
        monkeypatch,
        MCP_TLS_MODE="https",
        MCP_TLS_CERTFILE=str(server_cert.cert_path),
        MCP_TLS_KEYFILE=str(enc_key_path),
    )
    with pytest.raises(TLSConfigError, match="MCP_TLS_CERTFILE / MCP_TLS_KEYFILE"):
        build_ssl_context(cfg_enc)

    # Live reload with an encrypted key swapped in fails closed and retains prior SSLContext.
    cfg_live = _make_settings(
        monkeypatch,
        MCP_TLS_MODE="https",
        MCP_TLS_CERTFILE=str(server_cert.cert_path),
        MCP_TLS_KEYFILE=str(server_cert.key_path),
    )
    manager = TLSContextManager(cfg_live)
    assert manager.reload() is True
    initial_ctx = manager.active_context
    assert initial_ctx is not None

    _write_encrypted_pkcs8_key(server_cert.key_path, server_cert.key, b"rotated-secret-passphrase")
    assert manager.reload() is False
    assert manager.active_context is initial_ctx


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("auth_mode", "expected_audit_mode"),
    [
        ("none", None),
        ("bearer", "bearer"),
        ("oauth", "oauth"),
    ],
)
async def test_optional_mtls_without_client_cert_never_stamps_mtls_audit_mode(
    tmp_path, auth_mode, expected_audit_mode
):
    from fastmcp.server.auth import AccessToken
    from mcp.server.auth.middleware.auth_context import auth_context_var
    from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser

    from unifi_fabric.tls import MTLSIdentityMiddleware, effective_audit_auth_mode

    log = tmp_path / f"audit-{auth_mode}.jsonl"
    stream = AuditStream(sink=FileSink(str(log)), fmt="json", level="normal", calls=True)

    async def inner_app(scope, receive, send):
        token = None
        if auth_mode == "oauth":
            access = AccessToken(
                token="synthetic-oauth-jwt",
                client_id="client-opt",
                scopes=["mcp:read"],
                subject="sub-opt",
                claims={"sub": "sub-opt", "client_id": "client-opt"},
            )
            token = auth_context_var.set(AuthenticatedUser(access))
        try:
            with audit_call("list_hosts"):
                stream.call("list_hosts", {})
        finally:
            if token is not None:
                auth_context_var.reset(token)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    mw = MTLSIdentityMiddleware(
        inner_app,
        cert_reqs="optional",
        auth_mode=effective_audit_auth_mode(auth_mode, "mtls"),
    )
    sent: list[dict[str, Any]] = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    await mw(
        {"type": "http", "method": "POST", "path": "/mcp", "headers": [], "extensions": {}},
        receive,
        send,
    )
    assert sent[0]["status"] == 200

    rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 1
    row = rows[0]
    assert "mtls_subject" not in row
    assert "mtls_fingerprint" not in row
    if expected_audit_mode is None:
        assert "auth_mode" not in row
    else:
        assert row["auth_mode"] == expected_audit_mode
    if auth_mode == "oauth":
        assert row["oauth_sub"] == "sub-opt"
        assert row["oauth_client_id"] == "client-opt"


@pytest.mark.asyncio
async def test_non_ascii_cnf_x5t_s256_returns_401_without_type_error(tmp_path):
    from unifi_fabric.transport_security import StrictJWTVerifier

    pki = _TestPKI(tmp_path)
    leaf = pki.issue_client("non-ascii-peer", "peer")
    identity = PeerCertIdentity.from_der(leaf.der)

    rsa_key = jwk.RSAKey.generate_key(2048, parameters={"kid": "non-ascii-kid", "use": "sig"})
    jwks_body = json.dumps({"keys": [rsa_key.as_dict(private=False)]}).encode("utf-8")

    async def _jwks_handler(_request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, headers={"content-type": "application/json"}, content=jwks_body)

    now = int(time.time())
    token = jwt.encode(
        {"alg": "RS256", "kid": "non-ascii-kid"},
        {
            "iss": "https://idp.example.test",
            "aud": "https://mcp.example.test",
            "sub": "user-non-ascii",
            "iat": now,
            "exp": now + 300,
            "cnf": {"x5t#S256": "é-not-ascii-thumbprint"},
        },
        rsa_key,
    )
    verifier = StrictJWTVerifier(
        jwks_uri="https://idp.example.test/jwks",
        issuer="https://idp.example.test",
        audience="https://mcp.example.test",
        http_client=httpx2.AsyncClient(transport=httpx2.MockTransport(_jwks_handler)),
        mtls_enabled=True,
    )
    from starlette.applications import Starlette
    from starlette.responses import PlainTextResponse
    from starlette.routing import Route

    from unifi_fabric.transport_security import StrictRemoteAuthProvider

    provider = StrictRemoteAuthProvider(
        token_verifier=verifier,
        authorization_servers=["https://idp.example.test"],
        base_url="https://mcp.example.test",
    )
    provider.set_mcp_path("/mcp")
    app = Starlette(
        routes=[Route("/mcp", lambda _req: PlainTextResponse("ok"), methods=["POST"])],
        middleware=provider.get_middleware(),
    )
    with bind_peer_cert(identity, auth_mode="oauth+mtls"):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="https://mcp.example.test") as c:
            resp = await c.post("/mcp", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 401
    assert "x5t#S256" in resp.text
