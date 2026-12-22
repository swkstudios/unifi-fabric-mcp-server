"""Focused unit tests for audit attribution, masking, file sink checks, and fault recovery."""

from __future__ import annotations

import errno
import os
import stat
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from typing import Any

import pytest

from unifi_fabric import audit, tls
from unifi_fabric import header_credentials as hc
from unifi_fabric.header_credentials import RequestContext


class _MemorySink:
    name = "memory"

    def __init__(self) -> None:
        self.lines: list[str] = []

    def write(self, line: str) -> None:
        self.lines.append(line)


def test_note_header_request_and_transport_and_header_attribution() -> None:
    # note_header_request records attribution only while inside audit_call().
    audit.note_header_request("outside-req", "deadbeef")
    assert audit._header_attribution() == {}

    with audit.audit_call("test_tool"):
        audit.note_header_request("req-123", "abcd1234")
        assert audit._header_attribution() == {
            "request_id": "req-123",
            "key_fingerprint": "abcd1234",
        }

    # Active header-mode request with a single credential falls back to credentials[0].
    transport, handles = hc.CredentialTransport.from_pairs([("default", "audit-header-key")])
    req_ctx = RequestContext(
        present_arguments=frozenset(),
        credentials=handles,
        credentials_by_label=MappingProxyType({handles[0].label: handles[0]}),
        selected_credential=None,
        effective_policy=hc.baseline_policy(),
        request_id="req-active-1",
        ignored_loosening=(),
    )
    with hc.bind_request(req_ctx, transport, header_mode=True):
        attrs = audit._header_attribution()
        assert attrs["request_id"] == "req-active-1"
        assert attrs["key_fingerprint"] == handles[0].key_fingerprint

    # _transport_attribution with peer cert and with auth_mode alone.
    peer = tls.PeerCertIdentity(
        subject_cns=("client.example.test",),
        subject_dn="CN=client.example.test",
        sans=("DNS:client.example.test",),
        thumbprint_s256="thumbprint-s256-value",
        sha256_hex="a" * 64,
    )
    with tls.bind_peer_cert(peer, auth_mode="oauth+mtls"):
        t_attrs = audit._transport_attribution()
        assert t_attrs == {
            "auth_mode": "oauth+mtls",
            "mtls_subject": "CN=client.example.test",
            "mtls_fingerprint": "thumbprint-s256-value",
        }

    with tls.bind_peer_cert(None, auth_mode="bearer"):
        assert audit._transport_attribution() == {"auth_mode": "bearer"}


def test_oauth_attribution_edge_cases(monkeypatch: pytest.MonkeyPatch) -> None:
    import fastmcp.server.dependencies as deps

    # get_access_token raising an exception returns empty attribution.
    monkeypatch.setattr(
        deps, "get_access_token", lambda: (_ for _ in ()).throw(RuntimeError("no ctx"))
    )
    assert audit._oauth_attribution() == {}

    # Non-oauth active auth_mode suppresses OAuth attribution even if a token exists.
    token_obj = SimpleNamespace(subject=None, claims={"sub": "claim-sub-1"}, client_id="cid-1")
    monkeypatch.setattr(deps, "get_access_token", lambda: token_obj)
    with tls.bind_peer_cert(None, auth_mode="bearer"):
        assert audit._oauth_attribution() == {}

    # OAuth mode with subject missing falls back to claims["sub"].
    with tls.bind_peer_cert(None, auth_mode="oauth"):
        assert audit._oauth_attribution() == {
            "auth_mode": "oauth",
            "oauth_sub": "claim-sub-1",
            "oauth_client_id": "cid-1",
        }


def test_mask_audit_credentials_depth_limit_and_fd_identity_error() -> None:
    nested: Any = "leaf"
    for _ in range(audit._MAX_DEPTH + 3):
        nested = {"nested": nested}
    masked = audit._mask_audit_credentials(nested)
    cur = masked
    for _ in range(audit._MAX_DEPTH + 1):
        cur = cur["nested"]
    assert cur == "[truncated: depth]"

    assert audit._fd_identity(-1) is None


def test_file_sink_rejects_non_file_non_char_and_other_owner_fifo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sink = audit.FileSink(tmp_path / "audit.log")

    # Non-regular, non-char, non-FIFO stat result (e.g. directory) raises EPERM.
    dir_fd = os.open(tmp_path, os.O_RDONLY)
    try:
        with pytest.raises(OSError) as exc_info:
            sink._check_existing(dir_fd, via_link=False)
        assert exc_info.value.errno == errno.EPERM
    finally:
        os.close(dir_fd)

    # FIFO owned by another uid raises EPERM.
    fifo_path = tmp_path / "audit.fifo"
    os.mkfifo(fifo_path)
    fifo_fd = os.open(fifo_path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        fifo_stat = os.fstat(fifo_fd)
        monkeypatch.setattr(os, "geteuid", lambda: fifo_stat.st_uid + 1)
        with pytest.raises(OSError) as exc_info2:
            sink._check_existing(fifo_fd, via_link=False)
        assert exc_info2.value.errno == errno.EPERM
        assert stat.S_ISFIFO(fifo_stat.st_mode)
    finally:
        os.close(fifo_fd)


def test_audit_stream_validation_guard_log_head_identifiers_and_remote_copy_fail_open() -> None:
    mem = _MemorySink()

    with pytest.raises(ValueError, match="UNIFI_AUDIT_LOG_FORMAT"):
        audit.AuditStream(sink=mem, fmt="xml")
    with pytest.raises(ValueError, match="UNIFI_AUDIT_LEVEL"):
        audit.AuditStream(sink=mem, level="verbose")

    # log_head is a no-op without chain, and swallows chain errors when chain raises.
    stream_plain = audit.AuditStream(sink=mem)
    stream_plain.log_head("shutdown")

    class _BoomChain:
        def log_head(self, _reason: str) -> None:
            raise RuntimeError("head error")

    stream_plain.chain = _BoomChain()  # type: ignore[assignment]
    stream_plain.log_head("shutdown")

    # _write_chained raises RuntimeError when sink is not a FileSink.
    with pytest.raises(RuntimeError, match="file sink"):
        stream_plain._put({"event": "test"})

    # _guard catches record builder failures, records fault and increments _lost.
    stream_guard = audit.AuditStream(sink=mem)
    stream_guard._guard(lambda: (_ for _ in ()).throw(RuntimeError("builder bug")))
    assert stream_guard._fault == "EIO"
    assert stream_guard._lost == 1

    # _sink_write fails open when remote_copy.write raises.
    class _FailingRemote:
        def write(self, _line: str) -> None:
            raise RuntimeError("remote write failed")

    stream_remote = audit.AuditStream(sink=mem, remote_copy=_FailingRemote())  # type: ignore[arg-type]
    stream_remote._sink_write('{"event":"ok"}')
    assert mem.lines[-1] == '{"event":"ok"}'

    # Identifier HMAC tokenizer also hashes key_fingerprint when present.
    class _FakeIdentifiers:
        def record_fields(self, fields: dict[str, Any]) -> dict[str, Any]:
            return dict(fields)

        def token(self, kind: str, value: str) -> str:
            return f"hmac:{kind}:{value}"

    mem2 = _MemorySink()
    stream_id = audit.AuditStream(sink=mem2, identifiers=_FakeIdentifiers())  # type: ignore[arg-type]
    stream_id._emit("write", {"key_fingerprint": "abcd1234", "method": "POST"})
    assert "hmac:key_fingerprint:abcd1234" in mem2.lines[0]
