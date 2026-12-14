"""Synthetic Site Manager upstream for installed-server probes.

An accepted X-API-KEY lists one synthetic host; any other key receives the upstream
401 body. Callers select the listening address and a nonempty synthetic accepted key.
Loopback is the default bind; an all-interface bind supports container probes.
The returned URL always names loopback, so a container caller rewrites its host.
"""

from __future__ import annotations

import http.server
import json
import threading

LOOPBACK = "127.0.0.1"
ALL_INTERFACES = "0.0.0.0"  # noqa: S104 - only for a Docker-reachable synthetic mock


def mock_handler(accepted_key: str) -> type[http.server.BaseHTTPRequestHandler]:
    """A request handler that accepts ``accepted_key`` and answers 401 to anything else."""
    if not accepted_key:
        raise ValueError("the mock needs a non-empty accepted key")

    class _MockAPI(http.server.BaseHTTPRequestHandler):
        """Site Manager stand-in: a valid key lists one synthetic host, anything else is 401."""

        def do_GET(self) -> None:  # noqa: N802 - http.server API
            if self.headers.get("X-API-KEY") != accepted_key:
                body = {"code": "unauthorized", "message": "Unauthorized", "statusCode": 401}
                self._send(401, body)
            elif self.path.split("?", 1)[0] == "/v1/hosts":
                hosts = [{"id": "0" * 32, "type": "console"}]
                self._send(200, {"data": hosts, "httpStatusCode": 200})
            else:
                self._send(200, {"data": [], "httpStatusCode": 200})

        def _send(self, status: int, body: dict) -> None:
            raw = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *_args: object) -> None:
            return

    return _MockAPI


def start_mock(
    accepted_key: str, *, bind: str = LOOPBACK
) -> tuple[http.server.ThreadingHTTPServer, str]:
    """Serve the mock on ``bind`` at a free port; return the server and its loopback URL."""
    if bind not in (LOOPBACK, ALL_INTERFACES):
        raise ValueError(f"bind address {bind!r} is neither {LOOPBACK} nor {ALL_INTERFACES}")
    server = http.server.ThreadingHTTPServer((bind, 0), mock_handler(accepted_key))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://{LOOPBACK}:{server.server_address[1]}"
