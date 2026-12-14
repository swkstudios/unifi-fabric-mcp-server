"""Route-secret registry: the Protect backup entry covers the routes the tools call.

``delete_protect_backup`` sends ``DELETE protect/api/backup/{id}`` and
``restore_protect_backup`` sends ``POST protect/api/backup/{id}/restore`` (the singular
route: Protect answers 404 on the plural form). The backup entry must match both, so a
credential in their request or response is bound for scrubbing and masked under
``UNIFI_REDACT_SECRETS`` like the plural routes.
"""

from __future__ import annotations

import ast
import inspect
import json
import textwrap

import pytest

from unifi_fabric import route_secrets
from unifi_fabric.redaction import REDACTION_MASK

CONSOLE = "/v1/connector/consoles/host-1/proxy/"
BACKUP_ID = "0000000000000000000000aa"
PLANTED = "synthetic-backup-secret-0001"

#: (method, application route) the stored-backup tools send.
SINGULAR_ROUTES = [
    ("DELETE", f"protect/api/backup/{BACKUP_ID}"),
    ("POST", f"protect/api/backup/{BACKUP_ID}/restore"),
]
JSON_HEADERS = [("content-type", "application/json")]


def _names(method: str, path: str) -> list[str]:
    return [entry.name for entry in route_secrets.matching(method, path)]


@pytest.mark.parametrize(("method", "route"), SINGULAR_ROUTES)
@pytest.mark.parametrize("prefix", ["", CONSOLE])
def test_the_backup_entry_matches_the_singular_routes(method: str, route: str, prefix: str) -> None:
    assert "protect-backup-secrets" in _names(method, prefix + route)


@pytest.mark.parametrize(("method", "route"), SINGULAR_ROUTES)
def test_a_planted_response_secret_is_bound_and_masked(method: str, route: str) -> None:
    body = {"data": {"id": BACKUP_ID, "encryptionKey": PLANTED, "size": 12}}
    content = json.dumps(body).encode()
    path = CONSOLE + route
    assert PLANTED in route_secrets.response_secrets(
        method, path, content, JSON_HEADERS, status_code=200
    )
    # An error body: the fields the route returns are still bound.
    assert PLANTED in route_secrets.response_secrets(
        method, path, content, JSON_HEADERS, status_code=500
    )
    masked = route_secrets.mask_response_body(method, path, body, redact_secrets=True)
    assert PLANTED not in json.dumps(masked)
    assert masked == {"data": {"id": BACKUP_ID, "encryptionKey": REDACTION_MASK, "size": 12}}
    # Off (the default) the body is returned as received.
    assert route_secrets.mask_response_body(method, path, body, redact_secrets=False) is body


@pytest.mark.parametrize(("method", "route"), SINGULAR_ROUTES)
def test_a_planted_request_secret_is_bound(method: str, route: str) -> None:
    assert route_secrets.request_secrets(method, CONSOLE + route, {"password": PLANTED}) == (
        PLANTED,
    )


def test_the_tools_send_the_routes_the_entry_matches() -> None:
    # The routes above are the ones the tool module builds (not a copy that can drift).
    from unifi_fabric.families.protect import protect_automation_backup as pab

    source = inspect.getsource(pab)
    assert 'client.delete(_private(hid, f"/backup/{backup_id}")' in source
    assert 'client.post(_private(hid, f"/backup/{backup_id}/restore")' in source


@pytest.mark.parametrize(
    "route",
    [
        "protect/api/backup",  # no id: not a route a tool or the web UI calls
        f"protect/api/backup/{BACKUP_ID}/restore/extra",
        f"protect/api/backup/{BACKUP_ID}/unknown-action",
        f"protect/api/backupx/{BACKUP_ID}",
        f"protect/api/cameras/{BACKUP_ID}",
    ],
)
def test_other_routes_stay_unmatched(route: str) -> None:
    for method in sorted(route_secrets.ALL_METHODS):
        assert "protect-backup-secrets" not in _names(method, route)


def test_the_plural_routes_still_match() -> None:
    for route in (
        "protect/api/backups",
        "protect/api/backups/import",
        f"protect/api/backups/{BACKUP_ID}/download",
        "protect/api/nvr/backup",
        "protect/api/nvr/restore-database-backup",
    ):
        assert "protect-backup-secrets" in _names("POST", route)


# --- matching() imports its shape helper once -----------------------------------------------


def test_matching_imports_describe_shape_once() -> None:
    tree = ast.parse(textwrap.dedent(inspect.getsource(route_secrets.matching)))
    imports = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        and any(alias.name == "describe_shape" for alias in node.names)
    ]
    assert len(imports) == 1


@pytest.mark.parametrize(("method", "path"), [(1, "protect/api/backups"), ("GET", None)])
def test_matching_still_refuses_a_non_string_argument(method: object, path: object) -> None:
    with pytest.raises(ValueError, match="Route secret matching: (method|path) must be a string"):
        route_secrets.matching(method, path)  # type: ignore[arg-type]
