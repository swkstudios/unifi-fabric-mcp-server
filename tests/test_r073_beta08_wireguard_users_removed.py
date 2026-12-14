"""update_wireguard_users names, under _usersRemoved, every other user the PUT dropped.

Only the listed users are sent in PUT wireguard/{_id}/users/batch. Whether a console keeps
the server's other users or replaces the list with the batch is not proven live, so the
read-after compares the list before and after the write, under both synthetic semantics.
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.test_network_vpn_dns import HOST, OTHER, SERVER, SITE, USER, Client, Registry
from unifi_fabric.families.vpn import network_vpn_dns as vd


class Replacing(Client):
    """A console whose PUT users/batch REPLACES the server's whole user list."""

    def __init__(self) -> None:
        super().__init__()
        self.users.append({"_id": OTHER, "name": "phone-01", "interface_ip": "192.0.2.11"})


class Updating(Replacing):
    """A console whose PUT users/batch updates only the listed users."""

    def _write(self, method: str, path: str, body: Any) -> Any:
        if path.endswith("/users/batch") and method == "PUT" and not self.dry_run:
            self.calls.append((method, path, body))
            by_id = {row["_id"]: row for row in body}
            self.users = [by_id.get(row["_id"], row) for row in self.users]
            return {"echo": body, "path": path}
        return super()._write(method, path, body)


async def test_wireguard_update_reports_unlisted_users_the_put_removed() -> None:
    client = Replacing()
    result = await vd.update_wireguard_users(
        client, Registry(), HOST, SITE, SERVER, [{"_id": USER, "name": "laptop-02"}]
    )
    # Only the listed user is sent, whatever the console does with the others.
    assert [row["_id"] for row in client.writes()[0][2]] == [USER]
    assert result["_usersRemoved"] == [OTHER]
    assert result["_verified"] is False


async def test_wireguard_update_keeping_unlisted_users_reports_none_removed() -> None:
    client = Updating()
    result = await vd.update_wireguard_users(
        client, Registry(), HOST, SITE, SERVER, [{"_id": USER, "name": "laptop-02"}]
    )
    assert [row["_id"] for row in client.users] == [USER, OTHER]
    assert "_usersRemoved" not in result
    assert result["_verified"] is True


async def test_wireguard_dry_run_sends_nothing_and_reports_nothing_removed() -> None:
    client = Replacing()
    client.dry_run = True
    result = await vd.update_wireguard_users(
        client, Registry(), HOST, SITE, SERVER, [{"_id": USER, "name": "laptop-02"}]
    )
    assert result["status"] == "dry_run"
    assert "_usersRemoved" not in result
    assert [row["_id"] for row in client.users] == [USER, OTHER]


class Readback(Updating):
    """Keep peers on the console, but substitute the second users GET."""

    def __init__(self, body: Any) -> None:
        super().__init__()
        self.body = body

    async def get(self, path: str, *, key: None, params: Any = None) -> Any:
        if path.endswith("/users") and self.writes():
            self.calls.append(("GET", path, None))
            return self.body
        return await super().get(path, key=key, params=params)


@pytest.mark.parametrize(
    "body",
    [
        None,
        "gateway html",
        {"unexpected": "shape"},
        {"data": None},
        {"data": {}},
        [None],
        [{"name": "unidentified peer"}],
        [{"_id": ""}],
        [{"_id": 123}],
        [{"_id": USER, "name": "laptop-02"}, "bad row"],
        {"data": [{"_id": USER, "name": "laptop-02"}, {"name": "unidentified peer"}]},
    ],
    ids=[
        "null",
        "malformed",
        "missing-users-list",
        "null-users-list",
        "object-users-list",
        "non-object-row",
        "missing-id",
        "empty-id",
        "numeric-id",
        "mixed-rows",
        "mixed-missing-id",
    ],
)
async def test_wireguard_unusable_readback_never_names_removed_users(body: Any) -> None:
    client = Readback(body)
    result = await vd.update_wireguard_users(
        client, Registry(), HOST, SITE, SERVER, [{"_id": USER, "name": "laptop-02"}]
    )
    assert [row["_id"] for row in client.users] == [USER, OTHER]
    assert "_usersRemoved" not in result
    assert result["_verified"] is None
    assert result["_readAfterError"]
    assert len(client.writes()) == 1


@pytest.mark.parametrize("body", [[], {"data": []}])
async def test_wireguard_confirmed_removal_keeps_unknown_verdict_when_requested_user_is_missing(
    body: Any,
) -> None:
    result = await vd.update_wireguard_users(
        Readback(body), Registry(), HOST, SITE, SERVER, [{"_id": USER, "name": "laptop-02"}]
    )
    assert result["_usersRemoved"] == [OTHER]
    assert result["_verified"] is None
    assert result["_readAfterError"]


async def test_wireguard_wrapped_readback_keeps_other_user() -> None:
    body = {"data": [{"_id": USER, "name": "laptop-02"}, {"_id": OTHER}]}
    result = await vd.update_wireguard_users(
        Readback(body), Registry(), HOST, SITE, SERVER, [{"_id": USER, "name": "laptop-02"}]
    )
    assert "_usersRemoved" not in result
    assert result["_verified"] is True


async def test_wireguard_failed_readback_is_unknown_with_a_reason() -> None:
    class Failing(Updating):
        async def get(self, path: str, *, key: None, params: Any = None) -> Any:
            if path.endswith("/users") and self.writes():
                raise vd.UniFiConnectionError("synthetic read-back failure")
            return await super().get(path, key=key, params=params)

    result = await vd.update_wireguard_users(
        Failing(), Registry(), HOST, SITE, SERVER, [{"_id": USER, "name": "laptop-02"}]
    )
    assert "_usersRemoved" not in result
    assert result["_verified"] is None
    assert "synthetic read-back failure" in result["_readAfterError"]


def test_wireguard_served_description_covers_unusable_readback_and_removal() -> None:
    from tests._tool_catalog import tools_by_name

    text = " ".join(tools_by_name()["update_wireguard_users"].description.split())
    assert "no longer listed in a usable read-back" in text
    assert "_verified is false when every requested user can be checked" in text
    assert "None means the requested changes could not be verified" in text
    assert "An incomplete pre-write user list also leaves _verified as None" in text
    assert "An unusable or failed read-back sets _verified to None" in text
    assert "a reason in _readAfterError and names no users under _usersRemoved" in text


@pytest.mark.parametrize("console", [Replacing, Updating], ids=["replacing", "updating"])
@pytest.mark.parametrize(
    "unidentified",
    [{"name": "peer without id"}, {"_id": None}, {"_id": ""}, {"_id": "   "}, {"_id": 123}],
    ids=["missing-id", "null-id", "empty-id", "blank-id", "numeric-id"],
)
async def test_wireguard_incomplete_prelist_preserves_known_peer_evidence(
    console: type[Replacing],
    unidentified: dict[str, Any],
) -> None:
    class IncompleteBefore(console):
        async def get(self, path: str, *, key: None, params: Any = None) -> Any:
            body = await super().get(path, key=key, params=params)
            if path.endswith("/users") and not self.writes():
                body.append(unidentified)
            return body

    client = IncompleteBefore()
    result = await vd.update_wireguard_users(
        client, Registry(), HOST, SITE, SERVER, [{"_id": USER, "name": "laptop-02"}]
    )
    assert result["_verified"] is None
    assert "pre-write" in result["_readAfterError"]
    assert len(client.writes()) == 1
    if console is Replacing:
        assert [row["_id"] for row in client.users] == [USER]
        assert result["_usersRemoved"] == [OTHER]
    else:
        assert [row["_id"] for row in client.users] == [USER, OTHER]
        assert "_usersRemoved" not in result
