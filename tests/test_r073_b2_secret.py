"""Stage L authority never persists or reports secret-bearing request paths."""

import json

from unifi_fabric.client import StageLStoppedError, provision_stagel_state, record_stagel_response


def test_secret_route_is_never_persisted_or_returned(tmp_path, monkeypatch):
    monkeypatch.delenv("UNIFI_STAGEL_KNOWN_UPSTREAM", raising=False)
    state = tmp_path / "state"
    provision_stagel_state(state)
    sentinel = "TEST_FAKE_TOKEN"
    path = "/v1/connector/consoles/example/proxy/innerspace/api/import/projects/" + sentinel
    stop = record_stagel_response(state, "POST", 500, path, observation_id="synthetic")
    assert stop["path"] == "<unmatched-route>"
    for value in (
        json.dumps(stop),
        state.read_text(),
        (tmp_path / "state.lock").read_text(),
        str(StageLStoppedError(stop)),
    ):
        assert sentinel not in value


def test_matching_stop_uses_policy_template(tmp_path, monkeypatch):
    from unifi_fabric import client

    template = r"/service/items/[^/]+"
    monkeypatch.setenv("UNIFI_STAGEL_KNOWN_UPSTREAM", "synthetic-policy")
    monkeypatch.setattr(
        client,
        "load_stagel_known_upstream",
        lambda _: [{"method": "POST", "path_regex": template}],
    )
    state = tmp_path / "state"
    provision_stagel_state(state)
    stop = record_stagel_response(
        state,
        "POST",
        429,
        "/service/items/" + "TEST_" + "FAKE_" + "TOKEN",
        observation_id="synthetic",
    )
    assert stop["path"] == template
    assert "TEST_FAKE_TOKEN" not in state.read_text()
    assert "TEST_FAKE_TOKEN" not in (tmp_path / "state.lock").read_text()
