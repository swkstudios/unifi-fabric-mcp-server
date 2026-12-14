"""Review regressions for served contracts and route-source provenance."""

import pytest

from unifi_fabric import server


@pytest.mark.parametrize(
    ("tool", "sentence"),
    [
        pytest.param(
            "set_client_fingerprint_override",
            "mac (always set to the resolved client MAC; a mac in override is replaced)",
            id="CD_L16_F2",
        ),
        pytest.param(
            "apply_radio_ai_optimization",
            "With calculation_id POSTs radios to radio-ai/optimize/apply/{calculation_id}",
            id="CD_M4_F3",
        ),
        pytest.param(
            "batch_delete_firewall_policies",
            "An empty ids list sends nothing and returns deleted false.",
            id="CD_L17_F4",
        ),
    ],
)
async def test_served_review_contract(tool, sentence):
    tools = {item.name: item for item in await server.mcp.list_tools()}
    assert sentence in tools[tool].description
