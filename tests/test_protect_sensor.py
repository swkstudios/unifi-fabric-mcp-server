import pytest

from unifi_fabric.shared_shapes._protect_sensor import sensor_tamper_is_clear


@pytest.mark.parametrize(
    "record,clear",
    [
        ({"isTampered": False}, True),
        ({"tamperingDetectedAt": None}, True),
        ({"isTampered": False, "tamperingDetectedAt": None}, True),
        ({"isTampered": True, "tamperingDetectedAt": None}, False),
        ({"isTampered": False, "tamperingDetectedAt": 0}, False),
        ({"isTampered": 0}, False),
        ({}, False),
        ([], False),
    ],
)
def test_sensor_tamper_is_clear_requires_explicit_consistent_indicators(record, clear):
    assert sensor_tamper_is_clear(record) is clear
