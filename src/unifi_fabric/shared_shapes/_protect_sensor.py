"""Shared clear-state check for Protect integration and private sensor records."""

from collections.abc import Mapping


def sensor_tamper_is_clear(record: object) -> bool:
    if not isinstance(record, Mapping):
        return False
    indicators = {"isTampered": False, "tamperingDetectedAt": None}
    present = indicators.keys() & record.keys()
    return bool(present) and all(record[key] is indicators[key] for key in present)
