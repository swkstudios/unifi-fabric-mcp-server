"""TG-G2.09/CD-L25: parse complete action paths when the action has two segments."""

from tests.test_relay_get_descriptions import _NAMED_ROUTE


def test_named_route_keeps_the_complete_export_action():
    route = "protect/api/cases/{id}/export/prepare"
    assert _NAMED_ROUTE.findall(route) == [route]
