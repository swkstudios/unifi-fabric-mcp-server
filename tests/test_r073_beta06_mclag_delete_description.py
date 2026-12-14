"""MC-LAG deletion descriptions retain the generic shape with verified-result qualifiers."""

from tests._tool_catalog import tools_by_name
from unifi_fabric.catalog_descriptions import DELETION_RESULT


def test_CD_G1_20_CI_delete_shape_is_qualified_and_tristate():
    description = " ".join(tools_by_name()["manage_mclag_group"].description.split())
    shape = DELETION_RESULT.removeprefix("Returns ").removesuffix(".")
    assert "On verified absence, returns " + shape in description
    assert "deleted is true/false/null after read-back (absent/present/unverified)" in description
