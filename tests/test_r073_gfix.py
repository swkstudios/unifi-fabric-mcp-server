import pytest

from unifi_fabric.families.network import network_nat_qos_traffic as qos


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("after", "deleted"),
    [
        ([{"_id": "native", "id": "alternate"}], False),
        ([{"_id": "native"}], False),
        ([{"id": "alternate"}], False),
        ([], True),
        ([{}], None),
    ],
)
async def test_qos_batch_delete_alternate_id_requires_absence(monkeypatch, after, deleted):
    async def site(*args):
        return None, "host", "default"

    class Client:
        reads = 0

        async def get(self, *args, **kwargs):
            self.reads += 1
            return [{"_id": "native", "id": "alternate"}] if self.reads == 1 else after

        async def post(self, *args, **kwargs):
            return {"accepted": True}

    monkeypatch.setattr(qos, "_nc_site", site)
    result = await qos.delete_qos_rule(Client(), None, "host", "default", ["alternate"])
    assert result["deleted"] is deleted
