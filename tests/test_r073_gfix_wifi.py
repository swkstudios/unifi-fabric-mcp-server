import pytest

from unifi_fabric.families.network import network_wifi_radio as wifi
from unifi_fabric.read_only import ReadOnlyModeError


@pytest.mark.asyncio
@pytest.mark.parametrize("action,verb", [("scan", "POST"), ("wan", "PUT")])
async def test_wifi_refusal_names_actual_http_method(monkeypatch, action, verb):
    monkeypatch.setenv("UNIFI_WRITE_POLICY", "deny")

    class Client:
        def audit_refusal(self, **kwargs):
            pass

    with pytest.raises(ReadOnlyModeError, match=f"^{verb} refused:"):
        if action == "scan":
            await wifi.start_spectrum_scan(Client(), None, "host", "default", "02:00:5e:00:00:a1")
        else:
            await wifi.configure_wifi_wan(
                Client(),
                None,
                "host",
                "default",
                False,
                True,
                1,
                "Guest",
                "WPA2_PERSONAL",
                "RADIO_NA",
                "fixture",
            )
