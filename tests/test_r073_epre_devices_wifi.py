"""diagnose_wifi review fixes: band advice, not-assessed rules, sentence case, width wording."""

from __future__ import annotations

from typing import Any

from unifi_fabric.families.devices import wifi_diagnosis as wd

NOW = 1_763_800_000.0
AP_MAC = "02:00:5e:00:00:b1"


def _ap(*radios: dict[str, Any], uplink: dict[str, Any] | None = None) -> dict[str, Any]:
    ap: dict[str, Any] = {
        "_id": "a1",
        "name": "AP1",
        "mac": AP_MAC,
        "state": 1,
        "radio_table": [{"radio": r["radio"], "name": f"wifi{i}"} for i, r in enumerate(radios)],
        "radio_table_stats": [{"state": "RUN", **r} for r in radios],
    }
    if uplink is not None:
        ap["uplink"] = uplink
    return ap


FIVE = {"radio": "na", "channel": 36, "bw": 80, "tx_power": 17}


def _sta(**extra: Any) -> dict[str, Any]:
    return {
        "_id": "c1",
        "name": "laptop",
        "mac": "02:00:5e:00:00:c1",
        "is_wired": False,
        "radio": "na",
        "rssi": 40,
        "signal": -50,
        "ap_mac": AP_MAC,
        **extra,
    }


def _run(devices=None, clients=None, **inputs: Any) -> dict[str, Any]:
    return wd.analyse(
        wd.Inputs(
            devices=devices if devices is not None else [_ap(FIVE)],
            clients=clients if clients is not None else [],
            now=NOW,
            **inputs,
        ),
        dict(wd.DEFAULTS),
    )


def _rule(report: dict[str, Any], rule: str) -> list[dict[str, Any]]:
    return [f for f in report["findings"] if f["rule"] == rule]


def _wlan(*bands: str) -> dict[str, Any]:
    return {"_id": "w1", "name": "Corp", "enabled": True, "wlan_bands": list(bands)}


# 1. band_fit offers only a lower band, never 6 GHz to a 5 GHz client


def _weak(radio: str) -> dict[str, Any]:
    return _sta(radio=radio, rssi=10, signal=-80, essid="Corp", wlanconf_id="w1")


def test_band_fit_does_not_send_a_5ghz_client_to_6ghz():
    report = _run(clients=[_weak("na")], wlans=[_wlan("5g", "6g")])
    assert _rule(report, "band_fit") == []
    assert report["summary"]["byRule"]["band_fit"] == 0


def test_band_fit_names_only_the_lower_bands_the_ssid_offers():
    [five] = _rule(_run(clients=[_weak("na")], wlans=[_wlan("2g", "5g", "6g")]), "band_fit")
    assert five["evidence"]["other_bands_offered_by_ssid"] == ["ng"]
    assert "also offers 2.4 GHz." in five["recommendation"]
    [six] = _rule(_run(clients=[_weak("6e")], wlans=[_wlan("5g", "6g")]), "band_fit")
    assert six["evidence"]["other_bands_offered_by_ssid"] == ["na"]
    assert "also offers 5 GHz." in six["recommendation"]


def test_weak_snr_advice_names_a_lower_band_only_above_24ghz():
    [ng] = _rule(_run(clients=[_weak("ng")]), "weak_snr_clients")
    assert "lower band" not in ng["recommendation"]
    [na] = _rule(_run(clients=[_weak("na")]), "weak_snr_clients")
    assert na["recommendation"].endswith("or a lower band.")


# 2. a rule with no usable field is not assessed, never a clean zero


def _not_assessed(report: dict[str, Any], rule: str) -> bool:
    return rule in report["notAssessed"] and rule not in report["summary"]["byRule"]


def test_client_retries_without_any_retry_field_is_not_assessed():
    assert _not_assessed(_run(clients=[_sta()]), "client_retries")
    report = _run(clients=[_sta(wifi_tx_retries_percentage=3.0)])
    assert report["summary"]["byRule"]["client_retries"] == 0
    report = _run(clients=[_sta(tx_retry_burst_count=0)])
    assert report["summary"]["byRule"]["client_retries"] == 0


def test_band_fit_without_snr_or_clients_is_not_assessed():
    wlans = [_wlan("2g", "5g")]
    assert _not_assessed(_run(clients=[_sta(rssi=None)], wlans=wlans), "band_fit")
    assert _not_assessed(_run(clients=[], wlans=wlans), "band_fit")
    assert _run(clients=[_sta()], wlans=wlans)["summary"]["byRule"]["band_fit"] == 0


def test_band_load_without_band_or_ap_is_not_assessed():
    assert _not_assessed(_run(clients=[_sta(radio=None, ap_mac=None)]), "band_load")
    assert _run(clients=[_sta()])["summary"]["byRule"]["band_load"] == 0


def test_channel_width_policy_without_any_width_is_not_assessed():
    no_bw = {k: v for k, v in FIVE.items() if k != "bw"}
    assert _not_assessed(_run(devices=[_ap(no_bw)], radio_ai={}), "channel_width_policy")
    assert _run(radio_ai={})["summary"]["byRule"]["channel_width_policy"] == 0


def test_ap_uplink_bottleneck_without_uplink_fields_is_not_assessed():
    assert _not_assessed(_run(clients=[_sta()]), "ap_uplink_bottleneck")
    up = _ap(FIVE, uplink={"speed": 1000, "max_speed": 1000})
    assert _run(devices=[up])["summary"]["byRule"]["ap_uplink_bottleneck"] == 0
    errs = _ap(FIVE, uplink={"rx_errors": 0})
    assert _run(devices=[errs])["summary"]["byRule"]["ap_uplink_bottleneck"] == 0


# 3. sentence case keeps units and names


def test_recommendations_keep_units_and_names_in_their_case():
    ng = {"radio": "ng", "channel": 6, "bw": 40}
    ap = _ap(ng, uplink={"speed": 100, "max_speed": 1000})
    report = _run(
        devices=[ap],
        clients=[_sta(radio="ng", tx_rate=300000)],
        radio_ai={"ht_modes_ng": ["20"]},
    )
    [width] = _rule(report, "channel_width_policy")
    assert width["recommendation"].startswith("40 MHz on 2.4 GHz takes about half the band; 20 MHz")
    assert "Channel AI width policy ([20] MHz)" in width["recommendation"]
    [uplink] = _rule(report, "ap_uplink_bottleneck")
    assert uplink["recommendation"].startswith("The uplink negotiated 100 Mbps")
    assert "300.0 Mbps link rate" in uplink["recommendation"]


def test_a_first_dfs_issue_keeps_dfs_upper_case():
    radio = {"radio": "na", "channel": 100, "bw": 80, "tx_power": 17}
    report = _run(devices=[_ap(radio)], radio_ai={}, channels={"channels_na_dfs": [100]})
    [finding] = _rule(report, "channel_width_policy")
    assert finding["recommendation"].startswith("A wide channel in the DFS range")


def test_radio_window_health_text_starts_upper_case():
    window = [
        {
            "device_mac": AP_MAC,
            "radio_name": "wifi0",
            "utilization_avg": 95,
            "interference_avg": 1,
        }
    ]
    report = _run(radio_window=window)
    [finding] = _rule(report, "radio_window_health")
    assert finding["recommendation"].startswith("Airtime utilization 95 percent")


def test_sentence_helper_upper_cases_only_the_first_character():
    assert wd._sentence("40 MHz is wider than Channel AI") == "40 MHz is wider than Channel AI"
    assert wd._sentence("the uplink at 100 Mbps") == "The uplink at 100 Mbps"
    assert wd._sentence("") == ""


# 4. the width wording matches the direction


def _width_text(bw: int, allowed: list[str]) -> str:
    radio = {"radio": "na", "channel": 36, "bw": bw, "tx_power": 17}
    report = _run(devices=[_ap(radio)], radio_ai={"ht_modes_na": allowed})
    [finding] = _rule(report, "channel_width_policy")
    return finding["recommendation"]


def test_channel_width_policy_says_narrower_wider_or_outside():
    assert _width_text(20, ["40", "80"]).startswith("20 MHz is narrower than the site's")
    assert _width_text(160, ["40", "80"]).startswith("160 MHz is wider than the site's")
    assert _width_text(40, ["20", "80"]).startswith("40 MHz is outside the site's")
