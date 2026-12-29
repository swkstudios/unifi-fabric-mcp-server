"""diagnose_wifi on fixtures built from real recorded shapes.

The JSON files in ``tests/fixtures/wifi_diagnosis`` are sanitized captures of the dev
console's Wi-Fi reads (MACs, SSIDs and names replaced). The ``stat/device`` and WLAN
records are built here from the field names the console returns, with canary values in
every key-material field so a test can prove none of them reaches the result.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from tests import upstream_harness as uh
from unifi_fabric import server
from unifi_fabric.client import UniFiConnectionError
from unifi_fabric.families.devices import wifi_diagnosis as wd
from unifi_fabric.families.devices import wifi_diagnosis as wifi

FIXTURES = Path(__file__).parent / "fixtures" / "wifi_diagnosis"
AP1, AP2, AP3 = "02:00:5e:00:00:a1", "02:00:5e:00:00:a2", "02:00:5e:00:00:a3"
NOW = 1794365940.0  # 2026-11-11T02:59Z, the moment the fixtures were read

CANARIES = {
    name: f"canary value for {name}"
    for name in (  # gitleaks:allow
        "x_authkey",  # gitleaks:allow (synthetic canary)
        "syslog_key",
        "x_vwirekey",
        "guest_token",
        "x_passphrase",
        "x_iapp_key",
    )
}


def fx(name: str) -> Any:
    return json.loads((FIXTURES / f"{name}.json").read_text())


def _radio(band, name, channel, bw, power, *, ext=None, pct=2.0, packets=5000, **extra):
    return {
        "stat": {
            "radio": band,
            "state": "RUN",
            "channel": channel,
            "bw": bw,
            "tx_power": power,
            "tx_packets": packets,
            "tx_retries": int(packets * pct / 100),
            "tx_retries_pct": pct,
            "num_sta": 3,
            "cu_total": 20,
            "cu_interf": 3,
            **({"extchannel": ext} if ext is not None else {}),
            **extra,
        },
        "table": {"radio": band, "name": name, "channel": channel, "ht": str(bw)},
    }


def _ap(mac, name, radios, *, state=1, uplink=None, ssid="Home", **extra):
    vaps = [
        {"radio": r["stat"]["radio"], "essid": ssid, "up": True, "bssid": f"{mac[:-2]}f{i}"}
        for i, r in enumerate(radios)
    ]
    return {
        "_id": "dev-" + name,
        "mac": mac,
        "name": name,
        "model": "U7PXGS",
        "type": "uap",
        "state": state,
        "radio_table_stats": [r["stat"] for r in radios],
        "radio_table": [r["table"] for r in radios],
        "vap_table": vaps,
        "uplink": uplink or {"speed": 1000, "max_speed": 10000, "rx_errors": 0, "rx_dropped": 0},
        **CANARIES,
        **extra,
    }


def devices():
    return [
        _ap(
            AP1,
            "ap-one",
            [
                _radio("ng", "wifi0", 1, 40, 14, ext=1, pct=11.7),
                _radio("na", "wifi1", 60, 160, 24, pct=9.7),
                _radio("6e", "wifi2", 69, 160, 21, pct=12.9),
            ],
        ),
        _ap(
            AP2,
            "ap-two",
            [
                _radio("ng", "wifi0", 11, 20, 6, pct=16.7),
                _radio("na", "wifi1", 112, 80, 20, pct=5.8),
                _radio("6e", "wifi2", 37, 80, 6, pct=11.4),
            ],
        ),
        {
            "_id": "dev-ap-three",
            "mac": AP3,
            "name": "ap-three",
            "model": "U6PRO",
            "type": "uap",
            "state": 0,
            "disconnected_at": 1786829815,
            "last_seen": 1786829815,
            "radio_table_stats": [{"radio": "ng", "state": None}, {"radio": "na", "state": None}],
            "radio_table": [],
            "vap_table": [],
            **CANARIES,
        },
        {"_id": "dev-switch", "mac": "02:00:5e:00:00:b1", "name": "switch", "type": "usw"},
    ]


def wlans():
    base = {
        "enabled": True,
        "wlan_bands": ["2g", "5g", "6g"],
        "b_supported": False,
        "minrate_ng_enabled": True,
        "minrate_ng_data_rate_kbps": 12000,
        "roaming_assistant_na_enabled": False,
        "roaming_assistant_na_rssi": -75,
        "roaming_assistant_6e_enabled": True,
        "roaming_assistant_6e_rssi": -88,
        "bss_transition": True,
        "fast_roaming_enabled": False,
        "rrm_enabled": True,
        "pmf_mode": "required",
        "wpa3_support": True,
        **CANARIES,
    }
    return [
        {**base, "_id": "wlan-4353", "name": "Home"},
        {
            **base,
            "_id": "wlan-0889",
            "name": "Home Legacy",
            "wlan_bands": ["2g"],
            "b_supported": True,
            "minrate_ng_enabled": False,
            "bss_transition": False,
            "rrm_enabled": False,
            "pmf_mode": "optional",
        },
        {**base, "_id": "wlan-a79c", "name": "Home 2", "wlan_bands": ["5g"]},
        {**base, "_id": "wlan-ba91", "name": "Cameras", "wlan_bands": ["5g"]},
    ]


def healthy_wireless_stats() -> list[dict[str, Any]]:
    return [
        {
            "siteId": "classic-site-1",
            "deviceMac": mac,
            "series": [
                {
                    "timestamp": 1794365640000,
                    "duration": 300000,
                    "byRadioBand": [
                        {
                            "radioBand": "ng",
                            "rxBytes": 120_000.0,
                            "txBytes": 45_000.0,
                            "avgTotalCuPct": 22.5,
                        },
                        {
                            "radioBand": "na",
                            "rxBytes": 540_000.0,
                            "txBytes": 980_000.0,
                            "avgTotalCuPct": 11.2,
                        },
                    ],
                }
            ],
        }
        for mac in (AP1, AP2)
    ]


def inputs(**over) -> wd.Inputs:
    base = {
        "devices": devices(),
        "clients": fx("stat_sta")["data"],
        "now": NOW,
        "window_hours": 24,
        "radio_window": fx("wifi_stats_radios")["radio_details"],
        "client_window": fx("wifi_stats_details")["client_details"],
        "connectivity": fx("wifi_connectivity"),
        "neighbors": fx("stat_rogueap")["data"],
        "wlans": wlans(),
        "radio_ai": fx("rest_setting_radio_ai")["data"][0],
        "channel_plan": fx("rest_channelplan")["data"],
        "channels": fx("stat_current_channel")["data"][0],
        "spectrum": fx("stat_spectrum_scan")["data"],
        "wireless_stats": healthy_wireless_stats(),
    }
    base.update(over)
    return wd.Inputs(**base)


def run(**over):
    limits = wd.validate_thresholds(over.pop("thresholds", None))
    return wd.analyse(inputs(**over), limits)


def by_rule(report, rule):
    return [f for f in report["findings"] if f["rule"] == rule]


def sta_by_name(name):
    return next(c for c in fx("stat_sta")["data"] if c.get("name") == name)


# --- geometry -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "band,channel,width,ext,expected",
    [
        ("na", 60, 160, None, (5170, 5330)),  # 160 MHz on primary 60 spans channels 36 to 64
        ("na", 112, 80, None, (5490, 5570)),  # 80 MHz on primary 112 spans channels 100 to 112
        ("na", 100, 160, None, (5490, 5650)),
        ("na", 36, 20, None, (5170, 5190)),
        ("ng", 1, 20, None, (2402, 2422)),
        ("ng", 1, 40, 1, (2402, 2442)),
        ("6e", 69, 160, None, (6265, 6425)),
        ("6e", 37, 80, None, (6105, 6185)),
    ],
)
def test_occupied_span_uses_primary_channel_and_width(band, channel, width, ext, expected):
    assert wd.occupied_span(band, channel, width, ext) == expected


@pytest.mark.parametrize("band,channel", [("zz", 1), ("na", None), ("na", "x")])
def test_occupied_span_is_none_for_unknown_input(band, channel):
    assert wd.occupied_span(band, channel, 20) is None


# --- offline APs, key material, composition ---------------------------------------------


def test_offline_ap_is_reported_and_not_counted_as_checked():
    report = run()
    assert report["summary"]["accessPointsChecked"] == 2
    assert report["summary"]["accessPointsNotAssessed"] == 1
    assert report["summary"]["radiosChecked"] == 6
    [finding] = by_rule(report, "ap_offline")
    assert finding["subject"]["name"] == "ap-three"
    assert finding["evidence"]["disconnected_at"] == "2026-08-15T21:36:55Z"
    assert finding["evidence"]["offline_days"] == 87.2
    offline = next(a for a in report["accessPoints"] if a["mac"] == AP3)
    assert offline["online"] is False and offline["radios"] == []


def test_result_never_carries_key_material_or_upstream_bodies():
    report = run()
    text = json.dumps(report)
    for value in CANARIES.values():
        assert value not in text
    forbidden = ("authkey", "syslog_key", "vwirekey", "guest_token", "passphrase", "iapp_key")

    def walk(node):
        if isinstance(node, dict):
            for key, child in node.items():
                assert not any(word in key.lower() for word in forbidden), key
                walk(child)
        elif isinstance(node, list):
            for child in node:
                walk(child)

    walk(report)
    assert set(report) == {"summary", "findings", "skipped", "notAssessed", "accessPoints"}


# --- existing rules, corrected ----------------------------------------------------------


def test_high_power_overlap_sees_different_widths_on_overlapping_channels():
    devs = devices()
    devs[0]["radio_table_stats"][1].update(channel=100, bw=160, tx_power=24)
    devs[1]["radio_table_stats"][1].update(channel=112, bw=80, tx_power=24)
    [finding] = by_rule(run(devices=devs), "high_power_co_channel")
    assert finding["subject"] == {"type": "radio_pair", "band": "na"}
    assert {r["name"] for r in finding["evidence"]["radios"]} == {"ap-one", "ap-two"}
    # the same radios on separate blocks do not overlap
    devs[1]["radio_table_stats"][1].update(channel=149, bw=80)
    assert by_rule(run(devices=devs), "high_power_co_channel") == []
    # a lower power is never reported
    devs[1]["radio_table_stats"][1].update(channel=112, bw=80, tx_power=10)
    assert by_rule(run(devices=devs), "high_power_co_channel") == []


def test_high_power_overlap_on_24ghz_uses_channel_distance():
    devs = devices()
    devs[0]["radio_table_stats"][0].update(channel=1, bw=20, tx_power=22, extchannel=None)
    devs[1]["radio_table_stats"][0].update(channel=4, bw=20, tx_power=22)
    assert len(by_rule(run(devices=devs), "high_power_co_channel")) == 1
    devs[1]["radio_table_stats"][0].update(channel=6)
    assert by_rule(run(devices=devs), "high_power_co_channel") == []


def test_non_standard_2ghz_channel():
    devs = devices()
    devs[1]["radio_table_stats"][0]["channel"] = 4
    [finding] = by_rule(run(devices=devs), "non_standard_2ghz_channel")
    assert finding["evidence"]["channel"] == 4


def test_sticky_threshold_follows_the_ssid_roaming_assistant_per_band():
    sta = copy.deepcopy(sta_by_name("Client 01"))
    sta.update(
        is_wired=False, radio="6e", essid="Home", ap_mac=AP1, signal=-82, rssi=10, uptime=4000
    )
    report = run(clients=[sta])
    assert by_rule(report, "sticky_client") == []  # -82 is better than the 6 GHz setting, -88
    sta["signal"] = -90
    [finding] = by_rule(run(clients=[sta]), "sticky_client")
    ev = finding["evidence"]
    assert ev["threshold_dbm"] == -88 and "roaming_assistant_6e_rssi" in ev["threshold_basis"]
    assert {a["name"] for a in ev["other_aps_with_same_ssid_and_band"]} == {"ap-two"}
    # an explicit threshold overrides the setting
    sta["signal"] = -70
    report = run(clients=[sta], thresholds={"sticky_rssi_dbm": -65})
    assert by_rule(report, "sticky_client")[0]["evidence"]["threshold_basis"].startswith(
        "thresholds"
    )


def test_sticky_client_is_skipped_when_its_snr_is_fine():
    sta = copy.deepcopy(sta_by_name("Client 01"))
    sta.update(is_wired=False, radio="na", essid="Home", ap_mac=AP1, signal=-79, uptime=4000)
    sta["rssi"] = 40
    assert by_rule(run(clients=[sta]), "sticky_client") == []
    sta["rssi"] = 12
    assert len(by_rule(run(clients=[sta]), "sticky_client")) == 1


def test_high_tx_retries_uses_the_window_average_per_band():
    report = run()
    assert by_rule(report, "high_tx_retries") == []  # 11.7 and 16.7 are normal on 2.4 GHz
    [finding] = by_rule(run(thresholds={"high_tx_retries_pct_2ghz": 15}), "high_tx_retries")
    assert finding["evidence"]["basis"] == "24 h average"
    assert finding["evidence"]["tx_retries_pct"] == 16.7
    assert "get_wifi_stats" in finding["recommendation"]
    assert "get_device_tx_retries" not in finding["recommendation"]
    # without the window the snapshot is used
    devs = devices()
    devs[0]["radio_table_stats"][0]["tx_retries_pct"] = 40.0
    report = run(devices=devs, radio_window=None, unavailable={"wifi-stats/radios": "boom"})
    [finding] = by_rule(report, "high_tx_retries")
    assert finding["evidence"]["basis"] == "current snapshot"


def test_dual_5ghz_radios_are_matched_to_their_own_window_by_interface_name():
    ap = _ap(
        AP1,
        "ap-dual-5g",
        [
            _radio("ng", "wifi0", 1, 20, 14),
            _radio("na", "wifi1", 36, 80, 17),
            _radio("na", "wifi2", 149, 80, 17),
        ],
    )
    for stat, entry in zip(ap["radio_table_stats"], ap["radio_table"], strict=True):
        stat["name"] = entry["name"]
    window = [
        {"device_mac": AP1, "radio_name": name, "tx_retries_percentage": pct}
        for name, pct in (("wifi0", 1), ("wifi1", 90), ("wifi2", 2))
    ]
    [finding] = by_rule(run(devices=[ap], radio_window=window), "high_tx_retries")
    assert finding["evidence"]["channel"] == 36
    # Without interface names nothing says which 5 GHz radio a window row belongs to.
    for stat in ap["radio_table_stats"]:
        stat.pop("name", None)
    assert by_rule(run(devices=[ap], radio_window=window), "high_tx_retries") == []


# --- new rules, on the recorded shapes --------------------------------------------------


def test_connection_failures_name_the_stage_client_and_ssid():
    report = run()
    found = {
        (f["subject"].get("name"), f["evidence"].get("stage")): f
        for f in by_rule(report, "connection_failures")
        if f["subject"]["type"] == "client"
    }
    ac = found[("name-0002", "authentication")]
    assert ac["evidence"]["failed_attempts"] == 20
    assert ac["evidence"]["failure_reasons"] == {"WPA_AUTHENTICATION_FAILURE": 20}
    assert ac["evidence"]["ssid"] == "Home Legacy"
    assert ("name-0003", "authentication") in found
    # one failure is below the threshold: a single DHCP timeout or one auth failure is noise
    assert ("name-0002", "dhcp") not in found and ("name-0004", "authentication") not in found
    [site] = [f for f in by_rule(report, "connection_failures") if f["subject"]["type"] == "site"]
    assert site["evidence"]["success_ratio_pct"] == 88
    assert site["evidence"]["stage_ratios_pct"]["dhcp"] == 88


def test_radio_window_health_flags_the_busy_24ghz_radio_only():
    [finding] = by_rule(run(), "radio_window_health")
    assert finding["subject"]["name"] == "ap-one" and finding["subject"]["band"] == "ng"
    ev = finding["evidence"]
    assert ev["utilization_avg_pct"] == 55.9 and ev["interference_avg_pct"] == 29.4
    assert ev["window_hours"] == 24
    assert len(by_rule(run(thresholds={"high_utilization_pct": 40}), "radio_window_health")) == 2


def test_neighbor_co_channel_counts_only_strong_recent_foreign_networks():
    neighbors = [
        {
            "ap_mac": AP2,
            "band": "ng",
            "channel": 11,
            "bw": 20,
            "signal": -60 - i,
            "last_seen": NOW - 60,
            "bssid": f"02:00:5e:00:09:{i:02x}",
            "essid": f"Neighbor-{i}",
        }
        for i in range(6)
    ]
    own = {**neighbors[0], "bssid": devices()[1]["vap_table"][0]["bssid"]}
    stale = {**neighbors[1], "bssid": "02:00:5e:00:09:aa", "last_seen": NOW - 7200}
    weak = {**neighbors[2], "bssid": "02:00:5e:00:09:bb", "signal": -90}
    other_ch = {**neighbors[3], "bssid": "02:00:5e:00:09:cc", "channel": 1}
    report = run(neighbors=[*neighbors[2:], own, stale, weak, other_ch])
    assert by_rule(report, "neighbor_co_channel") == []  # four strong neighbours are below five
    report = run(neighbors=[*neighbors, own, stale, weak, other_ch])
    [finding] = by_rule(report, "neighbor_co_channel")
    assert finding["subject"]["name"] == "ap-two"
    assert finding["evidence"]["strong_neighbors"] == 6
    assert finding["evidence"]["strongest"][0]["signal_dbm"] == -60


def test_neighbor_rule_on_the_recorded_sample_is_quiet_with_defaults():
    # the real sample is mostly weak or stale neighbours: the recency and strength filters
    # keep it from reporting hundreds of channel-1 networks
    assert by_rule(run(), "neighbor_co_channel") == []


def test_spectrum_scan_quality_flags_old_and_implausible_scans_only():
    report = run()
    [finding] = by_rule(report, "spectrum_scan_quality")
    assert finding["subject"]["mac"] == AP3 and finding["evidence"]["ap_offline"] is True
    assert finding["evidence"]["implausible_rows"] == 4  # -21 dBm x3 and +1 dBm
    assert finding["evidence"]["age_hours"] > 2000
    assert any("other_bss_count" in s["reason"] for s in report["skipped"])
    fresh = run(thresholds={"max_spectrum_scan_age_hours": 1})
    assert {f["subject"]["mac"] for f in by_rule(fresh, "spectrum_scan_quality")} == {AP1, AP3}


def test_weak_snr_clients_use_the_snr_field():
    names = {f["subject"]["name"] for f in by_rule(run(), "weak_snr_clients")}
    expected = {
        c["name"]
        for c in fx("stat_sta")["data"]
        if c.get("is_wired") is False and c.get("rssi") is not None and c["rssi"] <= 15
    }
    assert names == expected and expected


def test_band_fit_names_a_client_held_on_a_weak_band_that_the_ssid_could_leave():
    report = run()
    found = by_rule(report, "band_fit")
    assert found
    for finding in found:
        ev = finding["evidence"]
        assert ev["band"] in ("6e", "na") and ev["snr_db"] <= 15
        assert (
            "ng" in ev["other_bands_offered_by_ssid"] or "na" in ev["other_bands_offered_by_ssid"]
        )
        assert "does not say whether the client supports" in ev["note"]


def test_airtime_hog_needs_a_big_share_at_a_low_rate():
    [finding] = by_rule(run(), "airtime_hog")
    assert finding["evidence"]["traffic_share_pct"] == 20
    assert finding["evidence"]["common_link_rate_mbps"] == 72.1
    # a camera with a similar share at 433 Mbps is not a hog
    assert all(f["subject"]["name"] != "Client 21" for f in by_rule(run(), "airtime_hog"))


def test_roam_churn_uses_the_window_roam_count():
    found = {f["evidence"]["roams"] for f in by_rule(run(), "roam_churn")}
    assert found == {12, 15}
    assert {8} == {
        f["evidence"]["roams"]
        for f in by_rule(run(thresholds={"roam_churn_count": 8}), "roam_churn")
    } - found


def test_client_retries_and_experience():
    report = run()
    assert by_rule(report, "client_retries") == []  # the recorded clients stay under 25 percent
    # at 20 percent, the client with 17,870 attempts qualifies and the one with 359 is too quiet
    [retry] = by_rule(run(thresholds={"high_client_retries_pct": 20}), "client_retries")
    assert retry["evidence"]["tx_retries_pct"] == 21.1
    assert by_rule(report, "client_experience") == []
    clients = fx("stat_sta")["data"]
    clients[0].update(is_wired=False, satisfaction=31, satisfaction_reason=2048, anomalies=1)
    [finding] = by_rule(run(clients=clients), "client_experience")
    assert finding["evidence"]["satisfaction"] == 31
    assert finding["evidence"]["satisfaction_reason_code"] == 2048


def test_ap_uplink_bottleneck_compares_uplink_speed_with_client_link_rates():
    clients = fx("stat_sta")["data"]
    fast = next(c for c in clients if c.get("is_wired") is False and c.get("ap_mac") == AP1)
    fast.update(tx_rate=2594100)
    found = {f["subject"]["name"]: f for f in by_rule(run(clients=clients), "ap_uplink_bottleneck")}
    assert found["ap-one"]["severity"] == "info"
    assert found["ap-one"]["evidence"]["fastest_client_link_rate_mbps"] == 2594.1
    assert found["ap-one"]["evidence"]["uplink_speed_mbps"] == 1000
    # a link rate under the uplink speed is not a bottleneck
    for client in clients:
        client.update(tx_rate=300000, rx_rate=300000)
    assert by_rule(run(clients=clients), "ap_uplink_bottleneck") == []
    devs = devices()
    devs[1]["uplink"]["rx_errors"] = 7
    found = by_rule(run(devices=devs), "ap_uplink_bottleneck")
    assert any(f["severity"] == "warning" and f["subject"]["name"] == "ap-two" for f in found)


def test_band_load_reports_the_24ghz_share_and_ap_imbalance():
    [site] = by_rule(run(), "band_load")
    wireless = [c for c in fx("stat_sta")["data"] if c.get("is_wired") is False]
    assert site["evidence"]["wireless_clients"] == len(wireless)
    assert site["evidence"]["clients_on_2ghz"] == sum(1 for c in wireless if c["radio"] == "ng")
    assert by_rule(run(thresholds={"max_2ghz_client_share_pct": 90}), "band_load") == []
    skewed = [{**c, "ap_mac": AP1} for c in wireless]
    found = by_rule(run(clients=skewed), "band_load")
    assert any("clients_per_ap" in f["evidence"] for f in found)


def test_channel_width_policy_flags_wide_24ghz_and_widths_over_the_site_policy():
    found = {
        (f["subject"]["name"], f["subject"]["band"]): f
        for f in by_rule(run(), "channel_width_policy")
    }
    assert ("ap-one", "ng") in found  # 40 MHz on 2.4 GHz
    na = found[("ap-one", "na")]
    assert na["evidence"]["allowed_widths_mhz"] == [20, 40]
    assert na["evidence"]["dfs_channel"] is True  # channel 60 is in the DFS range
    assert na["evidence"]["channel_ai_auto_enabled"] is False
    assert ("ap-two", "na") in found  # 80 MHz is wider than the policy
    assert ("ap-two", "ng") not in found


def test_channel_flap_reports_changes_in_the_window_and_dfs_moves():
    found = {
        (f["subject"]["name"], f["subject"]["radio"]): f for f in by_rule(run(), "channel_flap")
    }
    five = found[("ap-one", "wifi1")]
    assert five["evidence"]["changes"] == [
        {"on": "2026-11-09T09:04:26Z", "from": 100, "to": 60, "width_mhz": 160}
    ]
    assert five["evidence"]["latest_channel_is_dfs"] is True and five["severity"] == "info"
    assert ("ap-two", "wifi1") in found
    quiet = run(thresholds={"flap_window_days": 1})
    assert by_rule(quiet, "channel_flap") == []
    loud = run(thresholds={"flap_window_days": 90, "flap_min_changes": 2})
    assert any(f["severity"] == "warning" for f in by_rule(loud, "channel_flap"))


def test_wlan_config_audit_gives_advice_per_ssid_without_secrets():
    [finding] = by_rule(run(), "wlan_config_audit")
    assert finding["subject"]["name"] == "Home Legacy"
    checks = {i["check"] for i in finding["evidence"]["issues"]}
    assert checks == {"b_supported", "minrate_ng", "bss_transition", "rrm_enabled"}
    assert "passphrase" not in json.dumps(finding)
    # a disabled SSID is not audited
    disabled = wlans()
    disabled[1]["enabled"] = False
    assert by_rule(run(wlans=disabled), "wlan_config_audit") == []
    # 6 GHz without WPA3 is called out
    six = wlans()
    six[0]["wpa3_support"] = False
    [finding] = [
        f for f in by_rule(run(wlans=six), "wlan_config_audit") if f["subject"]["name"] == "Home"
    ]
    assert [i["check"] for i in finding["evidence"]["issues"]] == ["wpa3_support"]


# --- not assessed, never guessed ----------------------------------------------------------


def test_a_missing_read_is_not_assessed_and_never_a_finding():
    none = {
        "radio_window": None,
        "client_window": None,
        "connectivity": None,
        "neighbors": None,
        "wlans": None,
        "radio_ai": None,
        "channel_plan": None,
        "channels": None,
        "spectrum": None,
        "wireless_stats": None,
        "unavailable": {"wifi-connectivity": "HTTP 404"},
    }
    report = run(**none)
    assert set(report["notAssessed"]) >= {
        "radio_window_health",
        "hung_5ghz_radio",
        "connection_failures",
        "neighbor_co_channel",
        "spectrum_scan_quality",
        "channel_width_policy",
        "channel_flap",
        "wlan_config_audit",
        "band_fit",
        "airtime_hog",
        "roam_churn",
    }
    reason = next(s["reason"] for s in report["skipped"] if s["rule"] == "connection_failures")
    assert reason == "not assessed: wifi-connectivity unavailable (HTTP 404)"
    assert not set(report["summary"]["byRule"]) & {"connection_failures", "channel_flap"}


def test_a_site_without_the_fields_is_not_assessed():
    bare = {"_id": "a", "mac": AP1, "name": "bare", "type": "uap", "radio_table_stats": []}
    report = run(devices=[bare], clients=[])
    assert {"high_power_co_channel", "non_standard_2ghz_channel", "sticky_client"} <= set(
        report["notAssessed"]
    )
    assert by_rule(report, "high_power_co_channel") == []


def test_clean_site_has_no_findings():
    devs = [
        _ap(AP1, "a", [_radio("ng", "wifi0", 1, 20, 10), _radio("na", "wifi1", 36, 80, 14)]),
        _ap(AP2, "b", [_radio("ng", "wifi0", 6, 20, 10), _radio("na", "wifi1", 149, 80, 14)]),
    ]
    quiet = {
        "devices": devs,
        "clients": [],
        "radio_window": [],
        "client_window": [],
        "connectivity": {"attempts": {"success_ratio": 100}, "event_groups": []},
        "neighbors": [],
        "wlans": [],
        "radio_ai": {"ht_modes_na": ["20", "40", "80"], "ht_modes_ng": ["20"]},
        "channel_plan": [],
        "channels": {},
        "spectrum": [],
    }
    report = run(**quiet)
    assert report["findings"] == [], report["findings"]
    assert report["summary"]["clean"] is True and report["summary"]["accessPointsChecked"] == 2


# --- every rule is accounted for ------------------------------------------------------------

QUIET_RULES = {
    "high_power_co_channel",
    "non_standard_2ghz_channel",
    "high_tx_retries",
    "hung_5ghz_radio",
    "neighbor_co_channel",
    "client_retries",
    "client_experience",
}


def _accounted(report):
    """byRule and notAssessed must split the 21 rules: no rule missing, none in both."""
    by_rule, not_assessed = set(report["summary"]["byRule"]), set(report["notAssessed"])
    assert len(wd.RULES) == 21
    assert by_rule | not_assessed == set(wd.RULES), set(wd.RULES) - (by_rule | not_assessed)
    assert not by_rule & not_assessed, by_rule & not_assessed
    for rule, count in report["summary"]["byRule"].items():
        assert count == len(by_rule_findings(report, rule)), rule


def by_rule_findings(report, rule):
    return [f for f in report["findings"] if f["rule"] == rule]


def test_a_rule_that_ran_and_found_nothing_is_listed_with_a_zero_count():
    # on this fixture six rules run and find nothing: they must not vanish from the summary
    report = run()
    _accounted(report)
    assert report["notAssessed"] == []
    for rule in QUIET_RULES:
        assert report["summary"]["byRule"][rule] == 0, rule
    assert report["summary"]["byRule"]["ap_offline"] == 1
    # the listing follows the rule order, so a caller reads it the same way every time
    assert list(report["summary"]["byRule"]) == list(wd.RULES)


def test_the_split_holds_when_reads_are_missing_and_on_a_clean_site():
    none = {
        "radio_window": None,
        "client_window": None,
        "connectivity": None,
        "neighbors": None,
        "wlans": None,
        "radio_ai": None,
        "channel_plan": None,
        "channels": None,
        "spectrum": None,
        "wireless_stats": None,
    }
    partial = run(**none)
    _accounted(partial)
    assert partial["notAssessed"] and partial["summary"]["byRule"]
    bare = {"_id": "a", "mac": AP1, "name": "bare", "type": "uap", "radio_table_stats": []}
    _accounted(run(devices=[bare], clients=[], **none))
    clean = run(
        devices=[
            _ap(AP1, "a", [_radio("ng", "wifi0", 1, 20, 10), _radio("na", "wifi1", 36, 80, 14)])
        ],
        clients=[],
        radio_window=[],
        client_window=[],
        connectivity={"attempts": {"success_ratio": 100}, "event_groups": []},
        neighbors=[],
        wlans=[],
        radio_ai={"ht_modes_na": ["20", "40", "80"], "ht_modes_ng": ["20"]},
        channel_plan=[],
        channels={},
        spectrum=[],
    )
    _accounted(clean)
    assert clean["summary"]["clean"] is True
    assert all(
        count == 0
        for rule, count in clean["summary"]["byRule"].items()
        if rule not in clean["notAssessed"]
    )


async def test_the_tool_result_accounts_for_every_rule():
    out = await wd._diagnose_wifi(_Client(), _Registry(), "console", "Default", now=NOW)
    _accounted(out)
    assert {r for r, n in out["summary"]["byRule"].items() if n == 0} == QUIET_RULES


SCOPED_TO_APS = {
    "channel_width_policy",
    "high_tx_retries",
    "radio_window_health",
    "hung_5ghz_radio",
    "neighbor_co_channel",
    "ap_uplink_bottleneck",
}


def _assert_not_examined(report):
    _accounted(report)
    assert SCOPED_TO_APS <= set(report["notAssessed"]), SCOPED_TO_APS - set(report["notAssessed"])
    assert not SCOPED_TO_APS & set(report["summary"]["byRule"])
    reasons = {s["rule"]: s["reason"] for s in report["skipped"] if s["rule"] in SCOPED_TO_APS}
    assert all(r.startswith("not assessed: no ") for r in reasons.values()), reasons
    assert set(reasons) == SCOPED_TO_APS


def test_a_site_whose_aps_are_all_offline_does_not_report_radio_rules_as_clean():
    offline = [d for d in devices() if d.get("mac") == AP3]
    assert offline and offline[0]["state"] == 0
    report = run(devices=offline)
    assert report["summary"]["accessPointsChecked"] == 0
    assert report["summary"]["radiosChecked"] == 0
    _assert_not_examined(report)
    assert report["summary"]["byRule"]["ap_offline"] == 1  # the offline AP itself was examined


def test_a_site_with_no_devices_does_not_report_radio_rules_as_clean():
    report = run(devices=[], clients=[])
    assert report["summary"]["radiosChecked"] == 0
    _assert_not_examined(report)


def test_a_zero_means_the_rule_examined_something_and_found_nothing():
    report = run()
    zero = {rule for rule, n in report["summary"]["byRule"].items() if n == 0}
    assert zero == QUIET_RULES
    assert report["summary"]["radiosChecked"] > 0 and report["summary"]["accessPointsChecked"] > 0
    assert not SCOPED_TO_APS & set(report["notAssessed"])


# --- validation, tool wiring ------------------------------------------------------------


@pytest.mark.parametrize(
    "overrides,match",
    [
        ({"weak_snr_db": "x"}, "'weak_snr_db' must be a number"),
        ({"weak_snr_db": True}, "'weak_snr_db' must be a number"),
        ({"weak_snr_db": 101}, "'weak_snr_db' must be between"),
        ({"high_tx_power_dbm": -1}, "'high_tx_power_dbm' must be between"),
        ({"flap_min_changes": 0}, "'flap_min_changes' must be between"),
        ("nope", "'thresholds' must be an object"),
    ],
)
def test_invalid_thresholds_name_the_threshold(overrides, match):
    with pytest.raises(ValueError, match=match):
        wd.validate_thresholds(overrides)


async def test_every_threshold_default_is_inside_its_range_and_documented():
    tools = {t.name: t for t in await server.mcp.list_tools()}
    doc = " ".join(
        tools["diagnose_wifi"].parameters["properties"]["thresholds"]["description"].split()
    )
    for name, (default, low, high) in wd.THRESHOLD_SPECS.items():
        assert default is None or low <= default <= high
        assert name in doc


@pytest.mark.parametrize("value", [0, 169, "24", True, 1.5])
def test_window_hours_is_validated(value):
    with pytest.raises(ValueError, match="'window_hours'"):
        wd.validate_window_hours(value)


class _Registry:
    async def resolve_key_for_host(self, host):
        return None

    async def resolve_host_id(self, host, key=None):
        return "HOST1"

    async def resolve_site_slug(self, site, host_id, key=None):
        return "default"


ROUTES = {
    "/stat/device": lambda: {"meta": {"rc": "ok"}, "data": devices()},
    "/stat/sta": lambda: fx("stat_sta"),
    "/wifi-stats/radios": lambda: fx("wifi_stats_radios"),
    "/wifi-stats/details": lambda: fx("wifi_stats_details"),
    "/wifi-connectivity": lambda: fx("wifi_connectivity"),
    "/stat/rogueap": lambda: fx("stat_rogueap"),
    "/rest/wlanconf": lambda: {"meta": {"rc": "ok"}, "data": wlans()},
    "/rest/setting/radio_ai": lambda: fx("rest_setting_radio_ai"),
    "/rest/channelplan": lambda: fx("rest_channelplan"),
    "/stat/current-channel": lambda: fx("stat_current_channel"),
    "/stat/spectrum-scan": lambda: fx("stat_spectrum_scan"),
    "/stats/recent/series": healthy_wireless_stats,
}


class _Client:
    def __init__(self, fail=()):
        self.paths: list[str] = []
        self.params: list[Any] = []
        self.fail = set(fail)

    async def get(self, path, key=None, params=None, **kwargs):
        self.paths.append(path)
        self.params.append(params)
        for suffix, body in ROUTES.items():
            if path.endswith(suffix):
                if suffix in self.fail:
                    raise RuntimeError("upstream said no")
                return body()
        raise AssertionError(f"unexpected read {path}")


async def test_tool_reads_twelve_get_routes_in_order_and_returns_only_used_fields():
    fake = _Client()
    out = await wd._diagnose_wifi(fake, _Registry(), "console", "Default", now=NOW)
    assert [
        p.split("/site/")[-1].split("/api/s/")[-1].split("default/")[-1].split("/v2/api/")[-1]
        for p in fake.paths
    ] == [
        "stat/device",
        "stat/sta",
        "wifi-stats/radios",
        "wifi-stats/details",
        "wifi-connectivity",
        "stat/rogueap",
        "rest/wlanconf",
        "rest/setting/radio_ai",
        "rest/channelplan",
        "stat/current-channel",
        "stat/spectrum-scan",
        "stats/recent/series",
    ]
    assert fake.params[-1] == {
        "schema": "wirelessBySiteByDevice",
        "period": "DAY",
        "projection": "nested(byRadioBand(values(rxBytes,txBytes,avgTotalCuPct)))",
    }
    assert out["readOnly"] is True and out["windowHours"] == 24
    assert [s["status"] for s in out["sources"]] == ["read"] * 12
    assert "data" not in out and "_clientsResponse" not in out
    for value in CANARIES.values():
        assert value not in json.dumps(out)
    stats_params = fake.params[2]
    assert stats_params["end"] - stats_params["start"] == 24 * 3_600_000
    assert out["summary"]["accessPointsChecked"] == 2
    assert out["thresholds"]["weak_snr_db"] == 15


async def test_an_optional_read_that_fails_is_listed_not_fatal():
    fake = _Client(fail={"/wifi-connectivity", "/stat/spectrum-scan"})
    out = await wd._diagnose_wifi(fake, _Registry(), "console", "Default", now=NOW)
    statuses = {s["route"]: s for s in out["sources"]}
    assert statuses["wifi-connectivity"]["status"] == "unavailable"
    # CD-L12: optional-source reasons name the failure class, never the upstream body.
    assert (
        statuses["wifi-connectivity"]["reason"] == "RuntimeError: optional source unavailable"
        and "upstream said no" not in statuses["wifi-connectivity"]["reason"]
    )
    assert {"connection_failures", "spectrum_scan_quality"} <= set(out["notAssessed"])
    assert by_rule(out, "radio_window_health")


async def test_a_failing_required_read_raises():
    with pytest.raises(RuntimeError, match="upstream said no"):
        await wd._diagnose_wifi(_Client(fail={"/stat/sta"}), _Registry(), "console", "Default")


async def test_an_unknown_threshold_name_is_ignored_and_reported():
    out = await wd._diagnose_wifi(
        _Client(), _Registry(), "console", "Default", thresholds={"weak_snr_dbb": 30}, now=NOW
    )
    assert out["thresholds"]["weak_snr_db"] == 15
    assert len(out["warnings"]) == 1 and "'weak_snr_dbb'" in out["warnings"][0]
    clean = await wd._diagnose_wifi(_Client(), _Registry(), "console", "Default", now=NOW)
    assert clean["warnings"] == []


async def test_invalid_input_makes_no_request():
    fake = _Client()
    with pytest.raises(ValueError, match="'weak_snr_db' must be between"):
        await wd._diagnose_wifi(
            fake, _Registry(), "console", "Default", thresholds={"weak_snr_db": 500}
        )
    with pytest.raises(ValueError, match="'window_hours'"):
        await wd._diagnose_wifi(fake, _Registry(), "console", "Default", window_hours=0)
    with pytest.raises(ValueError, match="'site'"):
        await wd._diagnose_wifi(fake, _Registry(), "console", " ")
    assert fake.paths == []


async def test_unexpected_shape_raises_with_the_shape_received():
    class Bad(_Client):
        async def get(self, path, key=None, **kwargs):
            return {"meta": {"rc": "ok"}, "data": "nope"}

    with pytest.raises(Exception, match="/stat/device"):
        await wd._diagnose_wifi(Bad(), _Registry(), "console", "Default")


async def test_tool_is_registered_read_only_and_every_property_is_described():
    tools = {t.name: t for t in await server.mcp.list_tools()}
    tool = tools["diagnose_wifi"]
    assert tool.annotations.readOnlyHint is True
    props = tool.parameters["properties"]
    assert set(props) == {"host", "site", "thresholds", "window_hours"}
    assert all(props[name].get("description") for name in props)


async def test_owned_host_routes_every_read_to_the_second_key(
    monkeypatch, multikey_client, multikey_registry
):
    up = uh.FakeUpstream(hosts_by_key={"k-alpha": [], "k-beta": [copy.deepcopy(uh.HOST_RECORD)]})
    original = up._generic

    def serve(req):
        for suffix, body in ROUTES.items():
            if req.url.path.endswith(suffix):
                return body()
        return original(req)

    monkeypatch.setattr(up, "_generic", serve)

    async def http_session(key):
        if key.label not in multikey_client._clients:
            multikey_client._clients[key.label] = httpx.AsyncClient(
                base_url=multikey_client._settings.api_base_url,
                headers={"X-API-KEY": key.key},
                transport=httpx.MockTransport(up),
            )
        return multikey_client._clients[key.label]

    monkeypatch.setattr(multikey_client, "_get_client", http_session)
    out = await wd._diagnose_wifi(multikey_client, multikey_registry, uh.HOST, uh.SITE, now=NOW)
    assert out["summary"]["accessPointsChecked"] == 2
    nonresolution = [s for s in up.served if not s.resolution]
    assert len(nonresolution) >= 11 and all(s.api_key == "k-beta" for s in nonresolution)
    assert all(s.method == "GET" for s in nonresolution)
    await multikey_client.close()


# ---------------------------------------------------------------------------
# C1: optional-source status is actionable without upstream body disclosure.


@pytest.mark.parametrize("status", [403, 500])
async def test_optional_failure_keeps_status_not_body(status):
    reasons = {}
    error = UniFiConnectionError("upstream-private-body", status=status)
    assert await wifi._optional(reasons, "rest/wlanconf", AsyncMock(side_effect=error)) is None
    assert (
        reasons["rest/wlanconf"]
        == f"UniFiConnectionError (HTTP {status}): optional source unavailable"
    )
    assert "upstream-private-body" not in reasons["rest/wlanconf"]


@pytest.mark.parametrize("status", [None, True, "403"])
async def test_optional_failure_without_integer_status_stays_body_free(status):
    reasons = {}
    error = UniFiConnectionError("upstream-private-body", status=status)
    await wifi._optional(reasons, "rest/wlanconf", AsyncMock(side_effect=error))
    assert reasons["rest/wlanconf"] == "UniFiConnectionError: optional source unavailable"


async def test_http_status_enum_is_preserved():
    from http import HTTPStatus

    reasons = {}
    error = UniFiConnectionError("upstream-private-body", status=HTTPStatus.FORBIDDEN)
    await wifi._optional(reasons, "rest/wlanconf", AsyncMock(side_effect=error))
    assert (
        reasons["rest/wlanconf"] == "UniFiConnectionError (HTTP 403): optional source unavailable"
    )


# ---------------------------------------------------------------------------
# diagnose_wifi review fixes: band advice, not-assessed rules, sentence case, width wording.


_EPRE_NOW = 1_763_800_000.0
AP_MAC = "02:00:5e:00:00:b1"


def _epre_ap(*radios: dict[str, Any], uplink: dict[str, Any] | None = None) -> dict[str, Any]:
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
            devices=devices if devices is not None else [_epre_ap(FIVE)],
            clients=clients if clients is not None else [],
            now=_EPRE_NOW,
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
    assert _not_assessed(_run(devices=[_epre_ap(no_bw)], radio_ai={}), "channel_width_policy")
    assert _run(radio_ai={})["summary"]["byRule"]["channel_width_policy"] == 0


def test_ap_uplink_bottleneck_without_uplink_fields_is_not_assessed():
    assert _not_assessed(_run(clients=[_sta()]), "ap_uplink_bottleneck")
    up = _epre_ap(FIVE, uplink={"speed": 1000, "max_speed": 1000})
    assert _run(devices=[up])["summary"]["byRule"]["ap_uplink_bottleneck"] == 0
    errs = _epre_ap(FIVE, uplink={"rx_errors": 0})
    assert _run(devices=[errs])["summary"]["byRule"]["ap_uplink_bottleneck"] == 0


# 3. sentence case keeps units and names


def test_recommendations_keep_units_and_names_in_their_case():
    ng = {"radio": "ng", "channel": 6, "bw": 40}
    ap = _epre_ap(ng, uplink={"speed": 100, "max_speed": 1000})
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
    report = _run(devices=[_epre_ap(radio)], radio_ai={}, channels={"channels_na_dfs": [100]})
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
    report = _run(devices=[_epre_ap(radio)], radio_ai={"ht_modes_na": allowed})
    [finding] = _rule(report, "channel_width_policy")
    return finding["recommendation"]


def test_channel_width_policy_says_narrower_wider_or_outside():
    assert _width_text(20, ["40", "80"]).startswith("20 MHz is narrower than the site's")
    assert _width_text(160, ["40", "80"]).startswith("160 MHz is wider than the site's")
    assert _width_text(40, ["20", "80"]).startswith("40 MHz is outside the site's")


# 5. hung 5 GHz radio detection (Network 11 wirelessBySiteByDevice)


def _wireless_series(mac, *, ng_rx=100_000.0, ng_tx=50_000.0, na_rx=0.0, na_tx=0.0, na_cu=0.0):
    na_row: dict[str, Any] = {"radioBand": "na", "rxBytes": na_rx, "txBytes": na_tx}
    if na_cu is not None:
        na_row["avgTotalCuPct"] = na_cu
    return [
        {
            "siteId": "classic-site-1",
            "deviceMac": mac,
            "series": [
                {
                    "timestamp": 1794365640000,
                    "duration": 300000,
                    "byRadioBand": [
                        {
                            "radioBand": "ng",
                            "rxBytes": ng_rx,
                            "txBytes": ng_tx,
                            "avgTotalCuPct": 30.0,
                        },
                        na_row,
                    ],
                }
            ],
        }
    ]


def test_hung_5ghz_radio_detected_with_low_utilization_and_when_cu_missing():
    # Low avgTotalCuPct (< 0.5%) + 0 bytes on 5 GHz + active 2.4 GHz -> flagged.
    report = run(wireless_stats=_wireless_series(AP1, na_rx=0.0, na_tx=0.0, na_cu=0.2))
    [finding] = by_rule(report, "hung_5ghz_radio")
    assert finding["severity"] == "warning"
    assert finding["subject"]["mac"] == AP1 and finding["subject"]["band"] == "na"
    assert finding["evidence"]["radio_5ghz_rx_bytes"] == 0.0
    assert finding["evidence"]["radio_5ghz_tx_bytes"] == 0.0
    assert finding["evidence"]["radio_5ghz_avg_total_cu_pct"] == 0.2
    assert finding["evidence"]["radio_24ghz_rx_bytes"] == 100_000.0

    # Missing avgTotalCuPct handled gracefully -> still flagged when traffic is 0.
    report_no_cu = run(wireless_stats=_wireless_series(AP1, na_rx=0.0, na_tx=0.0, na_cu=None))
    [finding_no_cu] = by_rule(report_no_cu, "hung_5ghz_radio")
    assert finding_no_cu["evidence"]["radio_5ghz_avg_total_cu_pct"] is None


def test_hung_5ghz_radio_healthy_5ghz_not_flagged():
    # Active 5 GHz traffic -> not flagged.
    report = run(wireless_stats=_wireless_series(AP1, na_rx=1024.0, na_tx=0.0, na_cu=0.1))
    assert by_rule(report, "hung_5ghz_radio") == []
    assert report["summary"]["byRule"]["hung_5ghz_radio"] == 0

    # 0 bytes but utilization >= 0.5% -> not flagged.
    report_cu = run(wireless_stats=_wireless_series(AP1, na_rx=0.0, na_tx=0.0, na_cu=0.5))
    assert by_rule(report_cu, "hung_5ghz_radio") == []

    # 2.4 GHz also idle (0 bytes) -> not flagged.
    report_idle = run(
        wireless_stats=_wireless_series(AP1, ng_rx=0.0, ng_tx=0.0, na_rx=0.0, na_tx=0.0, na_cu=0.0)
    )
    assert by_rule(report_idle, "hung_5ghz_radio") == []


async def test_hung_5ghz_radio_stats_unavailable_skipped_cleanly():
    fake = _Client(fail={"/stats/recent/series"})
    out = await wd._diagnose_wifi(fake, _Registry(), "console", "Default", now=NOW)
    statuses = {s["route"]: s for s in out["sources"]}
    assert statuses["stats/recent/series"]["status"] == "unavailable"
    assert "hung_5ghz_radio" in out["notAssessed"]
    assert "hung_5ghz_radio" not in out["summary"]["byRule"]
    assert by_rule(out, "hung_5ghz_radio") == []
    _accounted(out)


def test_hung_5ghz_radio_disabled_radio_not_flagged():
    # Case 1: radio_table_stats state is DISABLED.
    ap_state_disabled = _ap(
        AP1,
        "ap-one",
        [
            _radio("ng", "wifi0", 1, 20, 14),
            _radio("na", "wifi1", 36, 80, 17, state="DISABLED"),
        ],
    )
    assert (
        by_rule(
            run(devices=[ap_state_disabled], wireless_stats=_wireless_series(AP1)),
            "hung_5ghz_radio",
        )
        == []
    )

    # Case 2: radio_table marks enabled=False.
    ap_table_disabled = _ap(
        AP1,
        "ap-one",
        [_radio("ng", "wifi0", 1, 20, 14), _radio("na", "wifi1", 36, 80, 17)],
    )
    ap_table_disabled["radio_table"][1]["enabled"] = False
    assert (
        by_rule(
            run(devices=[ap_table_disabled], wireless_stats=_wireless_series(AP1)),
            "hung_5ghz_radio",
        )
        == []
    )

    # Case 3: radio_table tx_power_mode="disabled".
    ap_power_disabled = _ap(
        AP1,
        "ap-one",
        [_radio("ng", "wifi0", 1, 20, 14), _radio("na", "wifi1", 36, 80, 17)],
    )
    ap_power_disabled["radio_table"][1]["tx_power_mode"] = "disabled"
    assert (
        by_rule(
            run(devices=[ap_power_disabled], wireless_stats=_wireless_series(AP1)),
            "hung_5ghz_radio",
        )
        == []
    )

    # Case 4: all 5 GHz VAPs are down (up=False).
    ap_vap_down = _ap(
        AP1,
        "ap-one",
        [_radio("ng", "wifi0", 1, 20, 14), _radio("na", "wifi1", 36, 80, 17)],
    )
    for vap in ap_vap_down["vap_table"]:
        if vap["radio"] == "na":
            vap["up"] = False
    assert (
        by_rule(
            run(devices=[ap_vap_down], wireless_stats=_wireless_series(AP1)),
            "hung_5ghz_radio",
        )
        == []
    )


@pytest.mark.parametrize(
    "radios,stats",
    [
        ([_radio("ng", "wifi0", 1, 20, 14)], _wireless_series(AP1)),  # no 5 GHz radio
        (
            [_radio("ng", "wifi0", 1, 20, 14), _radio("na", "wifi1", 36, 80, 17, state="DISABLED")],
            _wireless_series(AP1),
        ),
        ([_radio("ng", "wifi0", 1, 20, 14), _radio("na", "wifi1", 36, 80, 17)], []),
    ],
    ids=["no-5ghz", "5ghz-disabled", "no-samples"],
)
def test_hung_5ghz_radio_with_nothing_to_examine_is_not_assessed(radios, stats):
    report = run(devices=[_ap(AP1, "ap-one", radios)], wireless_stats=stats)
    _accounted(report)
    assert "hung_5ghz_radio" in report["notAssessed"]


def test_hung_5ghz_radio_dual_5ghz_with_one_radio_disabled_is_still_checked():
    ap = _ap(
        AP1,
        "ap-dual-5g",
        [
            _radio("ng", "wifi0", 1, 20, 14),
            _radio("na", "wifi1", 36, 80, 17),
            _radio("na", "wifi2", 149, 80, 17),
        ],
    )
    for row, entry in zip(ap["radio_table_stats"], ap["radio_table"], strict=True):
        row["name"] = entry["name"]
    ap["radio_table"][1]["enabled"] = False
    report = run(devices=[ap], wireless_stats=_wireless_series(AP1))
    [finding] = by_rule(report, "hung_5ghz_radio")
    assert finding["evidence"]["channel_now"] == 149


def test_hung_5ghz_radio_reports_the_observed_window_not_the_requested_one():
    stats = _wireless_series(AP1)
    first = stats[0]["series"][0]
    stats[0]["series"].append({**first, "timestamp": first["timestamp"] + 300000})
    [finding] = by_rule(run(wireless_stats=stats), "hung_5ghz_radio")
    assert finding["evidence"]["window_hours"] == 0.17  # two 5-minute buckets
    assert "observed 0.17 hours" in finding["recommendation"]
    assert "24 hours" not in finding["recommendation"]

    for bucket in stats[0]["series"]:
        del bucket["duration"]
    [finding] = by_rule(run(wireless_stats=stats), "hung_5ghz_radio")
    assert finding["evidence"]["window_hours"] is None
    assert "returned statistics buckets" in finding["recommendation"]


def test_hung_5ghz_radio_deduplicates_dual_5ghz_ap():
    ap = _ap(
        AP1,
        "ap-dual-5g",
        [
            _radio("ng", "wifi0", 1, 20, 14),
            _radio("na", "wifi1", 36, 80, 17),
            _radio("na", "wifi2", 149, 80, 17),
        ],
    )
    findings = by_rule(
        run(devices=[ap], wireless_stats=_wireless_series(AP1)),
        "hung_5ghz_radio",
    )
    assert len(findings) == 1
    assert findings[0]["subject"]["mac"] == AP1
