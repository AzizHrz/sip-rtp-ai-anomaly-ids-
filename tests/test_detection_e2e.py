"""Détection de bout en bout sur les PCAP du labo (phase 3)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lab"))
import traffic_gen as gen  # noqa: E402

from aiids.core.pipeline import Pipeline  # noqa: E402


@pytest.fixture(scope="module")
def lab(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("lab")
    gen.build_dataset(out, seed=123, normal_calls=40)
    return out


def classes(pipeline: Pipeline, pcap: Path) -> set[str]:
    return {a.attack_class for a in pipeline.analyze_pcap(pcap)}


@pytest.mark.parametrize("pcap,expected", [
    ("attack_invite_flood.pcap", "invite_flood"),
    ("attack_register_flood.pcap", "register_flood"),
    ("attack_scan.pcap", "scan"),
    ("attack_bruteforce.pcap", "bruteforce"),
    ("attack_malformed.pcap", "malformed"),
    ("attack_spoofed_bye.pcap", "spoofed_bye"),
    ("attack_rtp_injection.pcap", "rtp_injection"),
    ("attack_arp_spoof.pcap", "arp_spoof"),
])
def test_attack_detected(lab, pcap, expected) -> None:
    assert expected in classes(Pipeline(), lab / pcap), f"{expected} non détecté dans {pcap}"


def test_low_rate_flood_detected(lab) -> None:
    found = classes(Pipeline(), lab / "attack_invite_flood_low.pcap")
    assert "invite_flood" in found


def test_normal_traffic_false_alarm_rate(lab) -> None:
    """Objectif : ≤ 1 fausse alerte par heure de trafic normal."""
    pipeline = Pipeline()
    alerts = pipeline.analyze_pcap(lab / "normal.pcap")
    packets = pipeline.correlator.counters["packets"]
    span = max(pipeline.correlator.last_ts - 1000.0, 1.0)
    per_hour = len(alerts) * 3600.0 / span
    print(f"\nnormal : {len(alerts)} alerte(s) sur {span:.0f} s ({packets} paquets) "
          f"→ {per_hour:.2f}/h")
    for alert in alerts:
        print(f"  faux positif : {alert.rule_id} @ {alert.ts:.1f} {alert.src_ip}")
    assert per_hour <= 1.0
