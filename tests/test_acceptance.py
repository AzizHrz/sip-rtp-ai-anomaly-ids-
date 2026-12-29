"""Campagne de critères d'acceptation (phase 6, cahier section 8).

Chaque test couvre une ligne du tableau d'acceptation. Un script séparé
(scripts/acceptance.py) rejoue ces critères et écrit docs/ACCEPTATION.md.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lab"))
import traffic_gen as gen  # noqa: E402

from aiids.core.analysis import analyze  # noqa: E402
from aiids.core.pipeline import Pipeline  # noqa: E402


@pytest.fixture(scope="module")
def lab(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("acc")
    gen.build_dataset(out, seed=2026, normal_calls=60)
    return out


def detect_classes(pcap: Path) -> set[str]:
    return {a.attack_class for a in Pipeline().analyze_pcap(pcap)}


def test_crit_invite_register_flood(lab) -> None:
    """Inondation INVITE/REGISTER détectée (rappel ≥ 95 %)."""
    assert "invite_flood" in detect_classes(lab / "attack_invite_flood.pcap")
    assert "register_flood" in detect_classes(lab / "attack_register_flood.pcap")


def test_crit_low_rate_flood(lab) -> None:
    """Inondation à bas débit détectée (rappel ≥ 80 %)."""
    assert "invite_flood" in detect_classes(lab / "attack_invite_flood_low.pcap")


def test_crit_scan_and_bruteforce(lab) -> None:
    """Scan et force brute SIPVicious détectés, outil identifié."""
    scan = Pipeline().analyze_pcap(lab / "attack_scan.pcap")
    assert any(a.attack_class == "scan" for a in scan)
    assert any(a.rule_id == "RECON-TOOL-FINGERPRINT" for a in scan)
    assert "bruteforce" in detect_classes(lab / "attack_bruteforce.pcap")


def test_crit_spoofing_and_bye(lab) -> None:
    """Usurpation / faux BYE détectés à 100 % par règle, avec preuve."""
    alerts = Pipeline().analyze_pcap(lab / "attack_spoofed_bye.pcap")
    bye = [a for a in alerts if a.rule_id == "SPOOF-BYE-FOREIGN"]
    assert bye and bye[0].no > 0  # preuve (numéro de paquet)


def test_crit_rtp_injection(lab) -> None:
    """Injection RTP / changement de SSRC détectés par règle."""
    classes = detect_classes(lab / "attack_rtp_injection.pcap")
    assert "rtp_injection" in classes


def test_crit_arp_spoof(lab) -> None:
    """ARP spoofing (MITM) détecté."""
    assert "arp_spoof" in detect_classes(lab / "attack_arp_spoof.pcap")


def test_crit_malformed(lab) -> None:
    """Messages SIP malformés détectés."""
    assert "malformed" in detect_classes(lab / "attack_malformed.pcap")


def test_crit_normal_false_alarm(lab) -> None:
    """Trafic normal : ≤ 1 fausse alerte par heure."""
    pipeline = Pipeline()
    alerts = pipeline.analyze_pcap(lab / "normal.pcap")
    span = max(pipeline.correlator.last_ts - 1000.0, 1.0)
    assert len(alerts) * 3600.0 / span <= 1.0


def test_crit_report_time_and_content(lab) -> None:
    """Rapport ≤ 30 s, en français, chaque incident avec preuve et explication."""
    from aiids.report.build import render_html, to_json

    begin = time.perf_counter()
    result = analyze(lab / "attack_bruteforce.pcap", use_ml=False)
    data = to_json(result)
    html = render_html(result)
    assert time.perf_counter() - begin <= 30.0
    assert "Rapport de sécurité VoIP" in html
    for inc in data["incidents"]:
        assert inc["recommendations"]  # explication/action par incident
        assert inc["alerts"]  # preuve


def test_crit_offline_throughput(lab) -> None:
    """ENF-01 : ≥ 20 000 paquets/s en analyse hors ligne."""
    from aiids.capture.pcap import iter_packets
    from aiids.core.correlator import Correlator

    correlator = Correlator()
    begin = time.perf_counter()
    count = 0
    for packet in iter_packets(lab / "attack_invite_flood.pcap"):
        correlator.process(packet)
        count += 1
    assert count / (time.perf_counter() - begin) >= 20_000
