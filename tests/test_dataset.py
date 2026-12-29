"""Tests de la phase 2 : génération du dataset et détectabilité par le corrélateur."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lab"))
import traffic_gen as gen  # noqa: E402

from aiids.capture.pcap import iter_packets  # noqa: E402
from aiids.core.correlator import Correlator  # noqa: E402
from aiids.core.dataset import label_for, load_labels  # noqa: E402


@pytest.fixture(scope="module")
def dataset(tmp_path_factory) -> tuple[Path, list]:
    out = tmp_path_factory.mktemp("raw")
    labels = gen.build_dataset(out, seed=7, normal_calls=15)
    gen.write_labels(labels, out.parent / "labels.csv")
    return out, load_labels(out.parent / "labels.csv")


def facts_for(pcap: Path) -> list:
    correlator = Correlator()
    out = []
    for packet in iter_packets(pcap):
        out += correlator.process(packet)
    out += correlator.flush()
    return out


def test_all_pcaps_and_labels_written(dataset) -> None:
    out, labels = dataset
    classes = {lab.attack_class for lab in labels}
    assert classes == {
        "normal", "invite_flood", "register_flood", "scan", "bruteforce",
        "malformed", "spoofed_bye", "rtp_injection", "arp_spoof",
    }
    for lab in labels:
        assert (out / lab.pcap).exists()


def test_label_lookup(dataset) -> None:
    _, labels = dataset
    flood = next(lab for lab in labels if lab.attack_class == "invite_flood")
    assert label_for(labels, "attack_invite_flood.pcap", flood.start + 0.1, flood.attacker_ip) \
        == "invite_flood"
    assert label_for(labels, "attack_invite_flood.pcap", flood.start + 0.1, "10.0.1.20") \
        == "normal"
    assert label_for(labels, "normal.pcap", 1001.0, "10.0.1.20") == "normal"


def test_normal_pcap_is_clean(dataset) -> None:
    """Le trafic normal ne doit produire ni BYE orphelin, ni injection, ni malformé."""
    out, _ = dataset
    facts = facts_for(out / "normal.pcap")
    assert not [f for f in facts if f["type"] == "sip" and f["malformed"]]
    assert not [f for f in facts if f["type"] in
                ("rtp_source_mismatch", "rtp_ssrc_change", "rtp_unallocated_port")
                and f.get("call_id")]
    assert not [f for f in facts if f["type"] == "sip" and f.get("bye_foreign")]


@pytest.mark.parametrize("pcap,check", [
    ("attack_invite_flood.pcap",
     lambda f: any(x["type"] == "src_window" and x["invites_1s"] >= 100 for x in f)),
    ("attack_register_flood.pcap",
     lambda f: any(x["type"] == "src_window" and x["registers_1s"] >= 100 for x in f)),
    ("attack_scan.pcap",
     lambda f: any(x["type"] == "src_window" and x["distinct_to_60s"] >= 50 for x in f)),
    ("attack_bruteforce.pcap",
     lambda f: any(x["type"] == "src_window" and x["auth_failures_60s"] >= 20 for x in f)),
    ("attack_malformed.pcap",
     lambda f: sum(x["type"] == "sip" and x["malformed"] for x in f) >= 20),
    ("attack_spoofed_bye.pcap",
     lambda f: any(x["type"] == "sip" and x.get("bye_foreign") for x in f)),
    ("attack_rtp_injection.pcap",
     lambda f: any(x["type"] == "rtp_source_mismatch" for x in f)),
    ("attack_arp_spoof.pcap",
     lambda f: any(x["type"] == "arp_change" for x in f)),
])
def test_each_attack_leaves_a_trace(dataset, pcap, check) -> None:
    out, _ = dataset
    assert check(facts_for(out / pcap))
