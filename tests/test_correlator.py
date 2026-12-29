"""Tests du corrélateur (phase 1)."""

from __future__ import annotations

import time

import pcapkit as kit
from aiids.capture.pcap import iter_packets
from aiids.core.correlator import Correlator
from aiids.core.state import RtpStream


def run(path):
    correlator = Correlator()
    facts = []
    for packet in iter_packets(path):
        facts += correlator.process(packet)
    facts += correlator.flush()
    return correlator, facts


def test_call_dialog_and_rtp_linked(call_pcap) -> None:
    correlator, facts = run(call_pcap)
    dialog = correlator.dialogs["call-1"]
    assert dialog.state == "ended"
    assert dialog.participants == {kit.ALICE, kit.PBX}
    assert correlator.counters["rtp"] == 100
    windows = [f for f in facts if f["type"] == "rtp_window"]
    assert windows and all(w["call_id"] == "call-1" and w["linked"] for w in windows)
    assert correlator.bindings["1001"].ip == kit.ALICE
    assert not [f for f in facts if f["type"] in ("rtp_source_mismatch", "rtp_unallocated_port")]


def test_stream_statistics(call_pcap) -> None:
    correlator, _ = run(call_pcap)
    stream = correlator.streams[(kit.ALICE, 20000, kit.PBX, 30000)]
    assert stream.packets == 50
    assert stream.seq_gaps == 0
    assert stream.ssrcs == {0xAAAA}
    assert stream.jitter_ms < 1.0


def test_ssrc_change_detected(ssrc_pcap) -> None:
    _, facts = run(ssrc_pcap)
    changes = [f for f in facts if f["type"] == "rtp_ssrc_change"]
    assert len(changes) == 1
    assert changes[0]["new_ssrc"] == 0xDEAD and changes[0]["call_id"] == "call-1"


def test_arp_change_detected(arp_pcap) -> None:
    _, facts = run(arp_pcap)
    change = next(f for f in facts if f["type"] == "arp_change")
    assert change["ip"] == kit.PBX
    assert change["old_mac"] == kit.MACS[kit.PBX]
    assert change["new_mac"] == kit.MACS[kit.EVIL]


def test_malformed_flagged(malformed_pcap) -> None:
    correlator, facts = run(malformed_pcap)
    assert correlator.counters["sip_malformed"] == 1
    assert next(f for f in facts if f["type"] == "sip")["malformed"]


def test_jitter_rfc3550_hand_computed() -> None:
    """Horloge 8 kHz, paquets espacés de 160 unités.

    Arrivées : 0, 20, 50 et 70 ms. Transit relatif : le 3e paquet a 10 ms de retard, soit
    D = 80 unités ; J = 0 + (80 - 0)/16 = 5. Le 4e est à l'heure par rapport au 3e :
    D = 0 ; J = 5 + (0 - 5)/16 = 4,6875 unités, soit 0,5859375 ms.
    """
    stream = RtpStream(("a", 1, "b", 2), 0.0, 8000)
    for arrival, seq in [(0.0, 1), (0.020, 2), (0.050, 3), (0.070, 4)]:
        stream.update(arrival, 0, seq, 160 * (seq - 1), 1, 172)
    assert abs(stream.jitter - 4.6875) < 1e-6
    assert abs(stream.jitter_ms - 0.5859375) < 1e-6


def test_loss_window() -> None:
    stream = RtpStream(("a", 1, "b", 2), 0.0, 8000)
    for i, seq in enumerate([1, 2, 3, 5, 6, 7, 8, 9, 10, 11]):
        stream.update(i * 0.02, 0, seq, seq * 160, 1, 172)
    stats = stream.window(1.0)
    assert stats["pkts"] == 10
    assert abs(stats["loss_pct"] - 100 / 11) < 1e-6
    assert stats["seq_gaps"] == 1


def test_srtp_downgrade_and_crypto_cleartext() -> None:
    frames = [
        kit.sip(1.0, kit.ALICE, kit.PBX,
                kit.invite(kit.ALICE, body=kit.sdp(kit.ALICE, 20000, "RTP/SAVP", crypto=True))),
        kit.sip(1.1, kit.PBX, kit.ALICE,
                kit.response("200 OK", "INVITE", kit.PBX, to_tag="t",
                             body=kit.sdp(kit.PBX, 30000))),
    ]
    from aiids.capture.packet import decode_frame

    correlator = Correlator()
    facts = []
    for no, frame in enumerate(frames, 1):
        facts += correlator.process(decode_frame(bytes(frame), 1, float(frame.time), no))
    sips = [f for f in facts if f["type"] == "sip"]
    assert sips[0]["crypto_cleartext"] is True
    assert sips[1]["srtp_downgrade"] is True


def test_offline_throughput(tmp_path) -> None:
    """ENF-01 : au moins 20 000 paquets/s en analyse hors ligne."""
    frames = kit.register_flow() + kit.call(rtp_count=2000)
    path = kit.write(tmp_path / "bulk.pcap", frames * 5)
    packets = 0
    correlator = Correlator()
    begin = time.perf_counter()
    for packet in iter_packets(path):
        correlator.process(packet)
        packets += 1
    rate = packets / (time.perf_counter() - begin)
    print(f"débit hors ligne : {rate:.0f} paquets/s sur {packets} paquets")
    assert rate >= 20_000
