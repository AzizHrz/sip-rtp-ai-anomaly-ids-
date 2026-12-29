"""Fixtures communes : les PCAP synthétiques sont régénérés dans tests/fixtures/."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import pcapkit as kit  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="session")
def call_pcap() -> Path:
    return kit.write(FIXTURES / "call.pcap", kit.register_flow() + kit.call())


@pytest.fixture(scope="session")
def ssrc_pcap() -> Path:
    frames = kit.call(rtp_count=20)
    frames += kit.rtp_flow(1002, kit.ALICE, 20000, kit.PBX, 30000, 20, ssrc=0xDEAD, seq0=9000)
    return kit.write(FIXTURES / "ssrc_change.pcap", frames)


@pytest.fixture(scope="session")
def arp_pcap() -> Path:
    frames = [
        kit.arp_reply(1.0, kit.PBX, kit.MACS[kit.PBX]),
        kit.arp_reply(2.0, kit.PBX, kit.MACS[kit.EVIL]),
    ]
    return kit.write(FIXTURES / "arp_spoof.pcap", frames)


@pytest.fixture(scope="session")
def malformed_pcap() -> Path:
    bad = b"INVITE sip:1002@10.0.0.2 SIP/9.9\r\nFrom: nowhere\r\n\r\n"
    return kit.write(FIXTURES / "malformed.pcap", [kit.sip(1.0, kit.EVIL, kit.PBX, bad)])
