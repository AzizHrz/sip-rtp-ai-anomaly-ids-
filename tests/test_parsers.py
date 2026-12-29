"""Tests des parseurs SIP, SDP, RTP/RTCP et ARP (phase 1)."""

from __future__ import annotations

import struct

import pytest

import pcapkit as kit
from aiids.capture.pcap import extract_frames, iter_packets
from aiids.parsers.arp import ArpTable
from aiids.parsers.rtp import is_rtcp, ntp_middle, parse_rtcp_reports, parse_rtp
from aiids.parsers.sdp import parse_sdp
from aiids.parsers.sip import looks_like_sip, parse_sip, split_stream


def full_invite() -> bytes:
    return (
        b"INVITE sip:1002@pbx.local SIP/2.0\r\n"
        b"Via: SIP/2.0/UDP 10.0.0.11:5060;branch=z9hG4bKabc;rport\r\n"
        b"Via: SIP/2.0/TCP [2001:db8::1]:5062;branch=z9hG4bKdef\r\n"
        b"Max-Forwards: 70\r\n"
        b'From: "Alice L" <sip:1001@pbx.local>;tag=111\r\n'
        b"To: <sip:1002@pbx.local>\r\n"
        b"Call-ID: abc@10.0.0.11\r\n"
        b"CSeq: 42 INVITE\r\n"
        b"Contact: <sip:1001@10.0.0.11:5070>\r\n"
        b"User-Agent: Linphone/5.0\r\n"
        b"P-Asserted-Identity: <sip:9999@pbx.local>\r\n"
        b"Identity: sig==\r\n"
        b'Authorization: Digest username="1001", realm="r", nonce="n", response="x"\r\n'
        b"Content-Type: application/sdp\r\n"
        b"Content-Length: 4\r\n\r\nv=0\n"
    )


def test_sip_extracts_every_header() -> None:
    msg = parse_sip(full_invite())
    assert not msg.malformed, msg.errors
    assert (msg.is_request, msg.method, msg.uri) == (True, "INVITE", "sip:1002@pbx.local")
    assert msg.call_id == "abc@10.0.0.11"
    assert (msg.from_.user, msg.from_.host, msg.from_.tag) == ("1001", "pbx.local", "111")
    assert msg.from_.display == "Alice L"
    assert (msg.to.user, msg.to.tag) == ("1002", "")
    assert (msg.cseq_num, msg.cseq_method) == (42, "INVITE")
    assert [v.transport for v in msg.vias] == ["UDP", "TCP"]
    assert msg.vias[0].host == "10.0.0.11" and msg.vias[0].branch == "z9hG4bKabc"
    assert msg.vias[1].host == "[2001:db8::1]" and msg.vias[1].port == 5062
    assert msg.contact is not None and msg.contact.host == "10.0.0.11"
    assert msg.contact.port == 5070
    assert msg.user_agent == "Linphone/5.0"
    assert msg.pai is not None and msg.pai.user == "9999"
    assert msg.identity == "sig=="
    assert msg.auth_user == "1001"
    assert msg.body == "v=0\n"


def test_sip_response_and_compact_form_and_folding() -> None:
    raw = (
        b"SIP/2.0 180 Ringing\r\nv: SIP/2.0/UDP 10.0.0.1;branch=z9hG4bK1\r\n"
        b"f: <sip:a@b>;tag=1\r\nt: <sip:c@d>\r\n ;tag=2\r\ni: x\r\nCSeq: 1 INVITE\r\nl: 0\r\n\r\n"
    )
    msg = parse_sip(raw)
    assert not msg.malformed, msg.errors
    assert (msg.is_request, msg.status, msg.reason) == (False, 180, "Ringing")
    assert (msg.call_id, msg.to.tag) == ("x", "2")


@pytest.mark.parametrize("raw,needle", [
    (b"INVITE sip:a@b SIP/9.9\r\n\r\n", "version"),
    (b"INVITE\r\n\r\n", "requête"),
    (b"SIP/2.0 99 Bad\r\n\r\n", "statut"),
    (b"INVITE sip:a@b SIP/2.0\r\nFrom: <sip:a@b\r\n\r\n", "from"),
    (full_invite().replace(b"CSeq: 42 INVITE", b"CSeq: 42 BYE"), "CSeq"),
    (full_invite().replace(b"Call-ID: abc@10.0.0.11\r\n", b""), "call-id"),
    (full_invite().replace(b"Content-Length: 4", b"Content-Length: 99"), "Content-Length"),
    (full_invite().replace(b"Content-Length: 4", b"Content-Length: x"), "Content-Length"),
    (b"garbage without separator", "séparateur"),
])
def test_sip_malformed(raw: bytes, needle: str) -> None:
    msg = parse_sip(raw)
    assert msg.malformed
    assert any(needle in error for error in msg.errors), msg.errors


def test_sip_never_raises_on_noise() -> None:
    for raw in (b"", b"\xff\x00\xfe", b"\r\n\r\n", b":::\r\n\r\n", b"SIP/2.0 \r\n\r\n"):
        assert parse_sip(raw).malformed


def test_looks_like_sip_and_stream_split() -> None:
    assert looks_like_sip(b"INVITE sip:a@b SIP/2.0\r\n")
    assert looks_like_sip(b"SIP/2.0 200 OK\r\n")
    assert not looks_like_sip(b"GET / HTTP/1.1\r\n")
    one = b"OPTIONS sip:a SIP/2.0\r\nContent-Length: 2\r\n\r\nhi"
    assert split_stream(one + one) == [one, one]


def test_sdp() -> None:
    body = parse_sdp(kit.sdp("10.0.0.5", 4000, "RTP/SAVP", crypto=True))
    assert body.conn_ip == "10.0.0.5"
    media = body.media[0]
    assert (media.media, media.port, media.proto) == ("audio", 4000, "RTP/SAVP")
    assert media.secure and media.crypto and body.has_crypto
    assert media.rtpmap[0] == ("PCMU", 8000)
    plain = parse_sdp(kit.sdp("10.0.0.5", 4000))
    assert not plain.media[0].secure and not plain.has_crypto
    assert parse_sdp("m=audio bad\r\n").errors


def test_sdp_media_level_connection() -> None:
    body = parse_sdp("c=IN IP4 1.1.1.1\r\nm=audio 5 RTP/AVP 0\r\nc=IN IP4 2.2.2.2\r\n")
    assert body.media[0].conn_ip == "2.2.2.2"


def test_rtp_and_rtcp_parsing() -> None:
    assert parse_rtp(kit.rtp_payload(7, 160, 99, pt=8)) == (8, 7, 160, 99)
    assert parse_rtp(b"\x40" * 20) is None
    assert parse_rtp(b"\x80\x00") is None
    block = struct.pack("!IIIIII", 5, (64 << 24) | 3, 0, 80, 1000, 2000)
    packet = struct.pack("!BBHI", 0x81, 201, 7, 1) + block
    assert is_rtcp(packet)
    report = parse_rtcp_reports(packet)[0]
    assert report.fraction_lost == 0.25
    assert (report.ssrc, report.jitter, report.lsr, report.dlsr) == (5, 80, 1000, 2000)


def test_ntp_middle() -> None:
    assert ntp_middle(0.5) & 0xFFFF == 32768


def test_arp_table() -> None:
    table = ArpTable()
    assert table.observe("10.0.0.1", "aa", 1.0) is None
    assert table.observe("10.0.0.1", "aa", 2.0) is None
    change = table.observe("10.0.0.1", "bb", 3.0)
    assert change is not None and (change.old_mac, change.new_mac) == ("aa", "bb")
    assert table.observe("0.0.0.0", "cc", 4.0) is None


def test_pcap_decoding(call_pcap, tmp_path) -> None:
    packets = list(iter_packets(call_pcap))
    assert len(packets) == 4 + 5 + 100 + 2
    first = packets[0]
    assert (first.src_ip, first.dst_ip, first.dport) == (kit.ALICE, kit.PBX, 5060)
    assert first.src_mac == kit.MACS[kit.ALICE]
    assert first.payload.startswith(b"REGISTER")
    target = tmp_path / "evidence.pcap"
    assert extract_frames(call_pcap, [1, 3], target) == 2
    again = list(iter_packets(target))
    assert [p.payload[:8] for p in again] == [packets[0].payload[:8], packets[2].payload[:8]]


def test_pcapng_reading(tmp_path) -> None:
    from scapy.all import PcapNgWriter

    path = tmp_path / "x.pcapng"
    with PcapNgWriter(str(path)) as writer:
        writer.write(kit.sip(5.0, kit.ALICE, kit.PBX, kit.invite(kit.ALICE)))
    packets = list(iter_packets(path))
    assert len(packets) == 1 and packets[0].payload.startswith(b"INVITE")
