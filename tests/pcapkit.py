"""Outils de test : construction de paquets VoIP synthétiques avec scapy."""

from __future__ import annotations

import struct
from collections.abc import Iterable
from pathlib import Path

from scapy.all import ARP, IP, UDP, Ether, Raw, wrpcap

ALICE = "10.0.0.11"
BOB = "10.0.0.12"
PBX = "10.0.0.2"
EVIL = "10.0.0.66"
MACS = {ALICE: "02:00:00:00:00:11", BOB: "02:00:00:00:00:12", PBX: "02:00:00:00:00:02",
        EVIL: "02:00:00:00:00:66"}


def sdp(ip: str, port: int, proto: str = "RTP/AVP", crypto: bool = False) -> str:
    """Construit un corps SDP G.711."""
    lines = ["v=0", f"o=- 1 1 IN IP4 {ip}", "s=call", f"c=IN IP4 {ip}", "t=0 0",
             f"m=audio {port} {proto} 0", "a=rtpmap:0 PCMU/8000"]
    if crypto:
        lines.append("a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    return "\r\n".join(lines) + "\r\n"


def sip_text(
    start: str, method: str, src: str, call_id: str = "call-1", from_user: str = "1001",
    to_user: str = "1002", cseq: int = 1, to_tag: str = "", body: str = "",
    ua: str = "TestPhone/1.0", extra: Iterable[str] = (), via: str | None = None,
    contact: str | None = None,
) -> bytes:
    """Construit un message SIP textuel."""
    to = f"<sip:{to_user}@{PBX}>" + (f";tag={to_tag}" if to_tag else "")
    lines = [
        start,
        f"Via: SIP/2.0/UDP {via or src}:5060;branch=z9hG4bK{call_id}{cseq}",
        "Max-Forwards: 70",
        f"From: <sip:{from_user}@{PBX}>;tag=abc",
        f"To: {to}",
        f"Call-ID: {call_id}",
        f"CSeq: {cseq} {method}",
        f"Contact: <sip:{from_user}@{contact or src}:5060>",
        f"User-Agent: {ua}",
    ]
    lines.extend(extra)
    if body:
        lines.append("Content-Type: application/sdp")
    lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n" + body).encode("latin-1")


def invite(src: str, dst: str = PBX, **kw: object) -> bytes:
    """Requête INVITE."""
    return sip_text(f"INVITE sip:{kw.get('to_user', '1002')}@{dst} SIP/2.0", "INVITE", src, **kw)


def request(method: str, src: str, dst: str = PBX, **kw: object) -> bytes:
    """Requête SIP quelconque."""
    return sip_text(f"{method} sip:{kw.get('to_user', '1002')}@{dst} SIP/2.0", method, src, **kw)


def response(status: str, method: str, src: str, **kw: object) -> bytes:
    """Réponse SIP."""
    return sip_text(f"SIP/2.0 {status}", method, src, **kw)


def udp(
    ts: float, src: str, dst: str, sport: int, dport: int, payload: bytes,
    src_mac: str | None = None,
) -> Ether:
    """Trame Ethernet/IP/UDP horodatée."""
    frame = (
        Ether(src=src_mac or MACS.get(src, "02:00:00:00:ff:ff"),
              dst=MACS.get(dst, "02:00:00:00:ff:fe"))
        / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / Raw(payload)
    )
    frame.time = ts
    return frame


def sip(ts: float, src: str, dst: str, payload: bytes) -> Ether:
    """Trame SIP sur le port 5060."""
    return udp(ts, src, dst, 5060, 5060, payload)


def rtp_payload(seq: int, stamp: int, ssrc: int, pt: int = 0, size: int = 160) -> bytes:
    """Paquet RTP G.711."""
    return struct.pack("!BBHII", 0x80, pt, seq & 0xFFFF, stamp & 0xFFFFFFFF, ssrc) + b"\xff" * size


def rtp_flow(
    start: float, src: str, sport: int, dst: str, dport: int, count: int, ssrc: int = 0x1234,
    seq0: int = 100, interval: float = 0.02,
) -> list[Ether]:
    """Flux RTP régulier."""
    return [
        udp(start + i * interval, src, dst, sport, dport,
            rtp_payload(seq0 + i, 160 * i, ssrc))
        for i in range(count)
    ]


def arp_reply(ts: float, ip: str, mac: str, target: str = ALICE) -> Ether:
    """Réponse ARP (éventuellement falsifiée)."""
    frame = Ether(src=mac, dst=MACS.get(target, "ff:ff:ff:ff:ff:ff")) / ARP(
        op=2, hwsrc=mac, psrc=ip, hwdst=MACS.get(target, "ff:ff:ff:ff:ff:ff"), pdst=target
    )
    frame.time = ts
    return frame


def call(start: float = 1000.0, call_id: str = "call-1", rtp_count: int = 50) -> list[Ether]:
    """Appel complet ALICE vers PBX : INVITE/100/180/200/ACK/RTP/BYE/200."""
    tag = "to1"
    out = [
        sip(start, ALICE, PBX, invite(ALICE, call_id=call_id, body=sdp(ALICE, 20000))),
        sip(start + 0.01, PBX, ALICE, response("100 Trying", "INVITE", PBX, call_id=call_id)),
        sip(start + 0.05, PBX, ALICE,
            response("180 Ringing", "INVITE", PBX, call_id=call_id, to_tag=tag)),
        sip(start + 0.5, PBX, ALICE,
            response("200 OK", "INVITE", PBX, call_id=call_id, to_tag=tag,
                     body=sdp(PBX, 30000))),
        sip(start + 0.51, ALICE, PBX, request("ACK", ALICE, call_id=call_id, to_tag=tag)),
    ]
    out += rtp_flow(start + 1, ALICE, 20000, PBX, 30000, rtp_count, ssrc=0xAAAA)
    out += rtp_flow(start + 1, PBX, 30000, ALICE, 20000, rtp_count, ssrc=0xBBBB)
    end = start + 1.1 + rtp_count * 0.02
    out += [
        sip(end, ALICE, PBX, request("BYE", ALICE, call_id=call_id, cseq=2, to_tag=tag)),
        sip(end + 0.01, PBX, ALICE,
            response("200 OK", "BYE", PBX, call_id=call_id, cseq=2, to_tag=tag)),
    ]
    return sorted(out, key=lambda f: float(f.time))


def register_flow(start: float = 900.0, user: str = "1001", src: str = ALICE) -> list[Ether]:
    """REGISTER, 401, REGISTER authentifié, 200."""
    cid = f"reg-{user}-{src}"
    auth = [f'Authorization: Digest username="{user}", realm="pbx", nonce="n", response="r"']
    return [
        sip(start, src, PBX, request("REGISTER", src, call_id=cid, from_user=user, to_user=user)),
        sip(start + 0.01, PBX, src,
            response("401 Unauthorized", "REGISTER", PBX, call_id=cid, from_user=user,
                     to_user=user)),
        sip(start + 0.02, src, PBX,
            request("REGISTER", src, call_id=cid, cseq=2, from_user=user, to_user=user,
                    extra=auth)),
        sip(start + 0.03, PBX, src,
            response("200 OK", "REGISTER", PBX, call_id=cid, cseq=2, from_user=user,
                     to_user=user)),
    ]


def write(path: str | Path, frames: list[Ether]) -> Path:
    """Écrit un PCAP trié par date."""
    wrpcap(str(path), sorted(frames, key=lambda f: float(f.time)))
    return Path(path)
