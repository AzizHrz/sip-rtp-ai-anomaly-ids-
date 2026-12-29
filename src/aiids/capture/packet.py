"""Représentation légère d'un paquet et décodage rapide des trames."""

from __future__ import annotations

import socket
import struct

ETH_IP4 = 0x0800
ETH_IP6 = 0x86DD
ETH_ARP = 0x0806
ETH_VLAN = (0x8100, 0x88A8)
LINK_ETHERNET = 1
LINK_RAW = 101
LINK_SLL = 113
PROTO_TCP = 6
PROTO_UDP = 17


class Packet:
    """Paquet décodé (couches 2 à 4), sans allocation inutile."""

    __slots__ = (
        "no", "ts", "src_mac", "dst_mac", "src_ip", "dst_ip", "proto",
        "sport", "dport", "payload", "size", "arp_op", "dscp",
    )

    def __init__(self, no: int, ts: float, size: int) -> None:
        self.no = no
        self.ts = ts
        self.size = size
        self.src_mac = ""
        self.dst_mac = ""
        self.src_ip = ""
        self.dst_ip = ""
        self.proto = 0
        self.sport = 0
        self.dport = 0
        self.payload = b""
        self.arp_op = 0
        self.dscp = 0


def _mac(raw: bytes) -> str:
    return raw.hex(":")


def decode_frame(frame: bytes, linktype: int, ts: float, no: int) -> Packet | None:
    """Décode une trame ; renvoie None si elle ne nous intéresse pas."""
    pkt = Packet(no, ts, len(frame))
    try:
        if linktype == LINK_ETHERNET:
            pkt.dst_mac, pkt.src_mac = _mac(frame[:6]), _mac(frame[6:12])
            eth_type = struct.unpack_from("!H", frame, 12)[0]
            off = 14
            while eth_type in ETH_VLAN:
                eth_type = struct.unpack_from("!H", frame, off + 2)[0]
                off += 4
        elif linktype == LINK_SLL:
            pkt.src_mac = _mac(frame[6:12])
            eth_type = struct.unpack_from("!H", frame, 14)[0]
            off = 16
        elif linktype == LINK_RAW:
            eth_type = ETH_IP4 if frame[0] >> 4 == 4 else ETH_IP6
            off = 0
        else:
            return None
        if eth_type == ETH_IP4:
            return _ipv4(pkt, frame, off)
        if eth_type == ETH_IP6:
            return _ipv6(pkt, frame, off)
        if eth_type == ETH_ARP:
            return _arp(pkt, frame, off)
    except (struct.error, IndexError, OSError):
        return None
    return None


def _ipv4(pkt: Packet, frame: bytes, off: int) -> Packet | None:
    ihl = (frame[off] & 0x0F) * 4
    total = struct.unpack_from("!H", frame, off + 2)[0]
    if struct.unpack_from("!H", frame, off + 6)[0] & 0x1FFF:
        return None  # fragment non initial : ignoré
    pkt.dscp = frame[off + 1] >> 2
    pkt.proto = frame[off + 9]
    pkt.src_ip = socket.inet_ntoa(frame[off + 12 : off + 16])
    pkt.dst_ip = socket.inet_ntoa(frame[off + 16 : off + 20])
    end = off + total if total else len(frame)
    return _l4(pkt, frame, off + ihl, end)


def _ipv6(pkt: Packet, frame: bytes, off: int) -> Packet | None:
    plen = struct.unpack_from("!H", frame, off + 4)[0]
    pkt.proto = frame[off + 6]
    pkt.src_ip = socket.inet_ntop(socket.AF_INET6, frame[off + 8 : off + 24])
    pkt.dst_ip = socket.inet_ntop(socket.AF_INET6, frame[off + 24 : off + 40])
    return _l4(pkt, frame, off + 40, off + 40 + plen)


def _l4(pkt: Packet, frame: bytes, off: int, end: int) -> Packet | None:
    if pkt.proto == PROTO_UDP:
        pkt.sport, pkt.dport = struct.unpack_from("!HH", frame, off)
        pkt.payload = frame[off + 8 : end]
        return pkt
    if pkt.proto == PROTO_TCP:
        pkt.sport, pkt.dport = struct.unpack_from("!HH", frame, off)
        doff = (frame[off + 12] >> 4) * 4
        pkt.payload = frame[off + doff : end]
        return pkt
    return None


def _arp(pkt: Packet, frame: bytes, off: int) -> Packet | None:
    htype, ptype, hlen, plen, op = struct.unpack_from("!HHBBH", frame, off)
    if htype != 1 or ptype != ETH_IP4 or hlen != 6 or plen != 4:
        return None
    pkt.arp_op = op
    pkt.src_mac = _mac(frame[off + 8 : off + 14])
    pkt.src_ip = socket.inet_ntoa(frame[off + 14 : off + 18])
    pkt.dst_mac = _mac(frame[off + 18 : off + 24])
    pkt.dst_ip = socket.inet_ntoa(frame[off + 24 : off + 28])
    return pkt
