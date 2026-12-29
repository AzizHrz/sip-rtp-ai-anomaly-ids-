"""Lecture des en-têtes RTP et RTCP (EF-04), RFC 3550."""

from __future__ import annotations

import struct
from dataclasses import dataclass

_RTP = struct.Struct("!BBHII")
# Type de charge statique -> (nom, horloge Hz, paquets/s habituels)
STATIC_PT: dict[int, tuple[str, int, float]] = {
    0: ("PCMU", 8000, 50.0), 3: ("GSM", 8000, 50.0), 8: ("PCMA", 8000, 50.0),
    9: ("G722", 8000, 50.0), 18: ("G729", 8000, 50.0),
}
DEFAULT_CLOCK = 8000


def parse_rtp(payload: bytes) -> tuple[int, int, int, int] | None:
    """Renvoie (type de charge, séquence, horodatage, SSRC), ou None si ce n'est pas du RTP."""
    if len(payload) < 12 or payload[0] & 0xC0 != 0x80:
        return None
    _, second, seq, stamp, ssrc = _RTP.unpack_from(payload)
    pt = second & 0x7F
    if 72 <= pt <= 76:  # zone réservée aux types RTCP (RFC 3551 § 6)
        return None
    return pt, seq, stamp, ssrc


def is_rtcp(payload: bytes) -> bool:
    """Détecte un paquet RTCP d'après sa version et son type (200 à 207)."""
    return len(payload) >= 2 and payload[0] & 0xC0 == 0x80 and 200 <= payload[1] <= 207


@dataclass(slots=True)
class RtcpReport:
    """Bloc de réception RTCP : perte cumulée et éléments du calcul de RTT."""

    ssrc: int
    fraction_lost: float
    jitter: int
    lsr: int
    dlsr: int


def parse_rtcp_reports(payload: bytes) -> list[RtcpReport]:
    """Extrait les blocs de réception des paquets SR (200) et RR (201) d'un RTCP composé."""
    reports: list[RtcpReport] = []
    off = 0
    while off + 4 <= len(payload):
        first, kind, words = struct.unpack_from("!BBH", payload, off)
        count = first & 0x1F
        base = off + (28 if kind == 200 else 8)
        if kind in (200, 201):
            for i in range(count):
                start = base + i * 24
                if start + 24 > len(payload):
                    break
                ssrc, lost, _, jitter, lsr, dlsr = struct.unpack_from("!IIIIII", payload, start)
                reports.append(RtcpReport(ssrc, (lost >> 24) / 256, jitter, lsr, dlsr))
        off += (words + 1) * 4
    return reports


def ntp_middle(ts: float) -> int:
    """Convertit un horodatage Unix en 32 bits centraux du format NTP."""
    seconds = int(ts) + 2_208_988_800
    fraction = int((ts - int(ts)) * 65536)
    return ((seconds & 0xFFFF) << 16) | fraction
