"""États suivis par le corrélateur : dialogues, flux RTP, compteurs par seconde."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

PROBATION = 3
SEQ_JUMP = 100


@dataclass(slots=True)
class MediaEndpoint:
    """Adresse média annoncée dans un SDP."""

    call_id: str
    secure: bool
    clock: int = 8000
    pps: float = 50.0
    peer: tuple[str, int] | None = None
    ended_ts: float | None = None


@dataclass(slots=True)
class Dialog:
    """Dialogue SIP identifié par son Call-ID."""

    call_id: str
    participants: set[str]
    from_user: str
    to_user: str
    start_ts: float
    state: str = "calling"
    offer: list[tuple[str, int]] = field(default_factory=list)
    offer_secure: bool = False
    ended_ts: float | None = None
    unencrypted_seen: bool = False


class RtpStream:
    """Statistiques d'un flux RTP (RFC 3550), mises à jour paquet par paquet."""

    __slots__ = (
        "key", "first_ts", "last_ts", "packets", "bytes", "ssrc", "ssrcs", "on_ssrc", "max_seq",
        "cycles", "base_seq", "seq_gaps", "seq_jumps", "reordered", "ts_gaps", "last_stamp",
        "last_transit", "jitter", "clock", "win_ts", "win_packets", "win_bytes", "win_base",
        "win_gaps", "win_jumps", "announced", "unallocated_sent", "mismatch_sent", "last_pt",
        "win_jitter_max",
    )

    def __init__(self, key: tuple[str, int, str, int], ts: float, clock: int) -> None:
        self.key = key
        self.first_ts = self.last_ts = self.win_ts = ts
        self.packets = self.bytes = self.on_ssrc = 0
        self.ssrc = -1
        self.ssrcs: set[int] = set()
        self.max_seq = self.base_seq = self.cycles = 0
        self.seq_gaps = self.seq_jumps = self.reordered = self.ts_gaps = 0
        self.last_stamp = 0
        self.last_transit: float | None = None
        self.jitter = 0.0
        self.clock = clock
        self.win_packets = self.win_bytes = self.win_gaps = self.win_jumps = 0
        self.win_base = 0
        self.win_jitter_max = 0.0
        self.announced = self.unallocated_sent = self.mismatch_sent = False
        self.last_pt = -1

    def _sync(self, seq: int, stamp: int, ssrc: int) -> None:
        self.ssrc = ssrc
        self.ssrcs.add(ssrc)
        self.on_ssrc = 0
        self.base_seq = self.max_seq = seq
        self.cycles = 0
        self.win_base = seq
        self.last_stamp = stamp
        self.last_transit = None

    def update(self, ts: float, pt: int, seq: int, stamp: int, ssrc: int, size: int) -> str:
        """Intègre un paquet ; renvoie ``ssrc``, ``jump`` ou une chaîne vide."""
        self.packets += 1
        self.bytes += size
        self.win_packets += 1
        self.win_bytes += size
        self.last_ts = ts
        self.last_pt = pt
        event = ""
        if ssrc != self.ssrc:
            if self.ssrc != -1 and self.on_ssrc >= PROBATION and ssrc not in self.ssrcs:
                event = "ssrc"
            self._sync(seq, stamp, ssrc)
        else:
            delta = (seq - self.max_seq) & 0xFFFF
            if delta == 0 or delta >= 0x8000:
                self.reordered += 1
            else:
                if seq < self.max_seq:
                    self.cycles += 1
                self.max_seq = seq
                if delta > 1:
                    self.seq_gaps += 1
                    self.win_gaps += 1
                    if delta >= SEQ_JUMP:
                        self.seq_jumps += 1
                        self.win_jumps += 1
                        event = "jump"
        self.on_ssrc += 1
        transit = ts * self.clock - stamp
        if self.last_transit is not None:
            self.jitter += (abs(transit - self.last_transit) - self.jitter) / 16.0
            self.win_jitter_max = max(self.win_jitter_max, self.jitter)
        self.last_transit = transit
        stamp_delta = (stamp - self.last_stamp) & 0xFFFFFFFF
        if 16000 < stamp_delta < 0x80000000:
            self.ts_gaps += 1
        self.last_stamp = stamp
        return event

    @property
    def jitter_ms(self) -> float:
        """Gigue RFC 3550 convertie en millisecondes."""
        return self.jitter * 1000.0 / self.clock

    def window(self, ts: float) -> dict[str, Any]:
        """Statistiques de la fenêtre écoulée, puis remise à zéro de la fenêtre."""
        duration = max(ts - self.win_ts, 1e-6)
        expected = ((self.max_seq - self.win_base) & 0xFFFF) + 1
        lost = max(expected - self.win_packets, 0)
        loss = 100.0 * lost / expected if expected > 0 else 0.0
        result = {
            "pkts": self.win_packets,
            "duration_s": duration,
            "rate_pps": self.win_packets / duration,
            "bitrate_bps": self.win_bytes * 8 / duration,
            "mean_size": self.win_bytes / max(self.win_packets, 1),
            "loss_pct": loss,
            "jitter_ms": self.jitter_ms,
            "jitter_max_ms": self.win_jitter_max * 1000.0 / self.clock,
            "ssrc_count": len(self.ssrcs),
            "seq_gaps": self.win_gaps,
            "seq_jumps": self.win_jumps,
        }
        self.win_ts = ts
        self.win_packets = self.win_bytes = self.win_gaps = self.win_jumps = 0
        self.win_base = self.max_seq
        self.win_jitter_max = 0.0
        return result


class SecondBuckets:
    """Compteurs glissants par seconde pour une adresse IP."""

    __slots__ = ("buckets", "last_active")

    def __init__(self) -> None:
        self.buckets: dict[int, dict[str, Any]] = {}
        self.last_active = 0

    def bucket(self, sec: int) -> dict[str, Any]:
        """Renvoie le compartiment de la seconde donnée."""
        self.last_active = sec
        found = self.buckets.get(sec)
        if found is None:
            found = {}
            self.buckets[sec] = found
        return found

    def prune(self, sec: int, keep: int = 60) -> None:
        """Supprime les compartiments trop anciens."""
        for key in [key for key in self.buckets if key <= sec - keep]:
            del self.buckets[key]

    def total(self, name: str, sec: int, span: int) -> int:
        """Somme un compteur sur les ``span`` dernières secondes."""
        return sum(b.get(name, 0) for s, b in self.buckets.items() if sec - span < s <= sec)

    def union(self, name: str, sec: int, span: int) -> set[str]:
        """Réunit un ensemble sur les ``span`` dernières secondes."""
        out: set[str] = set()
        for key, bucket in self.buckets.items():
            if sec - span < key <= sec:
                out |= bucket.get(name, set())
        return out
