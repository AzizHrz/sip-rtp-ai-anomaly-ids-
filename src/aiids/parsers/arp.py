"""Suivi de la table ARP observée (EF-05)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(slots=True)
class ArpChange:
    """Changement d'association IP vers MAC."""

    ip: str
    old_mac: str
    new_mac: str
    ts: float


class ArpTable:
    """Table IP vers MAC construite à partir des émetteurs ARP."""

    def __init__(self) -> None:
        self.entries: dict[str, str] = {}

    def observe(self, ip: str, mac: str, ts: float) -> ArpChange | None:
        """Enregistre une association et renvoie le changement éventuel."""
        if ip == "0.0.0.0":  # sonde ARP (RFC 5227) : pas d'adresse à associer
            return None
        previous = self.entries.get(ip)
        self.entries[ip] = mac
        if previous is None or previous == mac:
            return None
        return ArpChange(ip, previous, mac, ts)
