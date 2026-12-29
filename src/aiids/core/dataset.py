"""Chargement des PCAP étiquetés produits par le générateur du laboratoire."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path


@dataclass(slots=True)
class LabelRow:
    """Une ligne de data/labels.csv : une période étiquetée dans un PCAP."""

    pcap: str
    start: float
    end: float
    attacker_ip: str
    attack_class: str
    target: str

    def covers(self, ts: float) -> bool:
        """Vrai si l'instant appartient à la fenêtre d'attaque."""
        return self.start <= ts <= self.end


def load_labels(path: str | Path) -> list[LabelRow]:
    """Lit data/labels.csv."""
    rows: list[LabelRow] = []
    with open(path, encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            rows.append(LabelRow(
                row["pcap"], float(row["start"]), float(row["end"]),
                row["attacker_ip"], row["attack_class"], row["target"],
            ))
    return rows


def label_for(labels: list[LabelRow], pcap: str, ts: float, ip: str) -> str:
    """Classe d'un paquet : la classe d'attaque si l'IP et l'instant correspondent."""
    name = Path(pcap).name
    for row in labels:
        if (
            row.pcap == name and row.attack_class != "normal" and row.covers(ts)
            and (not row.attacker_ip or ip == row.attacker_ip)
        ):
            return row.attack_class
    return "normal"
