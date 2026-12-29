"""Construit la matrice de caractéristiques étiquetée à partir des PCAP du labo."""

from __future__ import annotations

from pathlib import Path

import numpy as np

from aiids.capture.pcap import iter_packets
from aiids.core.correlator import Correlator
from aiids.core.dataset import LabelRow, label_for
from aiids.ml.features import FeatureRow, facts_to_rows


def rows_from_pcap(pcap: Path, labels: list[LabelRow]) -> list[FeatureRow]:
    """Analyse un PCAP et étiquette chaque vecteur selon labels.csv."""
    correlator = Correlator()
    facts = []
    for packet in iter_packets(pcap):
        facts += correlator.process(packet)
    facts += correlator.flush()
    rows = facts_to_rows(facts, pcap.name)
    for row in rows:
        row.label = label_for(labels, pcap.name, row.ts, row.ip)
    return rows


def build(raw_dir: Path, labels: list[LabelRow]) -> list[FeatureRow]:
    """Construit tous les vecteurs de tous les PCAP."""
    rows: list[FeatureRow] = []
    for pcap in sorted(raw_dir.glob("*.pcap")):
        rows += rows_from_pcap(pcap, labels)
    return rows


def matrix(rows: list[FeatureRow], kind: str) -> tuple[np.ndarray, list[str]]:
    """Matrice X et étiquettes y pour un type de vecteur (src ou rtp)."""
    selected = [r for r in rows if r.kind == kind]
    if not selected:
        return np.empty((0, 0)), []
    x = np.array([r.values for r in selected], dtype=np.float64)
    y = [r.label for r in selected]
    return x, y
