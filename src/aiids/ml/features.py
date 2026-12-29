"""Extraction de caractéristiques pour les modèles d'IA (EF-07, EF-08).

On réutilise les faits de fenêtre déjà produits par le corrélateur :
- `src_window` : comportement d'une IP source (fenêtres 1/10/60 s) → DoS, scan, force brute ;
- `rtp_window` : comportement d'un flux RTP → injection, dérive QoS.
Chaque vecteur garde son contexte (ip, ts, pcap) pour l'étiquetage et l'évaluation.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any

SRC_FEATURES = [
    "invites_1s", "registers_1s", "options_1s", "requests_10s", "responses_10s",
    "resp_ratio_10s", "calls_60s", "unresolved_60s", "unresolved_ratio_60s",
    "challenges_60s", "auth_ok_60s", "auth_failures_60s", "forbidden_60s", "not_found_60s",
    "distinct_to_60s", "distinct_targets_60s",
]
RTP_FEATURES = [
    "rate_pps", "bitrate_bps", "mean_size", "loss_pct", "jitter_ms", "jitter_max_ms",
    "ssrc_count", "seq_gaps", "seq_jumps", "rate_ratio",
]


@dataclass(slots=True)
class FeatureRow:
    """Un vecteur de caractéristiques avec son contexte."""

    kind: str
    ts: float
    ip: str
    pcap: str
    values: list[float]
    label: str = "normal"
    meta: dict[str, Any] = field(default_factory=dict)


def _entropy(counts: dict[str, int]) -> float:
    """Entropie de Shannon d'une distribution (diversité des en-têtes)."""
    total = sum(counts.values())
    if total <= 1:
        return 0.0
    return -sum((n / total) * math.log2(n / total) for n in counts.values() if n)


def src_vector(fact: dict[str, Any]) -> list[float]:
    """Vecteur d'une fenêtre par IP source."""
    return [float(fact.get(name, 0) or 0) for name in SRC_FEATURES]


def rtp_vector(fact: dict[str, Any]) -> list[float]:
    """Vecteur d'une fenêtre par flux RTP."""
    return [float(fact.get(name, 0) or 0) for name in RTP_FEATURES]


def facts_to_rows(facts: list[dict[str, Any]], pcap: str) -> list[FeatureRow]:
    """Transforme les faits de fenêtre en vecteurs de caractéristiques."""
    rows: list[FeatureRow] = []
    for fact in facts:
        if fact["type"] == "src_window" and not fact.get("relay"):
            rows.append(FeatureRow("src", fact["ts"], fact["src_ip"], pcap, src_vector(fact)))
        elif fact["type"] == "rtp_window":
            rows.append(FeatureRow("rtp", fact["ts"], fact.get("src_ip", ""), pcap,
                                   rtp_vector(fact), meta={"call_id": fact.get("call_id", "")}))
    return rows


def feature_names(kind: str) -> list[str]:
    """Noms des colonnes pour SHAP et les rapports."""
    return SRC_FEATURES if kind == "src" else RTP_FEATURES
