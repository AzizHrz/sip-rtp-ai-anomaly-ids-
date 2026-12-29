"""Analyse complète d'un PCAP : règles + IA + incidents + preuves (orchestration)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aiids.capture.pcap import extract_frames, iter_packets
from aiids.config import load_config
from aiids.core.correlator import Correlator
from aiids.incidents.correlation import Incident, correlate, summarize
from aiids.ml.features import facts_to_rows
from aiids.ml.infer import MlDetector
from aiids.rules.engine import Alert, RuleEngine


@dataclass
class AnalysisResult:
    """Résultat d'analyse d'un PCAP."""

    pcap: str
    packet_count: int
    duration_s: float
    counters: dict[str, int]
    alerts: list[Alert]
    incidents: list[Incident]
    summary: dict[str, Any]
    used_ml: bool
    meta: dict[str, Any] = field(default_factory=dict)


def analyze(pcap: str | Path, config: dict[str, Any] | None = None,
            use_ml: bool = True) -> AnalysisResult:
    """Analyse un PCAP et renvoie alertes, incidents et statistiques."""
    cfg = config or load_config()
    correlator = Correlator(cfg)
    engine = RuleEngine.from_dir()
    detector = MlDetector() if use_ml else None
    ml_on = bool(detector and detector.available)

    alerts: list[Alert] = []
    facts: list[dict[str, Any]] = []
    for packet in iter_packets(pcap):
        produced = correlator.process(packet)
        facts.extend(produced)
        for fact in produced:
            alerts.extend(engine.evaluate(fact))
    tail = correlator.flush()
    facts.extend(tail)
    for fact in tail:
        alerts.extend(engine.evaluate(fact))

    if ml_on and detector is not None:
        alerts.extend(detector.score_rows(facts_to_rows(facts, Path(pcap).name)))

    incidents = correlate(alerts, cfg["incidents"]["window_s"])
    duration = correlator.last_ts - (facts[0]["ts"] if facts else correlator.last_ts)
    return AnalysisResult(
        pcap=Path(pcap).name, packet_count=correlator.counters["packets"],
        duration_s=max(duration, 0.0), counters=dict(correlator.counters), alerts=alerts,
        incidents=incidents, summary=summarize(incidents), used_ml=ml_on,
    )


def write_evidence(pcap: str | Path, incident: Incident, out_dir: Path,
                   max_frames: int = 40) -> Path | None:
    """Écrit un petit PCAP de preuve pour un incident (EF-12)."""
    numbers = [a.no for a in incident.alerts if a.no > 0][:max_frames]
    if not numbers:
        return None
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / f"{incident.incident_id}.pcap"
    if extract_frames(pcap, numbers, target):
        return target
    return None
