"""Chaîne d'analyse : corrélateur + moteur de règles (+ IA en phase 4)."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from aiids.capture.pcap import iter_packets
from aiids.config import load_config
from aiids.core.correlator import Correlator
from aiids.rules.engine import Alert, RuleEngine


class Pipeline:
    """Fait passer les paquets dans le corrélateur puis dans les règles."""

    def __init__(self, config: dict[str, Any] | None = None,
                 engine: RuleEngine | None = None) -> None:
        self.cfg = config or load_config()
        self.correlator = Correlator(self.cfg)
        self.engine = engine or RuleEngine.from_dir()

    def run_facts(self, facts: Iterable[dict[str, Any]]) -> Iterator[Alert]:
        """Évalue les règles sur une suite de faits déjà produits."""
        for fact in facts:
            yield from self.engine.evaluate(fact)

    def process(self, packet: Any) -> list[Alert]:
        """Traite un paquet et renvoie les alertes des règles."""
        alerts: list[Alert] = []
        for fact in self.correlator.process(packet):
            alerts.extend(self.engine.evaluate(fact))
        return alerts

    def flush(self) -> list[Alert]:
        """Vide les fenêtres restantes et évalue les règles."""
        return [a for fact in self.correlator.flush() for a in self.engine.evaluate(fact)]

    def analyze_pcap(self, path: str | Path) -> list[Alert]:
        """Analyse un PCAP complet et renvoie toutes les alertes."""
        alerts: list[Alert] = []
        for packet in iter_packets(path):
            alerts.extend(self.process(packet))
        alerts.extend(self.flush())
        return alerts
