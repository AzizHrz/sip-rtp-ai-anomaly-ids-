"""Rejeu « temps réel » d'un PCAP : analyse incrémentale au rythme des horodatages.

Le rejeu lit la capture paquet par paquet et attend entre deux paquets le temps qui les
séparait réellement (divisé par ``speed``). Chaque alerte est produite au moment où son
paquet est « reçu ». Elle peut être écrite immédiatement dans le fichier JSON lines suivi
par le SIEM, ce qui fait évoluer Wazuh en direct. Un instantané (:meth:`LiveAnalysis.snapshot`)
alimente le tableau de bord ``/viz``, qui se rafraîchit seul.

Rien n'est capturé sur le réseau : aucun droit particulier (sudo, cap_net_raw) n'est requis.
"""

from __future__ import annotations

import datetime
import json
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from aiids.capture.pcap import iter_packets
from aiids.config import load_config
from aiids.core.analysis import AnalysisResult
from aiids.core.correlator import Correlator
from aiids.incidents.correlation import correlate, summarize
from aiids.ml.features import facts_to_rows
from aiids.ml.infer import MlDetector
from aiids.rules.engine import Alert, RuleEngine


class LiveAnalysis:
    """État d'une analyse incrémentale (thread-safe pour les lectures du tableau de bord)."""

    def __init__(self, pcap: str | Path, use_ml: bool = True,
                 config: dict[str, Any] | None = None) -> None:
        self.cfg = config or load_config()
        self.pcap = Path(pcap)
        self.correlator = Correlator(self.cfg)
        self.engine = RuleEngine.from_dir()
        detector = MlDetector() if use_ml else None
        self.detector = detector if detector is not None and detector.available else None
        self.alerts: list[Alert] = []
        self.first_ts: float | None = None
        self.last_ts: float = 0.0
        self.total_s: float = 0.0
        self.started_wall: float = 0.0
        self.running = False
        self.finished = False
        self.lock = threading.Lock()

    # ------------------------------------------------------------------ traitement
    def _evaluate(self, facts: list[dict[str, Any]]) -> list[Alert]:
        new: list[Alert] = []
        for fact in facts:
            new.extend(self.engine.evaluate(fact))
        if self.detector is not None:
            rows = facts_to_rows(facts, self.pcap.name)
            if rows:
                new.extend(self.detector.score_rows(rows))
        return new

    def feed(self, packet: Any) -> list[Alert]:
        """Intègre un paquet ; renvoie les alertes nouvelles."""
        new = self._evaluate(self.correlator.process(packet))
        with self.lock:
            if self.first_ts is None:
                self.first_ts = packet.ts
            self.last_ts = packet.ts
            self.alerts.extend(new)
        return new

    def finish(self) -> list[Alert]:
        """Vide les fenêtres en cours (fin de capture)."""
        new = self._evaluate(self.correlator.flush())
        with self.lock:
            self.alerts.extend(new)
            self.finished = True
            self.running = False
        return new

    # ------------------------------------------------------------------ lecture
    def result(self) -> AnalysisResult:
        """Résultat partiel au format de l'analyse classique (rapports, export)."""
        with self.lock:
            alerts = list(self.alerts)
            first = self.first_ts if self.first_ts is not None else 0.0
            last = self.last_ts
            counters = dict(self.correlator.counters)
        incidents = correlate(alerts, self.cfg["incidents"]["window_s"])
        return AnalysisResult(
            pcap=self.pcap.name, packet_count=counters.get("packets", 0),
            duration_s=max(last - first, 0.0), counters=counters, alerts=alerts,
            incidents=incidents, summary=summarize(incidents), used_ml=self.detector is not None,
        )

    def progress(self) -> dict[str, Any]:
        """Avancement du rejeu (pour l'en-tête « EN DIRECT » du tableau de bord)."""
        with self.lock:
            done = (self.last_ts - self.first_ts) if self.first_ts is not None else 0.0
            return {"live": True, "running": self.running, "finished": self.finished,
                    "elapsed_s": round(done, 1), "total_s": round(self.total_s, 1),
                    "percent": round(100.0 * done / self.total_s, 1) if self.total_s else 0.0,
                    "alerts": len(self.alerts)}

    def snapshot(self) -> tuple[dict[str, Any], dict[str, Any]]:
        """(rapport JSON, agrégats de visualisation) à l'instant présent."""
        from aiids.report.build import to_json
        from aiids.report.charts import viz_data

        result = self.result()
        report = to_json(result)
        viz = viz_data(report, result.alerts)
        # axe du temps aligné sur le début de la capture, pas sur la première alerte
        if self.first_ts is not None and report["incidents"]:
            shift = viz["t0"] - self.first_ts
            for row in viz["timeline"]:
                row["start"] = round(row["start"] + shift, 3)
                row["end"] = round(row["end"] + shift, 3)
            pad = max(int(shift), 0)
            viz["rate"] = {"seconds": list(range(pad + len(viz["rate"]["seconds"]))),
                           **{k: [0] * pad + v for k, v in viz["rate"].items()
                              if k != "seconds"}}
            viz["t0"] = self.first_ts
        return report, viz


def pcap_span(pcap: str | Path) -> float:
    """Durée couverte par une capture (s)."""
    first = last = None
    for packet in iter_packets(pcap):
        first = packet.ts if first is None else first
        last = packet.ts
    return (last - first) if first is not None and last is not None else 0.0


class SiemWriter:
    """Écrit chaque alerte, dès son apparition, dans le JSON lines suivi par le SIEM."""

    def __init__(self, path: Path, live: LiveAnalysis, speed: float,
                 wall_start: float, observer_host: str = "aiids") -> None:
        self.path = path
        self.live = live
        self.speed = speed
        self.wall_start = wall_start
        self.host = observer_host
        self.count = 0
        path.parent.mkdir(parents=True, exist_ok=True)

    def _when(self, ts: float) -> float:
        first = self.live.first_ts if self.live.first_ts is not None else ts
        return self.wall_start + (ts - first) / self.speed

    def write(self, alerts: list[Alert]) -> None:
        if not alerts:
            return
        from aiids.siem.export import alert_event

        created = _now_iso()
        # identifiant d'incident connu à cet instant (corrélation sur les alertes reçues)
        owner = {id(a): inc.incident_id for inc in self.live.result().incidents
                 for a in inc.alerts}
        with self.path.open("a", encoding="utf-8") as handle:
            for alert in alerts:
                event = alert_event(alert, self.live.pcap.name, owner.get(id(alert), ""),
                                    self._when(alert.ts), created, self.host)
                handle.write(json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")
                self.count += 1

    def write_incidents(self) -> None:
        """Résumés d'incidents, une fois la capture terminée."""
        from aiids.siem.export import incident_event

        created = _now_iso()
        with self.path.open("a", encoding="utf-8") as handle:
            for inc in self.live.result().incidents:
                event = incident_event(inc, self.live.pcap.name, 0.0, created, self.host)
                event["@timestamp"] = _iso_epoch(self._when(inc.end_ts))
                event["event"]["start"] = _iso_epoch(self._when(inc.start_ts))
                event["event"]["end"] = event["@timestamp"]
                handle.write(json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")
                self.count += 1


def _iso_epoch(ts: float) -> str:
    return datetime.datetime.fromtimestamp(ts, datetime.UTC).isoformat(timespec="milliseconds")


def _now_iso() -> str:
    return _iso_epoch(time.time())


def replay(live: LiveAnalysis, speed: float = 1.0, siem_file: Path | None = None,
           on_alerts: Callable[[list[Alert]], None] | None = None,
           sleep: Callable[[float], None] = time.sleep,
           clock: Callable[[], float] = time.monotonic,
           stop: threading.Event | None = None) -> int:
    """Rejoue le PCAP de ``live`` ; renvoie le nombre d'événements écrits vers le SIEM."""
    if speed <= 0:
        raise ValueError("speed doit être > 0")
    live.total_s = pcap_span(live.pcap)
    wall_start = time.time()
    writer = SiemWriter(siem_file, live, speed, wall_start) if siem_file else None
    with live.lock:
        live.running, live.finished = True, False
        live.started_wall = wall_start
    begin = clock()
    first: float | None = None
    for packet in iter_packets(live.pcap):
        if stop is not None and stop.is_set():
            break
        if first is None:
            first = packet.ts
        delay = (packet.ts - first) / speed - (clock() - begin)
        if delay > 0.005:
            sleep(delay)
        new = live.feed(packet)
        if new:
            if writer:
                writer.write(new)
            if on_alerts:
                on_alerts(new)
    tail = live.finish()
    if writer:
        writer.write(tail)
        writer.write_incidents()
    if on_alerts and tail:
        on_alerts(tail)
    return writer.count if writer else 0
