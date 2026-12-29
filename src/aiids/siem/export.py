"""Export des alertes et incidents vers un SIEM (Wazuh, Elastic, Loki…).

Format : une ligne JSON par événement (*JSON lines*), avec des noms de champs proches
d'Elastic Common Schema (ECS) pour qu'un SIEM les indexe sans transformation :

``@timestamp``, ``event.*``, ``log.level``, ``source.ip``, ``destination.ip``, ``rule.*``,
``observer.*`` + champs propres au projet : ``attack_class``, ``detector``, ``incident_id``
et le groupe ``aiids.*`` (étape, exigence, trame, horodatage d'origine dans le PCAP).

Les PCAP du laboratoire sont synthétiques et commencent vers t = 1000 s (année 1970).
Le mode ``rebase="auto"`` décale alors les horodatages pour que le dernier événement tombe
à l'instant de l'export : les tableaux de bord « dernières 24 h » du SIEM les affichent
naturellement, et l'instant d'origine reste disponible dans ``aiids.pcap_ts``.
"""

from __future__ import annotations

import datetime
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from aiids import __version__
from aiids.core.analysis import AnalysisResult
from aiids.incidents.correlation import CLASS_STAGE, Incident
from aiids.rules.engine import Alert

#: gravité textuelle → ``event.severity`` ECS (entier, plus grand = plus grave)
SEVERITY_NUM = {"info": 1, "low": 3, "medium": 5, "high": 7, "critical": 9}
#: avant le 1er janvier 2000 : horodatage synthétique (PCAP généré hors ligne)
SYNTHETIC_BEFORE = 946_684_800.0
DATASET_ALERT = "aiids.alert"
DATASET_INCIDENT = "aiids.incident"


def _iso(ts: float) -> str:
    """Instant epoch → ISO 8601 UTC (millisecondes)."""
    return datetime.datetime.fromtimestamp(ts, datetime.UTC).isoformat(timespec="milliseconds")


def time_offset(result: AnalysisResult, rebase: str = "auto",
                now: float | None = None) -> float:
    """Décalage (s) à ajouter aux instants du PCAP selon le mode ``auto|now|none``."""
    if rebase not in ("auto", "now", "none"):
        raise ValueError(f"mode de recalage inconnu : {rebase}")
    stamps = [a.ts for a in result.alerts]
    if not stamps or rebase == "none":
        return 0.0
    if rebase == "auto" and min(stamps) >= SYNTHETIC_BEFORE:
        return 0.0
    current = now if now is not None else datetime.datetime.now(datetime.UTC).timestamp()
    return current - max(stamps)


def _base(observer_host: str) -> dict[str, Any]:
    return {
        "observer": {"type": "ids", "product": "AI-IDS-VoIP", "vendor": "3IDISC",
                     "version": __version__, "hostname": observer_host},
        "network": {"protocol": "sip", "application": "voip"},
    }


def alert_event(alert: Alert, pcap: str, incident_id: str, when: float, created: str,
                observer_host: str = "aiids") -> dict[str, Any]:
    """Un événement ECS pour une alerte ; ``when`` est l'instant (epoch) à indexer."""
    event: dict[str, Any] = {
        "@timestamp": _iso(when),
        "event": {"kind": "alert", "module": "aiids", "dataset": DATASET_ALERT,
                  "category": ["intrusion_detection", "network"], "type": ["info"],
                  "severity": SEVERITY_NUM.get(alert.severity, 1), "created": created},
        "log": {"level": alert.severity},
        "message": alert.description,
        "rule": {"id": alert.rule_id, "name": alert.rule_id,
                 "description": alert.description, "category": alert.attack_class},
        "attack_class": alert.attack_class,
        "detector": alert.source,
        "incident_id": incident_id,
        "aiids": {"stage": CLASS_STAGE.get(alert.attack_class, "reconnaissance"),
                  "requirement": alert.requirement, "pcap": pcap,
                  "pcap_ts": round(alert.ts, 3), "frame": alert.no},
        **_base(observer_host),
    }
    if alert.src_ip:
        event["source"] = {"ip": alert.src_ip}
    if alert.dst_ip:
        event["destination"] = {"ip": alert.dst_ip}
    score = alert.detail.get("score") if isinstance(alert.detail, dict) else None
    if isinstance(score, int | float):
        event["aiids"]["score"] = float(score)
    if alert.recommendation:
        event["aiids"]["recommendation"] = alert.recommendation
    return event


def incident_event(inc: Incident, pcap: str, offset: float, created: str,
                   observer_host: str = "aiids") -> dict[str, Any]:
    """Un événement ECS résumant un incident corrélé."""
    return {
        "@timestamp": _iso(inc.end_ts + offset),
        "event": {"kind": "alert", "module": "aiids", "dataset": DATASET_INCIDENT,
                  "category": ["intrusion_detection"], "type": ["info"],
                  "severity": SEVERITY_NUM.get(inc.severity, 1), "created": created,
                  "start": _iso(inc.start_ts + offset), "end": _iso(inc.end_ts + offset),
                  "duration": int((inc.end_ts - inc.start_ts) * 1e9)},
        "log": {"level": inc.severity},
        "message": (f"Incident {inc.incident_id} ({inc.severity}) depuis {inc.attacker_ip} : "
                    f"{', '.join(sorted(inc.attack_classes))} — {len(inc.alerts)} alerte(s)"),
        "rule": {"id": "AIIDS-INCIDENT", "name": "AIIDS-INCIDENT",
                 "category": ",".join(sorted(inc.attack_classes))},
        "attack_class": ",".join(sorted(inc.attack_classes)),
        "detector": ",".join(sorted(inc.detectors)),
        "incident_id": inc.incident_id,
        "source": {"ip": inc.attacker_ip},
        "aiids": {"stage": inc.stage, "pcap": pcap, "alert_count": len(inc.alerts),
                  "targets": sorted(inc.targets), "rules": sorted(inc.rule_ids)},
        **_base(observer_host),
    }


def iter_events(result: AnalysisResult, rebase: str = "auto", incidents: bool = True,
                now: float | None = None, observer_host: str = "aiids") -> Iterator[dict]:
    """Événements ECS : une alerte par ligne, puis (option) un résumé par incident."""
    offset = time_offset(result, rebase, now)
    created = _iso(now if now is not None else datetime.datetime.now(datetime.UTC).timestamp())
    owner: dict[int, str] = {}
    for inc in result.incidents:
        for alert in inc.alerts:
            owner[id(alert)] = inc.incident_id

    for alert in sorted(result.alerts, key=lambda a: a.ts):
        yield alert_event(alert, result.pcap, owner.get(id(alert), ""), alert.ts + offset,
                          created, observer_host)

    if not incidents:
        return
    for inc in sorted(result.incidents, key=lambda i: i.start_ts):
        yield incident_event(inc, result.pcap, offset, created, observer_host)


def export_jsonl(result: AnalysisResult, path: Path, rebase: str = "auto",
                 incidents: bool = True, append: bool = False,
                 now: float | None = None) -> int:
    """Écrit les événements dans ``path`` (JSON lines) ; renvoie le nombre de lignes."""
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with path.open("a" if append else "w", encoding="utf-8") as handle:
        for event in iter_events(result, rebase=rebase, incidents=incidents, now=now):
            handle.write(json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")
            count += 1
    return count
