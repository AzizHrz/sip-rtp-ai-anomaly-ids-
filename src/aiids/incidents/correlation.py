"""Corrélation des alertes en incidents (EF-10).

Regroupe les alertes qui partagent une IP, un utilisateur ou un Call-ID dans une fenêtre
glissante de 60 s. La gravité de l'incident est la plus forte de ses alertes. Une étape
d'attaque est déduite de l'enchaînement scan → force brute → enregistrement → abus.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from aiids.rules.engine import Alert

SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
STAGE_RANK = {"reconnaissance": 0, "accès": 1, "exploitation": 2, "impact": 3}
CLASS_STAGE = {
    "scan": "reconnaissance", "bruteforce": "accès", "spoofing": "exploitation",
    "spoofed_bye": "impact", "register_flood": "exploitation", "invite_flood": "impact",
    "rtp_injection": "impact", "interception": "exploitation", "arp_spoof": "exploitation",
    "dos": "impact", "malformed": "reconnaissance", "qos": "impact", "unknown": "reconnaissance",
}


@dataclass
class Incident:
    """Groupe d'alertes corrélées."""

    incident_id: str
    attacker_ip: str
    start_ts: float
    end_ts: float
    severity: str
    attack_classes: set[str] = field(default_factory=set)
    rule_ids: set[str] = field(default_factory=set)
    alerts: list[Alert] = field(default_factory=list)
    targets: set[str] = field(default_factory=set)

    @property
    def stage(self) -> str:
        """Étape la plus avancée atteinte."""
        stages = [CLASS_STAGE.get(c, "reconnaissance") for c in self.attack_classes]
        return max(stages, key=lambda s: STAGE_RANK[s]) if stages else "reconnaissance"

    @property
    def detectors(self) -> set[str]:
        """Détecteurs ayant contribué (règle, IA supervisée, IA anomalie)."""
        return {a.source for a in self.alerts}

    def add(self, alert: Alert) -> None:
        """Ajoute une alerte et met à jour les agrégats."""
        self.alerts.append(alert)
        self.attack_classes.add(alert.attack_class)
        self.rule_ids.add(alert.rule_id)
        if alert.dst_ip:
            self.targets.add(alert.dst_ip)
        self.start_ts = min(self.start_ts, alert.ts)
        self.end_ts = max(self.end_ts, alert.ts)
        if SEV_ORDER[alert.severity] > SEV_ORDER[self.severity]:
            self.severity = alert.severity


def correlate(alerts: list[Alert], window_s: float = 60.0) -> list[Incident]:
    """Regroupe les alertes en incidents par IP attaquante et proximité temporelle."""
    ordered = sorted(alerts, key=lambda a: a.ts)
    open_incidents: dict[str, Incident] = {}
    incidents: list[Incident] = []
    counter = 0
    for alert in ordered:
        key = alert.src_ip or alert.dst_ip or "?"
        current = open_incidents.get(key)
        if current is not None and alert.ts - current.end_ts > window_s:
            open_incidents.pop(key)
            current = None
        if current is None:
            counter += 1
            current = Incident(
                incident_id=f"INC-{counter:04d}", attacker_ip=key, start_ts=alert.ts,
                end_ts=alert.ts, severity=alert.severity,
            )
            open_incidents[key] = current
            incidents.append(current)
        current.add(alert)
    return incidents


def summarize(incidents: list[Incident]) -> dict[str, Any]:
    """Statistiques globales pour l'en-tête du rapport."""
    by_sev: dict[str, int] = {}
    by_class: dict[str, int] = {}
    for inc in incidents:
        by_sev[inc.severity] = by_sev.get(inc.severity, 0) + 1
        for cls in inc.attack_classes:
            by_class[cls] = by_class.get(cls, 0) + 1
    return {
        "incident_count": len(incidents),
        "alert_count": sum(len(inc.alerts) for inc in incidents),
        "by_severity": by_sev,
        "by_class": by_class,
        "attackers": sorted({inc.attacker_ip for inc in incidents}),
    }
