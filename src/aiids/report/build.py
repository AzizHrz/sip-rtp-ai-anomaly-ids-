"""Construction des rapports HTML, JSON et PDF (EF-12)."""

from __future__ import annotations

import datetime
import json
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from aiids.core.analysis import AnalysisResult, write_evidence
from aiids.incidents.correlation import CLASS_STAGE

TEMPLATES = Path(__file__).parent / "templates"
RECOMMENDATIONS = {
    "invite_flood": "Limiter le débit par IP (seau à jetons) ; fail2ban.",
    "register_flood": "Limiter les REGISTER par IP ; imposer l'authentification Digest.",
    "bruteforce": "Bannir l'IP (fail2ban) ; mots de passe forts ; verrouillage de compte.",
    "scan": "Uniformiser les réponses d'erreur ; limiter OPTIONS/REGISTER.",
    "spoofed_bye": "Activer SIP/TLS pour authentifier les requêtes intra-dialogue.",
    "spoofing": "SIP/TLS ; vérifier l'ancrage d'enregistrement.",
    "rtp_injection": "Activer SRTP et strictrtp ; filtrer le média aux adresses négociées.",
    "arp_spoof": "Dynamic ARP Inspection sur le commutateur ; VLAN voix isolé.",
    "interception": "SRTP + SIP/TLS de bout en bout.",
    "qos": "Vérifier la charge ; écarter un DoS concomitant avant de conclure.",
}


def _env() -> Environment:
    return Environment(loader=FileSystemLoader(str(TEMPLATES)),
                       autoescape=select_autoescape(["html"]))


def _recommendations(classes: set[str]) -> list[str]:
    seen: list[str] = []
    for cls in classes:
        rec = RECOMMENDATIONS.get(cls)
        if rec and rec not in seen:
            seen.append(rec)
    return seen or ["Aucune action : aucun incident retenu."]


def to_json(result: AnalysisResult) -> dict[str, Any]:
    """Représentation JSON stable du rapport (EF-12)."""
    return {
        "schema": "aiids-report/1",
        "generated_at": datetime.datetime.now(datetime.UTC).isoformat(),
        "pcap": result.pcap,
        "packet_count": result.packet_count,
        "duration_s": round(result.duration_s, 3),
        "counters": result.counters,
        "used_ml": result.used_ml,
        "summary": result.summary,
        "incidents": [
            {
                "id": inc.incident_id, "attacker_ip": inc.attacker_ip,
                "severity": inc.severity, "stage": inc.stage,
                "start_ts": round(inc.start_ts, 3), "end_ts": round(inc.end_ts, 3),
                "attack_classes": sorted(inc.attack_classes),
                "targets": sorted(inc.targets), "detectors": sorted(inc.detectors),
                "alert_count": len(inc.alerts),
                "recommendations": _recommendations(inc.attack_classes),
                "alerts": [
                    {"rule_id": a.rule_id, "severity": a.severity, "ts": round(a.ts, 3),
                     "description": a.description, "src_ip": a.src_ip, "dst_ip": a.dst_ip,
                     "attack_class": a.attack_class, "requirement": a.requirement,
                     "source": a.source, "detail": a.detail}
                    for a in inc.alerts[:50]
                ],
            }
            for inc in sorted(result.incidents,
                              key=lambda i: (["info", "low", "medium", "high", "critical"]
                                             .index(i.severity)), reverse=True)
        ],
    }


def render_html(result: AnalysisResult, charts: bool = True) -> str:
    """Rapport HTML autonome (EF-12), avec graphes SVG statiques si disponibles."""
    data = to_json(result)
    figures: dict[str, str] = {}
    if charts:
        from aiids.report.charts import build_charts

        figures = build_charts(data, result.alerts)
    template = _env().get_template("report.html.j2")
    return template.render(r=data, class_stage=CLASS_STAGE, charts=figures)


def write_reports(result: AnalysisResult, out_dir: Path, pcap: str | Path,
                  pdf: bool = True, charts: bool = True) -> dict[str, Path]:
    """Écrit JSON, HTML (+ PDF si WeasyPrint dispo) et les PCAP de preuve."""
    out_dir.mkdir(parents=True, exist_ok=True)
    data = to_json(result)
    outputs: dict[str, Path] = {}
    json_path = out_dir / "report.json"
    json_path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    outputs["json"] = json_path
    html = render_html(result, charts=charts)
    html_path = out_dir / "report.html"
    html_path.write_text(html, encoding="utf-8")
    outputs["html"] = html_path
    evidence_dir = out_dir / "evidence"
    for inc in result.incidents:
        write_evidence(pcap, inc, evidence_dir)
    if pdf:
        pdf_path = out_dir / "report.pdf"
        if _write_pdf(html, pdf_path):
            outputs["pdf"] = pdf_path
    return outputs


def _write_pdf(html: str, path: Path) -> bool:
    try:
        from weasyprint import HTML
    except Exception:  # pragma: no cover - dépend des libs système
        return False
    try:
        HTML(string=html).write_pdf(str(path))
        return True
    except Exception:  # pragma: no cover
        return False
