"""Tableau de bord FastAPI (EF-14) : incidents, graphes QoS, dernière analyse."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from aiids.core.analysis import analyze
from aiids.report.build import to_json
from aiids.report.charts import viz_data

STATIC = Path(__file__).parent / "static"
VIZ_PAGE = Path(__file__).parent / "templates" / "viz.html"


def create_app(pcap: str | Path | None = None, live: Any = None) -> FastAPI:
    """Crée l'application ; analyse un PCAP au démarrage si fourni.

    ``live`` (un :class:`aiids.core.replay.LiveAnalysis`) active le mode « en direct » :
    chaque requête renvoie l'état de l'analyse à l'instant présent, pendant le rejeu.
    """
    app = FastAPI(title="AI-IDS-VoIP", version="0.1.0")
    state: dict[str, Any] = {"report": None, "viz": None}

    def _current() -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        if live is not None:
            return live.snapshot()
        return state["report"], state["viz"]

    def _load(path: str | Path) -> None:
        result = analyze(path)
        state["report"] = to_json(result)
        state["viz"] = viz_data(state["report"], result.alerts)

    if pcap is not None:
        _load(pcap)
    if STATIC.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC)), name="static")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/analyze")
    def analyze_endpoint(path: str) -> JSONResponse:
        _load(path)
        return JSONResponse(state["report"])

    @app.get("/api/report")
    def api_report() -> JSONResponse:
        report, _viz = _current()
        return JSONResponse(report or {"summary": {"incident_count": 0}})

    @app.get("/api/incidents")
    def api_incidents() -> JSONResponse:
        report, _viz = _current()
        return JSONResponse((report or {}).get("incidents", []))

    @app.get("/api/status")
    def api_status() -> JSONResponse:
        """Avancement du rejeu (``live: false`` pour une analyse statique)."""
        return JSONResponse(live.progress() if live is not None else {"live": False})

    @app.get("/api/viz")
    def api_viz() -> JSONResponse:
        """Agrégats pour les graphes interactifs (chronologie, débit, gravité, graphe)."""
        report, viz_state = _current()
        report = report or {}
        return JSONResponse({"pcap": report.get("pcap", ""),
                             "summary": report.get("summary", {"incident_count": 0}),
                             "counters": report.get("counters", {}),
                             "status": live.progress() if live is not None else {"live": False},
                             **(viz_state or viz_data(report))})

    @app.get("/viz", response_class=HTMLResponse)
    def viz() -> str:
        """Tableau de bord interactif (ECharts servi en local, aucun CDN)."""
        return VIZ_PAGE.read_text(encoding="utf-8")

    @app.get("/", response_class=HTMLResponse)
    def home() -> str:
        report, _viz = _current()
        if not report:
            return ("<h1>AI-IDS-VoIP</h1><p>Aucune analyse. POST /analyze?path=...</p>"
                    '<p><a href="/viz">Tableau de bord interactif</a></p>')

        # reconstruit un rendu HTML à partir du JSON stocké
        nav = ('<div style="background:#1d2329;color:#fff;padding:8px 18px;font:14px system-ui">'
               'AI-IDS-VoIP · <a style="color:#9cd0ff" href="/viz">tableau de bord '
               'interactif</a> · <a style="color:#9cd0ff" href="/api/report">JSON</a></div>')
        return _render_from_json(report).replace("<body>", "<body>" + nav, 1)

    return app


def _render_from_json(data: dict[str, Any]) -> str:
    """Rend le HTML directement depuis le JSON (sans réanalyser)."""
    from jinja2 import Environment, FileSystemLoader, select_autoescape

    from aiids.incidents.correlation import CLASS_STAGE

    templates = Path(__file__).resolve().parents[1] / "report" / "templates"
    env = Environment(loader=FileSystemLoader(str(templates)),
                      autoescape=select_autoescape(["html"]))
    return env.get_template("report.html.j2").render(r=data, class_stage=CLASS_STAGE)
