"""Interface en ligne de commande d'AI-IDS-VoIP."""

import sys
import time
from pathlib import Path
from typing import Annotated

import typer

from aiids import __version__
from aiids.capture.pcap import iter_packets
from aiids.core.correlator import Correlator

app = typer.Typer(help="AI-IDS-VoIP : analyseur VoIP avec détection d'anomalies par IA.")


@app.callback()
def main() -> None:
    """Point d'entrée de la CLI."""


@app.command()
def analyze(pcap: Path) -> None:
    """Analyse un fichier PCAP/PCAPNG."""
    correlator = Correlator()
    begin = time.perf_counter()
    facts = 0
    for packet in iter_packets(pcap):
        facts += len(correlator.process(packet))
    facts += len(correlator.flush())
    elapsed = time.perf_counter() - begin
    packets = correlator.counters["packets"]
    typer.echo(f"{packets} paquets en {elapsed:.2f} s ({packets / max(elapsed, 1e-9):.0f} p/s)")
    typer.echo(f"SIP={correlator.counters['sip']} RTP={correlator.counters['rtp']} "
               f"appels={len(correlator.dialogs)} faits={facts}")


@app.command()
def detect(pcap: Path, max_shown: int = 20,
           rich: Annotated[bool | None, typer.Option(
               "--rich/--plain", help="Affichage Rich (défaut : si terminal).")] = None,
           svg: Annotated[Path | None, typer.Option(
               help="Enregistre la console Rich en SVG.")] = None,
           ) -> None:
    """Analyse un PCAP et affiche les alertes des règles, par gravité."""
    from collections import Counter

    from aiids.console import render_alerts, rich_available
    from aiids.core.pipeline import Pipeline

    pipeline = Pipeline()
    alerts = pipeline.analyze_pcap(pcap)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    alerts.sort(key=lambda a: (order.get(a.severity, 9), a.ts))
    use_rich = (sys.stdout.isatty() if rich is None else rich) or svg is not None
    if use_rich and rich_available():
        render_alerts(alerts, pcap.name, max_shown=max_shown, svg=svg)
        return
    by_class = Counter(a.attack_class for a in alerts)
    typer.echo(f"{len(alerts)} alerte(s) ; classes : {dict(by_class)}")
    for alert in alerts[:max_shown]:
        typer.echo(f"  [{alert.severity:8s}] {alert.rule_id:26s} @ {alert.ts:10.1f} "
                   f"{alert.src_ip:15s} {alert.description}")
    if len(alerts) > max_shown:
        typer.echo(f"  ... et {len(alerts) - max_shown} de plus")


ml_app = typer.Typer(help="Modèles d'IA : entraînement, inférence, téléchargement.")
app.add_typer(ml_app, name="ml")


@ml_app.command("train")
def ml_train(raw: Path = Path("data/raw"), seed: int = 42,
             figures: Annotated[Path | None, typer.Option(
                 help="Dossier où écrire les figures (confusion, SHAP, scores IForest).")] = None,
             ) -> None:
    """Entraîne les modèles locaux et écrit docs/EVALUATION.md."""
    from aiids.ml.train import save_models, train_and_eval, write_evaluation

    trained = train_and_eval(raw, seed=seed)
    info = save_models(trained)
    write_evaluation(trained, Path("docs/EVALUATION.md"))
    typer.echo(f"exactitude={trained.metrics.accuracy:.3f} macro_f1={trained.metrics.macro_f1:.3f} "
               f"rappel_inedit={trained.holdout_recall:.2f} onnx={info['onnx']}")
    if figures is not None:
        from aiids.ml.figures import write_figures

        for path in write_figures(trained, figures):
            typer.echo(f"  figure : {path}")


@ml_app.command("fetch-models")
def ml_fetch() -> None:
    """Télécharge les modèles pré-entraînés (MiniLM) dans models/pretrained/."""
    from aiids.ml.transformer import fetch_models

    ok = fetch_models()
    typer.echo("MiniLM téléchargé." if ok else "Échec : installez sentence-transformers.")


@app.command()
def report(pcap: Path, out: Path = Path("reports"), no_ml: bool = False,
           pdf: bool = True,
           charts: Annotated[bool, typer.Option(
               "--charts/--no-charts", help="Graphes SVG dans le rapport.")] = True) -> None:
    """Analyse un PCAP et génère les rapports HTML, JSON (et PDF)."""
    import time

    from aiids.core.analysis import analyze
    from aiids.report.build import write_reports

    begin = time.perf_counter()
    result = analyze(pcap, use_ml=not no_ml)
    outputs = write_reports(result, out, pcap, pdf=pdf, charts=charts)
    elapsed = time.perf_counter() - begin
    typer.echo(f"{result.summary['incident_count']} incident(s), "
               f"{result.summary['alert_count']} alerte(s) en {elapsed:.1f} s "
               f"(IA {'oui' if result.used_ml else 'non'})")
    for kind, path in outputs.items():
        typer.echo(f"  {kind}: {path}")


@app.command()
def live(interface: str = "any", bpf: str = "", seconds: float = 30.0,
         out: Path = Path("reports")) -> None:
    """Capture en direct puis génère un rapport (nécessite cap_net_raw)."""
    from aiids.capture.live import iter_live
    from aiids.config import load_config
    from aiids.core.analysis import AnalysisResult
    from aiids.core.correlator import Correlator
    from aiids.incidents.correlation import correlate, summarize
    from aiids.report.build import write_reports
    from aiids.rules.engine import RuleEngine

    cfg = load_config()
    correlator = Correlator(cfg)
    engine = RuleEngine.from_dir()
    alerts = []
    bpf_filter = bpf or cfg["capture"]["bpf"]
    typer.echo(f"Capture {seconds}s sur {interface} (filtre: {bpf_filter})...")
    for packet in iter_live(interface, bpf_filter, seconds):
        for fact in correlator.process(packet):
            alerts.extend(engine.evaluate(fact))
    for fact in correlator.flush():
        alerts.extend(engine.evaluate(fact))
    incidents = correlate(alerts, cfg["incidents"]["window_s"])
    result = AnalysisResult("live", correlator.counters["packets"], seconds,
                            dict(correlator.counters), alerts, incidents,
                            summarize(incidents), False)
    outputs = write_reports(result, out, "", pdf=False)
    typer.echo(f"{len(incidents)} incident(s). Rapport : {outputs.get('html')}")


@app.command()
def lab(action: str = typer.Argument("gen"), out: Path = Path("data/raw"),
        seed: int = 42) -> None:
    """Gère le laboratoire. 'gen' : génère les PCAP étiquetés (recommandé, hors ligne)."""
    if action == "gen":
        import subprocess

        subprocess.run([sys.executable, "lab/traffic_gen.py", "--out", str(out),
                        "--seed", str(seed)], check=True)
    elif action in ("up", "down"):
        import subprocess

        cmd = ["docker", "compose", "-f", "lab/docker-compose.yml",
               "up" if action == "up" else "down"]
        if action == "up":
            cmd.append("-d")
        subprocess.run(cmd, check=False)
    else:
        typer.echo("actions : gen | up | down")


@app.command()
def serve(pcap: Path | None = None, host: str = "127.0.0.1",
          port: int = 8000) -> None:
    """Lance le tableau de bord web (EF-14)."""
    import uvicorn

    from aiids.web.dashboard import create_app

    uvicorn.run(create_app(pcap), host=host, port=port)


@app.command()
def export(pcap: Path,
           out: Annotated[Path, typer.Option(help="Fichier JSON lines.")] = Path(
               "siem/data/aiids.jsonl"),
           no_ml: bool = False,
           rebase: Annotated[str, typer.Option(
               help="Recalage temporel : auto | now | none.")] = "auto",
           incidents: Annotated[bool, typer.Option(
               "--incidents/--no-incidents", help="Ajoute un résumé par incident.")] = True,
           append: Annotated[bool, typer.Option(
               "--append/--overwrite", help="Ajoute au fichier (SIEM qui le suit).")] = False,
           ) -> None:
    """Exporte alertes et incidents en JSON lines (champs ECS) pour un SIEM."""
    from aiids.core.analysis import analyze
    from aiids.siem.export import export_jsonl

    if rebase not in ("auto", "now", "none"):
        raise typer.BadParameter("rebase doit valoir auto, now ou none")
    result = analyze(pcap, use_ml=not no_ml)
    count = export_jsonl(result, out, rebase=rebase, incidents=incidents, append=append)
    typer.echo(f"{count} événement(s) ECS écrits dans {out} "
               f"({len(result.alerts)} alerte(s), {len(result.incidents)} incident(s))")


@app.command()
def replay(pcap: Path,
           speed: Annotated[float, typer.Option(
               help="Facteur de vitesse (1 = rythme réel, 5 = cinq fois plus vite).")] = 1.0,
           siem_file: Annotated[Path | None, typer.Option(
               help="JSON lines suivi par le SIEM (ex. siem/data/aiids.jsonl).")] = None,
           web: Annotated[bool, typer.Option(
               "--web/--no-web", help="Tableau de bord /viz en direct pendant le rejeu.")] = True,
           host: str = "127.0.0.1", port: int = 8020, no_ml: bool = False,
           linger: Annotated[float, typer.Option(
               help="Secondes avant le départ (temps d'ouvrir /viz).")] = 3.0,
           ) -> None:
    """Rejoue un PCAP au rythme réel : alertes vers le SIEM et /viz en direct."""
    import threading

    from aiids.core.replay import LiveAnalysis
    from aiids.core.replay import replay as run_replay

    if speed <= 0:
        raise typer.BadParameter("speed doit être > 0")
    live = LiveAnalysis(pcap, use_ml=not no_ml)
    done = threading.Event()

    shown = {"t": -1.0}

    def progress(new: list) -> None:
        t = live.last_ts - (live.first_ts or live.last_ts)
        if t - shown["t"] >= 1.0:  # au plus une ligne par seconde de capture
            shown["t"] = t
            worst = min(new, key=lambda a: ["critical", "high", "medium", "low", "info"]
                        .index(a.severity))
            typer.echo(f"  t={t:6.1f} s  total={len(live.alerts):4d}  "
                       f"[{worst.severity}] {worst.rule_id} {worst.src_ip}")

    def worker() -> None:
        time.sleep(linger if web else 0.0)
        typer.echo(f"Rejeu de {pcap.name} à x{speed:g}…")
        count = run_replay(live, speed=speed, siem_file=siem_file, on_alerts=progress)
        result = live.result()
        typer.echo(f"Fin du rejeu : {len(result.alerts)} alerte(s), "
                   f"{len(result.incidents)} incident(s)"
                   + (f", {count} événement(s) écrits dans {siem_file}" if siem_file else ""))
        done.set()

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    if web:
        import uvicorn

        from aiids.web.dashboard import create_app

        typer.echo(f"Tableau de bord en direct : http://{host}:{port}/viz (Ctrl+C pour quitter)")
        uvicorn.run(create_app(live=live), host=host, port=port, log_level="warning")
    else:
        done.wait()


@app.command()
def version() -> None:
    """Affiche la version."""
    typer.echo(__version__)
