"""Tests des visualisations (SVG, ECharts, Rich, figures IA) et de l'export SIEM."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lab"))
import traffic_gen as gen  # noqa: E402

from aiids.cli import app  # noqa: E402
from aiids.core.analysis import analyze  # noqa: E402
from aiids.report.build import render_html, to_json  # noqa: E402
from aiids.report.charts import build_charts, viz_data  # noqa: E402
from aiids.siem.export import SEVERITY_NUM, export_jsonl, iter_events, time_offset  # noqa: E402
from aiids.web.dashboard import create_app  # noqa: E402


@pytest.fixture(scope="module")
def attack_pcap(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("viz")
    rng = __import__("random").Random(5)
    frames = gen.normal_traffic(rng, 1000.0, 15)
    frames += gen.invite_flood(rng, 1040.0, 120, 2, gen.kit.EVIL)[0]
    frames += gen.scan(rng, 1060.0, gen.kit.EVIL)[0]
    return gen.kit.write(out / "attack.pcap", frames)


@pytest.fixture(scope="module")
def result(attack_pcap):
    return analyze(attack_pcap, use_ml=False)


# ------------------------------------------------------------------ agrégats et SVG


def test_viz_data_shapes(result) -> None:
    viz = viz_data(to_json(result), result.alerts)
    assert viz["timeline"] and viz["timeline"][0]["start"] >= 0
    seconds = viz["rate"]["seconds"]
    assert len(viz["rate"]["rule"]) == len(seconds)
    assert sum(viz["rate"]["rule"]) == len(result.alerts)
    assert sum(viz["severity"].values()) == len(result.incidents)
    assert set(viz["stage"]) == {"reconnaissance", "accès", "exploitation", "impact"}


def test_viz_data_from_json_only(result) -> None:
    # sans la liste complète, on retombe sur les alertes conservées dans le JSON
    viz = viz_data(to_json(result))
    assert sum(sum(v) for k, v in viz["rate"].items() if k != "seconds") > 0


def test_build_charts_svg(result) -> None:
    charts = build_charts(to_json(result), result.alerts)
    assert {"timeline", "rate", "distribution"} <= set(charts)
    for svg in charts.values():
        assert svg.startswith("<svg") and "</svg>" in svg and "<?xml" not in svg


def test_report_html_embeds_figures(result) -> None:
    html = render_html(result)
    assert "Visualisations" in html and "<svg" in html and "Figure 1" in html
    assert "Visualisations" not in render_html(result, charts=False)


def test_clean_capture_has_no_charts(tmp_path) -> None:
    rng = __import__("random").Random(2)
    pcap = gen.kit.write(tmp_path / "clean.pcap", gen.normal_traffic(rng, 1000.0, 10))
    assert build_charts(to_json(analyze(pcap, use_ml=False))) == {}


# ------------------------------------------------------------------ export SIEM


def test_export_ecs_fields(result, tmp_path) -> None:
    path = tmp_path / "siem" / "aiids.jsonl"
    count = export_jsonl(result, path, now=2_000_000_000.0)
    lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert count == len(lines) == len(result.alerts) + len(result.incidents)
    alert = lines[0]
    for key in ("@timestamp", "event", "rule", "attack_class", "detector", "incident_id",
                "observer", "log"):
        assert key in alert
    assert alert["event"]["module"] == "aiids" and alert["event"]["dataset"] == "aiids.alert"
    assert alert["event"]["severity"] == SEVERITY_NUM[alert["log"]["level"]]
    assert all(e["incident_id"].startswith("INC-") for e in lines)
    assert any("source" in e and e["source"]["ip"] for e in lines)
    # jamais d'IP vide (un SIEM refuse "" pour un champ de type ip)
    assert all(e.get("destination", {"ip": "x"})["ip"] for e in lines)
    incidents = [e for e in lines if e["event"]["dataset"] == "aiids.incident"]
    assert len(incidents) == len(result.incidents)


def test_export_rebase_modes(result) -> None:
    now = 2_000_000_000.0
    last = max(a.ts for a in result.alerts)
    assert time_offset(result, "auto", now) == pytest.approx(now - last)  # PCAP synthétique
    assert time_offset(result, "none", now) == 0.0
    events = list(iter_events(result, rebase="auto", incidents=False, now=now))
    assert events[-1]["@timestamp"].startswith("2033-05-18")
    assert events[0]["aiids"]["pcap_ts"] < 2000
    with pytest.raises(ValueError):
        time_offset(result, "demain", now)


def test_export_append(result, tmp_path) -> None:
    path = tmp_path / "a.jsonl"
    first = export_jsonl(result, path, incidents=False)
    export_jsonl(result, path, incidents=False, append=True)
    assert len(path.read_text(encoding="utf-8").splitlines()) == 2 * first


def test_cli_export(attack_pcap, tmp_path) -> None:
    out = tmp_path / "cli.jsonl"
    res = CliRunner().invoke(app, ["export", str(attack_pcap), "--out", str(out), "--no-ml"])
    assert res.exit_code == 0, res.output
    assert "événement(s) ECS" in res.output and out.exists()
    bad = CliRunner().invoke(app, ["export", str(attack_pcap), "--out", str(out),
                                   "--no-ml", "--rebase", "x"])
    assert bad.exit_code != 0


# ------------------------------------------------------------------ console Rich


def test_detect_rich_svg(attack_pcap, tmp_path) -> None:
    svg = tmp_path / "detect.svg"
    res = CliRunner().invoke(app, ["detect", str(attack_pcap), "--rich", "--svg", str(svg)])
    assert res.exit_code == 0, res.output
    assert "AI-IDS-VoIP · detect" in res.output and "alerte(s)" in res.output
    assert svg.exists() and "<svg" in svg.read_text(encoding="utf-8")


def test_detect_plain_unchanged(attack_pcap) -> None:
    res = CliRunner().invoke(app, ["detect", str(attack_pcap), "--plain"])
    assert res.exit_code == 0 and "alerte(s) ; classes" in res.output


# ------------------------------------------------------------------ tableau de bord


def test_dashboard_viz(attack_pcap) -> None:
    client = TestClient(create_app(attack_pcap))
    page = client.get("/viz")
    assert page.status_code == 200 and "/static/echarts.min.js" in page.text
    assert client.get("/static/echarts.min.js").status_code == 200
    data = client.get("/api/viz").json()
    for key in ("timeline", "rate", "severity", "stage", "graph", "summary", "counters"):
        assert key in data
    assert data["summary"]["incident_count"] >= 1
    assert 'href="/viz"' in client.get("/").text


def test_dashboard_viz_empty() -> None:
    client = TestClient(create_app(None))
    assert client.get("/api/viz").json()["timeline"] == []


# ------------------------------------------------------------------ figures IA


def test_ml_figures(tmp_path) -> None:
    from aiids.ml.figures import confusion_matrix_figure, iforest_histogram_figure
    from aiids.ml.models import AnomalyModel, SupervisedModel
    from aiids.ml.train import Metrics, Trained

    rng = np.random.default_rng(0)
    normal = rng.normal(0, 1, (60, 3))
    anomaly = AnomalyModel(seed=0).fit(normal, ["a", "b", "c"])
    trained = Trained(
        supervised=SupervisedModel(), anomaly=anomaly, metrics=Metrics(), holdout_recall=0.9,
        y_test=["normal", "scan", "normal"], y_pred=["normal", "scan", "scan"],
        normal_scores=anomaly.score(normal), holdout_scores=anomaly.score(normal + 6),
        threshold=float(np.quantile(anomaly.score(normal), 0.95)),
    )
    paths = confusion_matrix_figure(trained, tmp_path) + iforest_histogram_figure(trained, tmp_path)
    assert {p.suffix for p in paths} == {".png", ".svg"}
    assert all(p.stat().st_size > 1000 for p in paths)
