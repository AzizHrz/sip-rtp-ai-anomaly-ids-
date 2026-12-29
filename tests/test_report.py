"""Tests de l'analyse complète et des rapports (phase 5)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lab"))
import traffic_gen as gen  # noqa: E402

from aiids.core.analysis import analyze  # noqa: E402
from aiids.report.build import render_html, to_json, write_reports  # noqa: E402


@pytest.fixture(scope="module")
def mixed_pcap(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("rep")
    rng = __import__("random").Random(9)
    frames = gen.normal_traffic(rng, 1000.0, 20)
    frames += gen.invite_flood(rng, 1050.0, 200, 3, gen.kit.EVIL)[0]
    frames += gen.scan(rng, 1070.0, gen.kit.EVIL)[0]
    frames += gen.spoofed_bye(rng, 1090.0, gen.kit.EVIL)[0]
    return gen.kit.write(out / "mixed.pcap", frames)


def test_analysis_finds_incidents(mixed_pcap) -> None:
    result = analyze(mixed_pcap, use_ml=False)
    assert result.summary["incident_count"] >= 1
    classes = set().union(*[i.attack_classes for i in result.incidents])
    assert {"invite_flood", "scan", "spoofed_bye"} & classes


def test_json_schema_and_recommendations(mixed_pcap) -> None:
    data = to_json(analyze(mixed_pcap, use_ml=False))
    assert data["schema"] == "aiids-report/1"
    assert "incidents" in data and data["incidents"]
    inc = data["incidents"][0]
    for key in ("id", "severity", "stage", "attack_classes", "recommendations"):
        assert key in inc
    # une recommandation de remédiation est présente dès qu'une classe connue est impliquée
    assert any(i["recommendations"] for i in data["incidents"])


def test_json_is_valid_and_serializable(mixed_pcap) -> None:
    data = to_json(analyze(mixed_pcap, use_ml=False))
    assert json.loads(json.dumps(data))["pcap"] == "mixed.pcap"


def test_html_renders(mixed_pcap) -> None:
    html = render_html(analyze(mixed_pcap, use_ml=False))
    assert "<html" in html and "Rapport de sécurité VoIP" in html
    assert "INC-" in html


def test_write_reports_and_evidence(mixed_pcap, tmp_path) -> None:
    result = analyze(mixed_pcap, use_ml=False)
    outputs = write_reports(result, tmp_path / "out", mixed_pcap, pdf=False)
    assert outputs["json"].exists() and outputs["html"].exists()
    evidence = list((tmp_path / "out" / "evidence").glob("*.pcap"))
    assert evidence  # au moins un PCAP de preuve


def test_clean_capture_reports_no_incident(tmp_path) -> None:
    rng = __import__("random").Random(1)
    pcap = gen.kit.write(tmp_path / "clean.pcap", gen.normal_traffic(rng, 1000.0, 15))
    result = analyze(pcap, use_ml=False)
    assert result.summary["incident_count"] == 0
    assert "Aucun incident" in render_html(result)
