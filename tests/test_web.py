"""Tests du tableau de bord et du résumé (phase 5)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lab"))
import traffic_gen as gen  # noqa: E402

from aiids.report.llm_summary import template_summary  # noqa: E402
from aiids.web.dashboard import create_app  # noqa: E402


@pytest.fixture(scope="module")
def pcap(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("web")
    rng = __import__("random").Random(3)
    frames = gen.normal_traffic(rng, 1000.0, 15) + gen.scan(rng, 1050.0, gen.kit.EVIL)[0]
    return gen.kit.write(out / "w.pcap", frames)


def test_dashboard_endpoints(pcap) -> None:
    client = TestClient(create_app(pcap))
    assert client.get("/health").json()["status"] == "ok"
    report = client.get("/api/report").json()
    assert report["summary"]["incident_count"] >= 1
    incidents = client.get("/api/incidents").json()
    assert isinstance(incidents, list) and incidents
    home = client.get("/")
    assert home.status_code == 200 and "INC-" in home.text


def test_dashboard_empty() -> None:
    client = TestClient(create_app(None))
    assert client.get("/").status_code == 200
    assert client.get("/api/report").json()["summary"]["incident_count"] == 0


def test_template_summary() -> None:
    assert "Aucun incident" in template_summary({"summary": {"incident_count": 0}})
    data = {"summary": {"incident_count": 2, "by_class": {"scan": 1},
                        "by_severity": {"high": 1}, "attackers": ["1.1.1.1"]}}
    out = template_summary(data)
    assert "2 incident" in out and "high" in out
