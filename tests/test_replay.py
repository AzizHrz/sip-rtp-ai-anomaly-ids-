"""Tests du rejeu « temps réel » (aiids replay) et du tableau de bord en direct."""

from __future__ import annotations

import datetime
import json
import sys
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lab"))
import traffic_gen as gen  # noqa: E402

from aiids.cli import app  # noqa: E402
from aiids.core.analysis import analyze  # noqa: E402
from aiids.core.replay import LiveAnalysis, pcap_span, replay  # noqa: E402
from aiids.web.dashboard import create_app  # noqa: E402


@pytest.fixture(scope="module")
def attack_pcap(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("replay")
    rng = __import__("random").Random(4)
    frames = gen.normal_traffic(rng, 1000.0, 10)
    frames += gen.invite_flood(rng, 1030.0, 120, 2, gen.kit.EVIL)[0]
    frames += gen.scan(rng, 1045.0, gen.kit.EVIL)[0]
    return gen.kit.write(out / "attack.pcap", frames)


class FakeClock:
    """Horloge simulée : sleep() avance le temps sans attendre."""

    def __init__(self) -> None:
        self.now = 0.0
        self.slept = 0.0

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds
        self.slept += seconds


def test_replay_matches_batch_analysis(attack_pcap) -> None:
    live = LiveAnalysis(attack_pcap, use_ml=False)
    fake = FakeClock()
    replay(live, speed=1.0, sleep=fake.sleep, clock=fake.clock)
    batch = analyze(attack_pcap, use_ml=False)
    result = live.result()
    assert len(result.alerts) == len(batch.alerts)
    assert [i.attacker_ip for i in result.incidents] == [i.attacker_ip for i in batch.incidents]
    assert live.finished and not live.running


def test_replay_respects_speed(attack_pcap) -> None:
    span = pcap_span(attack_pcap)
    for speed in (1.0, 10.0):
        fake = FakeClock()
        replay(LiveAnalysis(attack_pcap, use_ml=False), speed=speed, sleep=fake.sleep,
               clock=fake.clock)
        assert fake.slept == pytest.approx(span / speed, rel=0.02)
    with pytest.raises(ValueError):
        replay(LiveAnalysis(attack_pcap, use_ml=False), speed=0)


def test_alerts_appear_progressively(attack_pcap) -> None:
    live = LiveAnalysis(attack_pcap, use_ml=False)
    fake = FakeClock()
    seen: list[int] = []
    replay(live, speed=1.0, sleep=fake.sleep, clock=fake.clock,
           on_alerts=lambda new: seen.append(len(live.alerts)))
    assert len(seen) > 3 and seen == sorted(seen)  # le total ne fait que croître


def test_siem_file_written_live(attack_pcap, tmp_path) -> None:
    siem = tmp_path / "live.jsonl"
    live = LiveAnalysis(attack_pcap, use_ml=False)
    fake = FakeClock()
    count = replay(live, speed=1.0, siem_file=siem, sleep=fake.sleep, clock=fake.clock)
    lines = [json.loads(x) for x in siem.read_text(encoding="utf-8").splitlines()]
    result = live.result()
    assert count == len(lines) == len(result.alerts) + len(result.incidents)
    alerts = [e for e in lines if e["event"]["dataset"] == "aiids.alert"]
    stamps = [datetime.datetime.fromisoformat(e["@timestamp"]) for e in alerts]
    # écrits dans l'ordre où l'IDS les découvre ; @timestamp = instant de l'événement dans la
    # capture, recalé sur l'horloge du rejeu (décalage constant)
    offsets = {round(st.timestamp() - e["aiids"]["pcap_ts"], 2) for st, e in zip(stamps, alerts,
                                                                              strict=True)}
    assert max(offsets) - min(offsets) < 0.01
    # horodatages sur l'horloge du rejeu : aujourd'hui, pas en 1970
    assert stamps[0].year >= 2024
    assert all(e["incident_id"].startswith("INC-") for e in alerts)
    assert lines[-1]["event"]["dataset"] == "aiids.incident"


def test_stop_event_interrupts(attack_pcap) -> None:
    stop = threading.Event()
    stop.set()
    live = LiveAnalysis(attack_pcap, use_ml=False)
    replay(live, speed=1.0, stop=stop, sleep=lambda s: None)
    assert live.finished and live.result().packet_count == 0


def test_dashboard_live_mode(attack_pcap) -> None:
    live = LiveAnalysis(attack_pcap, use_ml=False)
    client = TestClient(create_app(live=live))
    before = client.get("/api/viz").json()
    assert before["status"]["live"] is True and before["summary"]["incident_count"] == 0
    fake = FakeClock()
    replay(live, speed=1.0, sleep=fake.sleep, clock=fake.clock)
    after = client.get("/api/viz").json()
    assert after["status"]["finished"] is True and after["status"]["percent"] == 100.0
    assert after["summary"]["incident_count"] >= 1 and after["timeline"]
    assert len(after["rate"]["seconds"]) == len(after["rate"]["rule"])
    assert client.get("/api/status").json()["alerts"] == len(live.alerts)
    assert "INC-" in client.get("/").text


def test_dashboard_static_mode_unchanged(attack_pcap) -> None:
    client = TestClient(create_app(attack_pcap))
    assert client.get("/api/status").json() == {"live": False}
    assert client.get("/api/viz").json()["status"] == {"live": False}


def test_cli_replay_headless(attack_pcap, tmp_path) -> None:
    siem = tmp_path / "cli.jsonl"
    res = CliRunner().invoke(app, ["replay", str(attack_pcap), "--speed", "1000", "--no-web",
                                   "--no-ml", "--siem-file", str(siem)])
    assert res.exit_code == 0, res.output
    assert "Fin du rejeu" in res.output and siem.exists()
    bad = CliRunner().invoke(app, ["replay", str(attack_pcap), "--speed", "0", "--no-web"])
    assert bad.exit_code != 0
