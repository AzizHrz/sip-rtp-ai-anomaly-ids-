"""Tests de la corrélation d'incidents (phase 5)."""

from __future__ import annotations

from aiids.incidents.correlation import correlate, summarize
from aiids.rules.engine import Alert


def mk(ts, ip, cls, sev="medium", rule="R", src="rule", dst="") -> Alert:
    return Alert(rule, sev, "d", cls, ts, 0, ip, dst, {}, "EF-06", "", src)


def test_same_ip_within_window_merges() -> None:
    alerts = [mk(100, "1.1.1.1", "scan"), mk(110, "1.1.1.1", "bruteforce", "high")]
    incidents = correlate(alerts, window_s=60)
    assert len(incidents) == 1
    assert incidents[0].severity == "high"
    assert incidents[0].attack_classes == {"scan", "bruteforce"}


def test_gap_splits_incidents() -> None:
    alerts = [mk(100, "1.1.1.1", "scan"), mk(500, "1.1.1.1", "scan")]
    assert len(correlate(alerts, window_s=60)) == 2


def test_different_ips_separate() -> None:
    alerts = [mk(100, "1.1.1.1", "scan"), mk(105, "2.2.2.2", "scan")]
    assert len(correlate(alerts)) == 2


def test_attack_stage_progression() -> None:
    alerts = [mk(100, "1.1.1.1", "scan"), mk(110, "1.1.1.1", "bruteforce"),
              mk(120, "1.1.1.1", "invite_flood", "high")]
    inc = correlate(alerts)[0]
    assert inc.stage == "impact"


def test_detectors_tracked() -> None:
    alerts = [mk(100, "1.1.1.1", "scan", src="rule"),
              mk(105, "1.1.1.1", "invite_flood", src="ml_supervised")]
    inc = correlate(alerts)[0]
    assert inc.detectors == {"rule", "ml_supervised"}


def test_summary() -> None:
    incidents = correlate([mk(100, "1.1.1.1", "scan", "high"), mk(200, "2.2.2.2", "dos", "low")])
    summary = summarize(incidents)
    assert summary["incident_count"] == 2
    assert summary["by_severity"] == {"high": 1, "low": 1}
    assert summary["attackers"] == ["1.1.1.1", "2.2.2.2"]
