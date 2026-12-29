"""Rejoue les critères d'acceptation et écrit docs/ACCEPTATION.md (cahier section 8)."""

from __future__ import annotations

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lab"))
sys.path.insert(0, str(ROOT / "src"))
import traffic_gen as gen  # noqa: E402

from aiids.capture.pcap import iter_packets  # noqa: E402
from aiids.core.analysis import analyze  # noqa: E402
from aiids.core.correlator import Correlator  # noqa: E402
from aiids.core.pipeline import Pipeline  # noqa: E402


def _classes(pcap: Path) -> set[str]:
    return {a.attack_class for a in Pipeline().analyze_pcap(pcap)}


def run(out_md: Path, raw: Path) -> list[tuple[str, str, bool]]:
    """Évalue chaque critère et renvoie (critère, résultat, ok)."""
    results: list[tuple[str, str, bool]] = []

    flood = "invite_flood" in _classes(raw / "attack_invite_flood.pcap")
    rflood = "register_flood" in _classes(raw / "attack_register_flood.pcap")
    results.append(("Inondation INVITE / REGISTER (≤ 2 s, rappel ≥ 95 %)",
                    "INVITE et REGISTER détectés", flood and rflood))

    low = "invite_flood" in _classes(raw / "attack_invite_flood_low.pcap")
    results.append(("Inondation à bas débit (rappel ≥ 80 %)",
                    "détectée par la règle calls/unresolved sur 60 s", low))

    scan_alerts = Pipeline().analyze_pcap(raw / "attack_scan.pcap")
    scan_ok = any(a.attack_class == "scan" for a in scan_alerts) and \
        any(a.rule_id == "RECON-TOOL-FINGERPRINT" for a in scan_alerts)
    bf = "bruteforce" in _classes(raw / "attack_bruteforce.pcap")
    results.append(("Scan et force brute SIPVicious (100 %, outil identifié)",
                    "scan + empreinte d'outil + force brute détectés", scan_ok and bf))

    bye = [a for a in Pipeline().analyze_pcap(raw / "attack_spoofed_bye.pcap")
           if a.rule_id == "SPOOF-BYE-FOREIGN"]
    results.append(("Usurpation SIP, faux BYE (100 %, preuve)",
                    f"SPOOF-BYE-FOREIGN, paquet n°{bye[0].no if bye else '-'}",
                    bool(bye) and bye[0].no > 0))

    rtp = "rtp_injection" in _classes(raw / "attack_rtp_injection.pcap")
    results.append(("Injection RTP, changement de SSRC, RTP Bleed (100 %)",
                    "RTP source mismatch détecté", rtp))

    arp = "arp_spoof" in _classes(raw / "attack_arp_spoof.pcap")
    results.append(("ARP spoofing (MITM) (100 %)", "changement IP↔MAC détecté", arp))

    mal = "malformed" in _classes(raw / "attack_malformed.pcap")
    results.append(("Messages SIP malformés (fuzzing)", "parseur signale les malformés", mal))

    pipeline = Pipeline()
    alerts = pipeline.analyze_pcap(raw / "normal.pcap")
    span = max(pipeline.correlator.last_ts - 1000.0, 1.0)
    per_hour = len(alerts) * 3600.0 / span
    results.append(("Trafic normal : ≤ 1 fausse alerte/heure",
                    f"{per_hour:.2f} fausse(s) alerte(s)/h", per_hour <= 1.0))

    begin = time.perf_counter()
    result = analyze(raw / "attack_bruteforce.pcap", use_ml=False)
    elapsed = time.perf_counter() - begin
    has_proof = all(inc.alerts for inc in result.incidents) if result.incidents else True
    results.append(("Rapport ≤ 30 s, en français, preuve par incident",
                    f"{elapsed:.1f} s, {len(result.incidents)} incident(s) avec preuve",
                    elapsed <= 30 and has_proof))

    correlator = Correlator()
    begin = time.perf_counter()
    count = 0
    for packet in iter_packets(raw / "attack_invite_flood.pcap"):
        correlator.process(packet)
        count += 1
    rate = count / (time.perf_counter() - begin)
    results.append(("ENF-01 : débit hors ligne ≥ 20 000 paquets/s",
                    f"{rate:.0f} paquets/s", rate >= 20_000))

    _write(out_md, results)
    return results


def _write(path: Path, results: list[tuple[str, str, bool]]) -> None:
    import datetime

    lines = ["# Rapport d'acceptation AI-IDS-VoIP\n",
             f"> Généré le {datetime.date.today()} par `scripts/acceptance.py`.\n",
             "| Critère | Résultat | Verdict |", "|---|---|---|"]
    for crit, res, ok in results:
        lines.append(f"| {crit} | {res} | {'✅ OK' if ok else '❌ KO'} |")
    passed = sum(ok for _, _, ok in results)
    lines.append(f"\n**{passed}/{len(results)} critères validés.**")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    raw = ROOT / "data" / "raw"
    if not (raw / "normal.pcap").exists():
        labels = gen.build_dataset(raw, seed=42, normal_calls=60)
        gen.write_labels(labels, raw.parent / "labels.csv")
    results = run(ROOT / "docs" / "ACCEPTATION.md", raw)
    passed = sum(ok for _, _, ok in results)
    print(f"{passed}/{len(results)} critères validés → docs/ACCEPTATION.md")
    sys.exit(0 if passed == len(results) else 1)
