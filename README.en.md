# AI-IDS-VoIP

**A VoIP intrusion detection system for SIP/RTP traffic.** It combines a transparent rule
engine with machine-learning anomaly detection to flag **spoofing**, **denial of service**,
and **interception**, then produces an automated security report (HTML, PDF, JSON).

VoIP rides on the same IP network as everything else, so it inherits the same threats. This
tool watches SIP signalling and RTP media, reconstructs what is actually happening on the
wire (who calls whom, which media stream, at what rate), and reasons about it two ways at
once: fixed rules catch *known* attacks with full explainability, and ML catches *novel*
ones as deviations from learned-normal behaviour.

---

## Highlights

- **Two detection paths, one verdict.** A 31-rule YAML engine (safe AST evaluator, no
  arbitrary code execution) runs alongside three ML models; their findings are merged.
- **Protocol-aware correlation.** Strict, never-crashing parsers for SIP/SDP/RTP/ARP feed a
  correlator that turns isolated packets into typed *facts* — dialogs by `Call-ID`, RTP
  stream stats (RFC 3550 jitter/loss), per-second rate buckets, ARP table changes.
- **Explainable ML.** LightGBM (supervised), Isolation Forest and a PyTorch autoencoder
  (unsupervised), with SHAP explanations and ONNX export for portable inference.
- **Honest evaluation.** Time-based splits (past trains, future tests) and *tool-holdout*:
  an entire attack class is withheld from training to prove the system detects the unseen.
- **Incident-level reporting.** Alerts are grouped by source IP within a 60 s window into
  incidents staged *recon → access → exploitation → impact*, each tied to a recommendation.
- **Offline and reproducible.** Labelled attack traffic is synthesised offline by a Python
  generator — no offensive tooling, no attacker container. Fixed seed → reproducible numbers.

## Results

| Metric | Value |
|---|---|
| Tests | 116 passing |
| Coverage | 85 % (core/rules > 75 %) |
| Detection rules | 31 (spoofing 9 · DoS 10 · interception 7 · QoS 5) |
| Attack classes | 9 + normal |
| ML accuracy | ≈ 0.97–0.99 |
| Held-out class (`scan`) | 100 % detected by the anomaly path |
| Offline throughput | > 100,000 packets/s |
| Full report generation | ~1.5 s |
| Static analysis | `ruff` + `mypy` clean |

## Architecture

```
PCAP / live ─► parsers ─► correlator ─┬─► rule engine (known) ─┐
 (SIP·SDP·RTP·ARP)        (typed facts)│                        ├─► incidents ─► report
                                       └─► ML models (novel)  ──┘              (HTML·PDF·JSON)
```

The correlator is the core: it converts packets into facts (`sip`, `rtp_window`,
`src_window`, `dst_window`, `arp_change`) that both detection paths consume.

## Install

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install torch --index-url https://download.pytorch.org/whl/cpu   # CPU-only build
pip install -r requirements.txt -r requirements-dev.txt
pip install -e .
```

Live capture without running as root (recommended):

```bash
sudo setcap cap_net_raw,cap_net_admin+eip "$(readlink -f .venv/bin/python)"
```

Requires Python ≥ 3.11.

## Usage

```bash
# 1 · generate the labelled dataset (offline, reproducible)
aiids lab gen

# 2 · train the ML models (LightGBM + Isolation Forest + autoencoder, ONNX export)
aiids ml train

# 3 · analyse a capture and produce the report (HTML + PDF + JSON + packet evidence)
aiids report data/raw/attack_bruteforce.pcap --out reports

# live analysis on an interface
aiids live eth0

# serve the dashboard for a given report
aiids serve --pcap data/raw/mixed_attack.pcap
```

## Detection coverage

| Threat | Technique detected | How |
|---|---|---|
| **Spoofing** | fake `BYE`, identity mismatch, SSRC change, malformed SIP | signalling-level rules on correlated dialog state |
| **DoS** | INVITE/REGISTER floods, extension scan, auth brute-force | per-second rate buckets + anomaly scoring |
| **Interception** | ARP poisoning, unencrypted/injected RTP, crypto downgrade | ARP table diff, media-stream and SDP analysis |

## Tech stack

Python · Typer (CLI) · dpkt/scapy (capture) · LightGBM · scikit-learn · PyTorch · ONNX ·
SHAP · Jinja2 + WeasyPrint (reporting) · FastAPI (dashboard) · pytest / ruff / mypy.

## Project layout

```
src/aiids/        core package: capture, parsers, core (correlator/pipeline),
                  rules, ml, incidents, report, web, cli
lab/              offline labelled-traffic generator + Docker lab (normal traffic only)
tests/            116 tests with PCAP fixtures
docs/             design spec, evaluation, example reports
```

## Safety & scope

This is a **defensive** tool. All attack traffic used for training and testing is
synthesised offline into labelled PCAPs — the project downloads no offensive tooling and
ships no attacker container. The optional Docker lab runs only legitimate traffic
(Asterisk + SIPp) on an isolated (`internal: true`) network. Capture on any network only
with authorisation.

---

*Design documents (requirements, evaluation, acceptance) are included in `docs/`.*
