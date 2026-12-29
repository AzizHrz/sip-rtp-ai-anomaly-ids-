"""Visualisations du rapport : données agrégées communes et graphes SVG statiques.

Deux usages partagent les mêmes agrégats (:func:`viz_data`) :

- le rapport HTML/PDF reçoit des **SVG statiques** produits par matplotlib et networkx
  (WeasyPrint n'exécute pas de JavaScript, les figures doivent donc être déjà dessinées) ;
- le tableau de bord web sert ces agrégats en JSON à ECharts (graphes interactifs).

Tout est optionnel : si matplotlib ou networkx manquent, :func:`build_charts` renvoie un
dictionnaire vide et le rapport reste identique à la version sans graphes.
"""

from __future__ import annotations

import io
import re
from collections import Counter, defaultdict
from typing import Any

from aiids.incidents.correlation import STAGE_RANK
from aiids.rules.engine import Alert

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEV_COLORS = {"info": "#5b6670", "low": "#2d8a4e", "medium": "#e08e0b", "high": "#d9534f",
              "critical": "#b02a37"}
DETECTORS = ["rule", "ml_supervised", "ml_anomaly"]
DET_COLORS = {"rule": "#2f5d8a", "ml_supervised": "#8a5cc2", "ml_anomaly": "#e08e0b"}
STAGES = sorted(STAGE_RANK, key=lambda s: STAGE_RANK[s])


def _alerts_from_json(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Alertes présentes dans le JSON du rapport (tronquées à 50 par incident)."""
    return [a for inc in data.get("incidents", []) for a in inc.get("alerts", [])]


def viz_data(data: dict[str, Any], alerts: list[Alert] | None = None) -> dict[str, Any]:
    """Agrégats pour les graphes, à partir du JSON du rapport (et des alertes complètes).

    ``alerts`` (facultatif) donne la série complète ; sinon on se contente des alertes
    conservées dans le JSON, ce qui suffit pour un aperçu.
    """
    incidents = data.get("incidents", [])
    if alerts is not None:
        points = [(a.ts, a.source, a.severity) for a in alerts]
    else:
        points = [(a["ts"], a.get("source", "rule"), a["severity"])
                  for a in _alerts_from_json(data)]
    starts = [inc["start_ts"] for inc in incidents] + [p[0] for p in points]
    t0 = min(starts) if starts else 0.0

    per_second: dict[int, Counter[str]] = defaultdict(Counter)
    for ts, source, _sev in points:
        per_second[int(ts - t0)][source] += 1
    horizon = max(per_second) + 1 if per_second else 0
    rate = {det: [per_second[s][det] for s in range(horizon)] for det in DETECTORS}

    severity = Counter(inc["severity"] for inc in incidents)
    stage = Counter(inc["stage"] for inc in incidents)
    classes: Counter[str] = Counter()
    for inc in incidents:
        classes.update(inc["attack_classes"])

    edges: Counter[tuple[str, str]] = Counter()
    for inc in incidents:
        for target in inc.get("targets", []) or []:
            if target and target != inc["attacker_ip"]:
                edges[(inc["attacker_ip"], target)] += inc["alert_count"]
    # seuls les nœuds reliés sont tracés ; une IP visée au moins une fois est une « cible »
    # (ex. le PBX, qui apparaît aussi comme source des alertes ARP qui l'usurpent)
    targets = sorted({t for _a, t in edges})
    attackers = sorted({a for a, _t in edges} - set(targets))

    return {
        "t0": t0,
        "timeline": [
            {"id": inc["id"], "attacker": inc["attacker_ip"], "severity": inc["severity"],
             "stage": inc["stage"], "start": round(inc["start_ts"] - t0, 3),
             "end": round(inc["end_ts"] - t0, 3), "classes": inc["attack_classes"],
             "alerts": inc["alert_count"]}
            for inc in sorted(incidents, key=lambda i: i["start_ts"])
        ],
        "rate": {"seconds": list(range(horizon)), **rate},
        "severity": {s: severity.get(s, 0) for s in SEVERITIES},
        "stage": {s: stage.get(s, 0) for s in STAGES},
        "classes": dict(classes.most_common()),
        "graph": {
            "nodes": ([{"id": a, "role": "attaquant"} for a in attackers]
                      + [{"id": t, "role": "cible"} for t in targets]),
            "links": [{"source": a, "target": t, "weight": n}
                      for (a, t), n in sorted(edges.items())],
        },
    }


# --------------------------------------------------------------------------- SVG statiques


def _svg(fig: Any) -> str:
    """Sérialise une figure matplotlib en SVG embarquable (sans prologue XML)."""
    import matplotlib.pyplot as plt

    buffer = io.StringIO()
    fig.savefig(buffer, format="svg", bbox_inches="tight")
    plt.close(fig)
    text = buffer.getvalue()
    text = text[text.find("<svg"):]
    # largeur fluide : le SVG s'adapte à la colonne du rapport HTML comme du PDF
    return re.sub(r'<svg([^>]*?) width="[^"]+" height="[^"]+"', r'<svg\1 width="100%"', text,
                  count=1)


def _setup() -> Any:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update({
        "svg.fonttype": "none", "font.family": "DejaVu Sans", "font.size": 9,
        "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True,
        "grid.color": "#e3e6ea", "grid.linewidth": 0.6, "axes.edgecolor": "#8a949e",
        "axes.titleweight": "bold", "axes.titlesize": 10,
    })
    return plt


def timeline_svg(viz: dict[str, Any]) -> str:
    """Chronologie des incidents (diagramme de Gantt coloré par gravité)."""
    plt = _setup()
    rows = viz["timeline"]
    fig, ax = plt.subplots(figsize=(7.2, 0.45 * len(rows) + 1.1))
    for i, row in enumerate(rows):
        width = max(row["end"] - row["start"], 0.6)
        ax.barh(i, width, left=row["start"], color=SEV_COLORS[row["severity"]], height=0.6)
        ax.text(row["start"] + width + 0.4, i, f"{', '.join(row['classes'])[:42]}",
                va="center", fontsize=7.5, color="#3a434c")
    ax.set_yticks(range(len(rows)), [f"{r['id']} · {r['attacker']}" for r in rows])
    ax.invert_yaxis()
    ax.set_xlabel("temps depuis le début de la capture (s)")
    ax.set_title("Chronologie des incidents")
    handles = [plt.Rectangle((0, 0), 1, 1, color=SEV_COLORS[s]) for s in SEVERITIES
               if any(r["severity"] == s for r in rows)]
    labels = [s for s in SEVERITIES if any(r["severity"] == s for r in rows)]
    ax.legend(handles, labels, loc="lower right", fontsize=7, frameon=False, ncol=len(labels))
    ax.grid(axis="y", visible=False)
    return _svg(fig)


def rate_svg(viz: dict[str, Any]) -> str:
    """Alertes par seconde, empilées par détecteur (règle, IA supervisée, IA anomalie)."""
    plt = _setup()
    seconds = viz["rate"]["seconds"]
    fig, ax = plt.subplots(figsize=(7.2, 2.4))
    series = [(det, viz["rate"][det]) for det in DETECTORS if any(viz["rate"][det])]
    ax.stackplot(seconds, *[s for _d, s in series], labels=[d for d, _s in series],
                 colors=[DET_COLORS[d] for d, _s in series], step="post", alpha=0.9)
    ax.set_xlabel("temps (s)")
    ax.set_ylabel("alertes / s")
    ax.set_title("Débit d'alertes par détecteur")
    ax.set_yscale("symlog", linthresh=5)
    ax.legend(loc="upper right", fontsize=7, frameon=False)
    return _svg(fig)


def distribution_svg(viz: dict[str, Any]) -> str:
    """Répartition des incidents par gravité et par étape de la chaîne d'attaque."""
    plt = _setup()
    fig, (left, right) = plt.subplots(1, 2, figsize=(7.2, 2.4))
    sev = viz["severity"]
    left.bar(list(sev), list(sev.values()), color=[SEV_COLORS[s] for s in sev])
    left.set_title("Incidents par gravité")
    stage = viz["stage"]
    right.barh(list(stage), list(stage.values()), color="#2f5d8a")
    right.invert_yaxis()
    right.grid(axis="y", visible=False)
    left.grid(axis="x", visible=False)
    right.set_title("Étape atteinte (kill chain VoIP)")
    for ax in (left, right):
        ax.tick_params(labelsize=8)
    left.yaxis.get_major_locator().set_params(integer=True)
    right.xaxis.get_major_locator().set_params(integer=True)
    fig.tight_layout()
    return _svg(fig)


def graph_svg(viz: dict[str, Any]) -> str:
    """Graphe attaquant → cibles (épaisseur = nombre d'alertes), mis en page par networkx."""
    import networkx as nx

    plt = _setup()
    graph = nx.DiGraph()
    for node in viz["graph"]["nodes"]:
        graph.add_node(node["id"], role=node["role"])
    for link in viz["graph"]["links"]:
        graph.add_edge(link["source"], link["target"], weight=link["weight"])
    fig, ax = plt.subplots(figsize=(7.2, 3.4))
    ax.set_axis_off()
    ax.set_title("Graphe des attaquants et de leurs cibles")
    if graph.number_of_nodes() == 0:
        ax.text(0.5, 0.5, "aucune relation attaquant → cible", ha="center", va="center")
        return _svg(fig)
    pos = nx.spring_layout(graph, seed=7, k=1.4)
    colors = ["#b02a37" if graph.nodes[n]["role"] == "attaquant" else "#2f5d8a"
              for n in graph.nodes]
    weights = [graph.edges[e]["weight"] for e in graph.edges]
    top = max(weights) if weights else 1
    nx.draw_networkx_nodes(graph, pos, ax=ax, node_color=colors, node_size=520, alpha=0.95)
    label_pos = {n: (x, y + 0.09) for n, (x, y) in pos.items()}
    nx.draw_networkx_labels(graph, label_pos, ax=ax, font_size=7.5, font_color="#1d2329",
                            verticalalignment="bottom", horizontalalignment="center")
    ax.margins(0.15)
    nx.draw_networkx_edges(graph, pos, ax=ax, width=[0.8 + 3.2 * w / top for w in weights],
                           edge_color="#8a949e", arrows=True, arrowsize=12,
                           connectionstyle="arc3,rad=0.08", node_size=520)
    ax.legend(handles=[plt.Line2D([], [], marker="o", ls="", color="#b02a37", label="attaquant"),
                       plt.Line2D([], [], marker="o", ls="", color="#2f5d8a", label="cible")],
              loc="lower left", fontsize=7, frameon=False)
    return _svg(fig)


def build_charts(data: dict[str, Any], alerts: list[Alert] | None = None) -> dict[str, str]:
    """Toutes les figures SVG du rapport ; dictionnaire vide si rien à tracer ou libs absentes."""
    if not data.get("incidents"):
        return {}
    try:
        import matplotlib  # noqa: F401
        import networkx  # noqa: F401
    except ImportError:  # pragma: no cover - dépend de l'installation
        return {}
    viz = viz_data(data, alerts)
    charts = {"timeline": timeline_svg(viz), "rate": rate_svg(viz),
              "distribution": distribution_svg(viz)}
    if viz["graph"]["links"]:
        charts["graph"] = graph_svg(viz)
    return charts
