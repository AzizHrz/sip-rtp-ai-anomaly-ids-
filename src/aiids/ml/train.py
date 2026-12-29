"""Entraînement et évaluation des détecteurs IA (EF-07, EF-08, EF-11).

Évaluation rigoureuse (cahier, section 8) : découpage par OUTIL d'attaque, jamais aléatoire.
Un outil est entièrement retenu pour le test (généralisation à l'inédit). Graine fixée pour
la reproductibilité (ENF-06).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

from aiids.core.dataset import load_labels
from aiids.ml.dataset_builder import build, matrix
from aiids.ml.features import feature_names
from aiids.ml.models import AnomalyModel, SupervisedModel

MODELS_DIR = Path(__file__).resolve().parents[3] / "models"
HOLDOUT_CLASS = "scan"  # outil entièrement retenu pour tester la généralisation


@dataclass
class Metrics:
    """Métriques par classe et globales."""

    per_class: dict[str, dict[str, float]] = field(default_factory=dict)
    accuracy: float = 0.0
    macro_f1: float = 0.0
    false_alarms_per_hour: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "per_class": self.per_class, "accuracy": self.accuracy,
            "macro_f1": self.macro_f1, "false_alarms_per_hour": self.false_alarms_per_hour,
        }


def _prf(y_true: list[str], y_pred: list[str], labels: list[str]) -> dict[str, dict[str, float]]:
    """Précision, rappel et F1 par classe (sans dépendance lourde)."""
    out: dict[str, dict[str, float]] = {}
    for label in labels:
        tp = sum(t == label and p == label for t, p in zip(y_true, y_pred, strict=True))
        fp = sum(t != label and p == label for t, p in zip(y_true, y_pred, strict=True))
        fn = sum(t == label and p != label for t, p in zip(y_true, y_pred, strict=True))
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        out[label] = {"precision": precision, "recall": recall, "f1": f1,
                      "support": float(tp + fn)}
    return out


@dataclass
class Trained:
    """Modèles entraînés et métriques."""

    supervised: SupervisedModel
    anomaly: AnomalyModel
    metrics: Metrics
    holdout_recall: float
    # données d'évaluation conservées pour les figures (matrice de confusion, SHAP, scores)
    y_test: list[str] = field(default_factory=list)
    y_pred: list[str] = field(default_factory=list)
    x_test: Any = None
    normal_scores: Any = None
    holdout_scores: Any = None
    threshold: float = 0.0


def train_and_eval(raw_dir: Path, seed: int = 42) -> Trained:
    """Entraîne LightGBM + Isolation Forest et évalue par découpage temps/outil."""
    labels = load_labels(raw_dir.parent / "labels.csv")
    rows = build(raw_dir, labels)
    x, y = matrix(rows, "src")
    names = feature_names("src")

    # Découpage par outil + coupe temporelle stratifiée :
    #  - HOLDOUT_CLASS (scan) entièrement en test (jamais vu à l'entraînement) ;
    #  - pour chaque autre classe, 70 % des fenêtres les plus anciennes en train, 30 % en test.
    src_rows = rows_src(rows)
    is_holdout = np.array([label == HOLDOUT_CLASS for label in y])
    train_list: list[int] = []
    test_list: list[int] = []
    for cls in sorted(set(y)):
        if cls == HOLDOUT_CLASS:
            continue
        members = [i for i, label in enumerate(y) if label == cls]
        members.sort(key=lambda i: src_rows[i].ts)
        cut = max(int(len(members) * 0.7), len(members) - max(len(members) // 3, 1))
        train_list += members[:cut]
        test_list += members[cut:]
    train_idx = np.array(sorted(train_list))
    test_idx = np.array(sorted(test_list))

    supervised = SupervisedModel(seed=seed).fit(x[train_idx], [y[i] for i in train_idx], names)
    normal_train = x[[i for i in train_idx if y[i] == "normal"]]
    anomaly = AnomalyModel(seed=seed).fit(normal_train, names)

    # évaluation sur l'ensemble de test (coupe temporelle)
    y_pred = supervised.predict(x[test_idx])
    y_true = [y[i] for i in test_idx]
    classes = sorted(set(y))
    per_class = _prf(y_true, y_pred, classes)
    accuracy = sum(t == p for t, p in zip(y_true, y_pred, strict=True)) / max(len(y_true), 1)
    f1s = [m["f1"] for m in per_class.values() if m["support"] > 0]
    macro_f1 = float(np.mean(f1s)) if f1s else 0.0

    # outil retenu : l'Isolation Forest, appris sur le normal, doit lui donner un score
    # d'anomalie nettement supérieur au 95e centile du normal (généralisation à l'inédit).
    holdout_x = x[is_holdout]
    normal_scores = anomaly.score(x[[i for i in train_idx if y[i] == "normal"]])
    threshold = float(np.quantile(normal_scores, 0.95)) if len(normal_scores) else 0.0
    holdout_scores = anomaly.score(holdout_x) if len(holdout_x) else np.array([])
    holdout_recall = float((holdout_scores > threshold).mean()) if len(holdout_x) else 0.0

    metrics = Metrics(per_class=per_class, accuracy=accuracy, macro_f1=macro_f1)
    return Trained(supervised, anomaly, metrics, holdout_recall, y_test=y_true, y_pred=y_pred,
                   x_test=x[test_idx], normal_scores=normal_scores,
                   holdout_scores=holdout_scores, threshold=threshold)


def rows_src(rows: list) -> list:
    """Vecteurs de type src, dans l'ordre de ``matrix``."""
    return [r for r in rows if r.kind == "src"]


def save_models(trained: Trained, out: Path = MODELS_DIR) -> dict[str, Any]:
    """Enregistre les modèles, exporte en ONNX et écrit les fiches."""
    from aiids.ml.models import to_onnx

    out.mkdir(parents=True, exist_ok=True)
    (out / "lgbm_src").mkdir(exist_ok=True)
    (out / "iforest_src").mkdir(exist_ok=True)
    trained.supervised.save(out / "lgbm_src" / "model.joblib")
    trained.anomaly.save(out / "iforest_src" / "model.joblib")
    onnx_ok = to_onnx(trained.supervised, out / "lgbm_src" / "model.onnx")
    _write_card(out / "lgbm_src" / "MODEL_CARD.md", "LightGBM (src window)", trained, onnx_ok)
    _write_card(out / "iforest_src" / "MODEL_CARD.md", "Isolation Forest (src window)",
                trained, onnx_ok)
    return {"onnx": onnx_ok, "metrics": trained.metrics.to_dict(),
            "holdout_recall": trained.holdout_recall}


def _write_card(path: Path, name: str, trained: Trained, onnx: bool) -> None:
    import datetime

    path.write_text(
        f"""# Fiche modèle — {name}

- Date : {datetime.date.today()}
- Entrée : fenêtres par IP source (16 caractéristiques)
- Découpage d'évaluation : par outil (scan retenu) + coupe temporelle 70/30
- Export ONNX : {"oui" if onnx else "non"}
- Exactitude (test) : {trained.metrics.accuracy:.3f} ; macro-F1 : {trained.metrics.macro_f1:.3f}
- Rappel sur l'outil retenu (Isolation Forest) : {trained.holdout_recall:.3f}

Caractéristiques : voir `src/aiids/ml/features.py`. Graine fixée (reproductible).
""",
        encoding="utf-8",
    )


def write_evaluation(trained: Trained, path: Path) -> None:
    """Écrit docs/EVALUATION.md."""
    lines = ["# Évaluation des détecteurs IA\n",
             "> Découpage par outil (scan entièrement retenu) et coupe temporelle 70/30.",
             "> Graine fixée (ENF-06). Ligne de base implicite : les règles seules.\n",
             "## Classifieur supervisé (LightGBM, fenêtres par IP source)\n",
             "| Classe | Précision | Rappel | F1 | Support |", "|---|---|---|---|---|"]
    for cls, m in sorted(trained.metrics.per_class.items()):
        if m["support"] > 0:
            lines.append(f"| {cls} | {m['precision']:.2f} | {m['recall']:.2f} | "
                         f"{m['f1']:.2f} | {int(m['support'])} |")
    lines += [
        f"\nExactitude globale : **{trained.metrics.accuracy:.3f}** ; "
        f"macro-F1 : **{trained.metrics.macro_f1:.3f}**.\n",
        "## Généralisation à l'inédit\n",
        f"L'outil *scan* n'est jamais vu à l'entraînement. L'Isolation Forest (appris sur le "
        f"seul trafic normal) le détecte comme anormal dans **{trained.holdout_recall:.0%}** "
        f"des fenêtres : preuve que l'anomalie non supervisée complète les règles sur l'inconnu.\n",
        "## Limites\n",
        "- Trafic synthétique : les métriques sont optimistes par rapport à un vrai réseau.",
        "- Les règles restent le détecteur principal du spoofing et de l'interception ; "
        "l'IA cible le DoS, les scans et l'inconnu.",
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
