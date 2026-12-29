"""Figures d'entraînement des détecteurs IA (matplotlib + SHAP), écrites en PNG et SVG.

- matrice de confusion du LightGBM sur l'ensemble de test (coupe temporelle) ;
- importance globale SHAP (moyenne des |contributions|, sommée sur les classes) ;
- histogramme des scores de l'Isolation Forest : trafic normal vs outil retenu (*scan*),
  avec le seuil du 95e centile du normal — la preuve visuelle de la généralisation.
"""

from __future__ import annotations

import contextlib
from pathlib import Path
from typing import Any

import numpy as np

from aiids.ml.train import HOLDOUT_CLASS, Trained


def _plt() -> Any:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 9,
                         "axes.spines.top": False, "axes.spines.right": False,
                         "axes.titleweight": "bold"})
    return plt


def _save(fig: Any, out: Path, name: str) -> list[Path]:
    import matplotlib.pyplot as plt

    out.mkdir(parents=True, exist_ok=True)
    paths = []
    for ext in ("png", "svg"):
        path = out / f"{name}.{ext}"
        fig.savefig(path, dpi=160, bbox_inches="tight")
        paths.append(path)
    plt.close(fig)
    return paths


def confusion_matrix_figure(trained: Trained, out: Path) -> list[Path]:
    """Matrice de confusion normalisée par ligne (rappel par classe sur la diagonale)."""
    plt = _plt()
    labels = sorted(set(trained.y_test) | set(trained.y_pred))
    index = {label: i for i, label in enumerate(labels)}
    matrix = np.zeros((len(labels), len(labels)))
    for true, pred in zip(trained.y_test, trained.y_pred, strict=True):
        matrix[index[true], index[pred]] += 1
    norm = matrix / np.maximum(matrix.sum(axis=1, keepdims=True), 1)
    fig, ax = plt.subplots(figsize=(6.4, 5.4))
    image = ax.imshow(norm, cmap="Blues", vmin=0, vmax=1)
    for i in range(len(labels)):
        for j in range(len(labels)):
            if matrix[i, j]:
                ax.text(j, i, f"{int(matrix[i, j])}", ha="center", va="center", fontsize=8,
                        color="white" if norm[i, j] > 0.6 else "#1d2329")
    ax.set_xticks(range(len(labels)), labels, rotation=40, ha="right")
    ax.set_yticks(range(len(labels)), labels)
    ax.set_xlabel("classe prédite")
    ax.set_ylabel("classe réelle")
    ax.set_title("LightGBM — matrice de confusion (ensemble de test)")
    fig.colorbar(image, ax=ax, fraction=0.046, label="proportion de la ligne")
    return _save(fig, out, "ml_confusion_matrix")


def shap_importance_figure(trained: Trained, out: Path, top: int = 12) -> list[Path]:
    """Importance moyenne SHAP des caractéristiques (TreeExplainer)."""
    import shap

    plt = _plt()
    model = trained.supervised
    assert model.model is not None and model.feature_names is not None
    x = trained.x_test if trained.x_test is not None and len(trained.x_test) else None
    if x is None:
        return []
    values = np.array(shap.TreeExplainer(model.model).shap_values(x))
    if values.ndim == 3:  # (lignes, caractéristiques, classes)
        importance = np.abs(values).sum(axis=2).mean(axis=0)
    else:
        importance = np.abs(values).mean(axis=0)
    order = np.argsort(importance)[::-1][:top][::-1]
    fig, ax = plt.subplots(figsize=(6.4, 4.2))
    ax.barh([model.feature_names[i] for i in order], importance[order], color="#2f5d8a")
    ax.set_xlabel("moyenne |valeur SHAP| (sommée sur les classes)")
    ax.set_title("Importance SHAP des caractéristiques (LightGBM)")
    return _save(fig, out, "ml_shap_importance")


def iforest_histogram_figure(trained: Trained, out: Path) -> list[Path]:
    """Scores d'anomalie : normal (entraînement) vs outil jamais vu (scan)."""
    plt = _plt()
    normal = np.asarray(trained.normal_scores if trained.normal_scores is not None else [])
    holdout = np.asarray(trained.holdout_scores if trained.holdout_scores is not None else [])
    if not len(normal):
        return []
    fig, ax = plt.subplots(figsize=(6.4, 3.4))
    bins = np.histogram_bin_edges(np.concatenate([normal, holdout]) if len(holdout) else normal,
                                  bins=40)
    ax.hist(normal, bins=bins, color="#2d8a4e", alpha=0.75, label="normal", density=True)
    if len(holdout):
        ax.hist(holdout, bins=bins, color="#b02a37", alpha=0.75,
                label=f"{HOLDOUT_CLASS} (jamais vu à l'entraînement)", density=True)
    ax.axvline(trained.threshold, color="#1d2329", ls="--", lw=1)
    ax.text(trained.threshold, ax.get_ylim()[1] * 0.92, " seuil = 95e centile du normal",
            fontsize=8)
    ax.set_xlabel("score d'anomalie Isolation Forest (plus grand = plus anormal)")
    ax.set_ylabel("densité")
    ax.set_title(f"Isolation Forest — rappel sur l'inédit : {trained.holdout_recall:.0%}")
    ax.legend(frameon=False, fontsize=8)
    return _save(fig, out, "ml_iforest_scores")


def write_figures(trained: Trained, out: Path) -> list[Path]:
    """Écrit toutes les figures d'entraînement ; renvoie les fichiers produits."""
    paths = confusion_matrix_figure(trained, out)
    paths += iforest_histogram_figure(trained, out)
    with contextlib.suppress(ImportError):  # SHAP optionnel
        paths += shap_importance_figure(trained, out)
    return paths
