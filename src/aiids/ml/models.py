"""Modèles entraînés localement : LightGBM (supervisé) et Isolation Forest (non supervisé)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np
from lightgbm import LGBMClassifier
from sklearn.ensemble import IsolationForest


@dataclass
class SupervisedModel:
    """Classifieur LightGBM sur les fenêtres par IP source (DoS, scan, brute-force)."""

    seed: int = 42
    model: LGBMClassifier | None = None
    classes_: list[str] | None = None
    feature_names: list[str] | None = None

    def fit(self, x: np.ndarray, y: list[str], feature_names: list[str]) -> SupervisedModel:
        """Entraîne le classifieur multi-classes."""
        self.feature_names = feature_names
        self.model = LGBMClassifier(
            n_estimators=200, num_leaves=31, learning_rate=0.05, min_child_samples=5,
            random_state=self.seed, n_jobs=1, verbose=-1, class_weight="balanced",
        )
        self.model.fit(x, y)
        self.classes_ = list(self.model.classes_)
        return self

    def predict(self, x: np.ndarray) -> list[str]:
        """Classe prédite par ligne."""
        assert self.model is not None
        return list(self.model.predict(x))

    def predict_proba(self, x: np.ndarray) -> np.ndarray:
        """Probabilités par classe."""
        assert self.model is not None
        return np.asarray(self.model.predict_proba(x))

    def confidence(self, x: np.ndarray) -> np.ndarray:
        """Probabilité de la classe prédite."""
        return self.predict_proba(x).max(axis=1)

    def save(self, path: str | Path) -> None:
        joblib.dump(self, path)

    @staticmethod
    def load(path: str | Path) -> SupervisedModel:
        model: SupervisedModel = joblib.load(path)
        return model


@dataclass
class AnomalyModel:
    """Isolation Forest sur le trafic normal (anomalie non supervisée)."""

    seed: int = 42
    contamination: float = 0.02
    model: IsolationForest | None = None
    feature_names: list[str] | None = None

    def fit(self, x: np.ndarray, feature_names: list[str]) -> AnomalyModel:
        """Apprend la forme du trafic normal."""
        self.feature_names = feature_names
        self.model = IsolationForest(
            n_estimators=200, contamination=self.contamination, random_state=self.seed, n_jobs=1,
        )
        self.model.fit(x)
        return self

    def score(self, x: np.ndarray) -> np.ndarray:
        """Score d'anomalie (plus grand = plus anormal)."""
        assert self.model is not None
        return -self.model.score_samples(x)

    def predict(self, x: np.ndarray) -> np.ndarray:
        """True si anormal."""
        assert self.model is not None
        return self.model.predict(x) == -1

    def save(self, path: str | Path) -> None:
        joblib.dump(self, path)

    @staticmethod
    def load(path: str | Path) -> AnomalyModel:
        model: AnomalyModel = joblib.load(path)
        return model


def to_onnx(model: SupervisedModel, path: str | Path) -> bool:
    """Exporte le LightGBM en ONNX pour une inférence rapide (ENF-03). False si indisponible."""
    assert model.model is not None and model.feature_names is not None
    dim = len(model.feature_names)
    try:
        from onnxmltools import convert_lightgbm
        from onnxmltools.convert.common.data_types import FloatTensorType

        onx = convert_lightgbm(
            model.model, initial_types=[("input", FloatTensorType([None, dim]))], zipmap=False,
        )
    except ImportError:
        return False
    Path(path).write_bytes(onx.SerializeToString())
    return True


def explain(model: SupervisedModel, x: np.ndarray, top: int = 4) -> list[list[tuple[str, float]]]:
    """Explications SHAP (TreeExplainer) : contributions principales par ligne (EF-11)."""
    import shap

    assert model.model is not None and model.feature_names is not None
    explainer = shap.TreeExplainer(model.model)
    values = explainer.shap_values(x)
    arr = np.array(values)
    if arr.ndim == 3:  # (lignes, caractéristiques, classes) -> somme |contrib| sur les classes
        arr = np.abs(arr).sum(axis=2)
    out: list[list[tuple[str, float]]] = []
    for row in np.atleast_2d(arr):
        order = np.argsort(np.abs(row))[::-1][:top]
        out.append([(model.feature_names[i], float(row[i])) for i in order])
    return out
