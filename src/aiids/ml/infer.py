"""Inférence IA à partir des modèles entraînés, pour la chaîne d'analyse (EF-07, EF-08)."""

from __future__ import annotations

from pathlib import Path

import numpy as np

from aiids.ml.features import FeatureRow, feature_names
from aiids.ml.models import AnomalyModel, SupervisedModel
from aiids.rules.engine import Alert

MODELS_DIR = Path(__file__).resolve().parents[3] / "models"
CONF_MIN = 0.6


class MlDetector:
    """Applique le LightGBM et l'Isolation Forest aux fenêtres par IP source."""

    def __init__(self, models_dir: Path = MODELS_DIR) -> None:
        self.supervised: SupervisedModel | None = None
        self.anomaly: AnomalyModel | None = None
        lgbm = models_dir / "lgbm_src" / "model.joblib"
        iforest = models_dir / "iforest_src" / "model.joblib"
        if lgbm.exists():
            self.supervised = SupervisedModel.load(lgbm)
        if iforest.exists():
            self.anomaly = AnomalyModel.load(iforest)

    @property
    def available(self) -> bool:
        """Vrai si au moins un modèle est chargé."""
        return self.supervised is not None or self.anomaly is not None

    def score_rows(self, rows: list[FeatureRow]) -> list[Alert]:
        """Produit des alertes IA pour des vecteurs 'src'."""
        src = [r for r in rows if r.kind == "src"]
        if not src or not self.available:
            return []
        x = np.array([r.values for r in src], dtype=np.float64)
        alerts: list[Alert] = []
        preds = list(self.supervised.predict(x)) if self.supervised else []
        confs = list(self.supervised.confidence(x)) if self.supervised else []
        anom = list(self.anomaly.predict(x)) if self.anomaly else []
        ascore = list(self.anomaly.score(x)) if self.anomaly else []
        for i, row in enumerate(src):
            if preds and preds[i] != "normal" and confs[i] >= CONF_MIN:
                alerts.append(self._alert(row, "ml_supervised", preds[i], float(confs[i]),
                                          "medium"))
            elif anom and anom[i]:
                alerts.append(self._alert(row, "ml_anomaly", "anomaly", float(ascore[i]), "low"))
        return alerts

    def _alert(self, row: FeatureRow, source: str, cls: str, score: float,
               severity: str) -> Alert:
        rule_id = f"ML-{'SUP' if source == 'ml_supervised' else 'ANO'}-{cls.upper()}"
        return Alert(
            rule_id=rule_id, severity=severity,
            description=f"Détection IA ({source}) : {cls} (score {score:.2f})",
            attack_class=cls if cls != "anomaly" else "unknown", ts=row.ts, no=0,
            src_ip=row.ip, dst_ip="",
            detail={"score": round(score, 3), **dict(zip(feature_names("src"), row.values,
                                                         strict=True))},
            requirement="EF-07" if source == "ml_supervised" else "EF-08",
            recommendation="", source=source,
        )

    def explain_last(self, rows: list[FeatureRow]) -> list[list[tuple[str, float]]]:
        """Explications SHAP des vecteurs 'src' (EF-11)."""
        from aiids.ml.models import explain

        src = [r for r in rows if r.kind == "src"]
        if not src or self.supervised is None:
            return []
        return explain(self.supervised, np.array([r.values for r in src], dtype=np.float64))
