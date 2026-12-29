"""Tests des détecteurs IA (phase 4)."""

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lab"))
import traffic_gen as gen  # noqa: E402

from aiids.ml.autoencoder import AutoEncoderDetector  # noqa: E402
from aiids.ml.features import SRC_FEATURES, facts_to_rows, feature_names  # noqa: E402
from aiids.ml.infer import MlDetector  # noqa: E402
from aiids.ml.models import AnomalyModel, explain, to_onnx  # noqa: E402
from aiids.ml.train import save_models, train_and_eval  # noqa: E402


@pytest.fixture(scope="module")
def trained(tmp_path_factory):
    raw = tmp_path_factory.mktemp("mlraw")
    labels = gen.build_dataset(raw, seed=11, normal_calls=120)
    gen.write_labels(labels, raw.parent / "labels.csv")
    return raw, train_and_eval(raw, seed=11)


def test_features_vector_shapes() -> None:
    facts = [{"type": "src_window", "ts": 1.0, "src_ip": "1.1.1.1", "relay": False,
              "invites_1s": 5}]
    rows = facts_to_rows(facts, "x.pcap")
    assert len(rows) == 1 and len(rows[0].values) == len(SRC_FEATURES)
    assert feature_names("src")[0] == "invites_1s"


def test_supervised_recall(tmp_path) -> None:
    raw = tmp_path / "rec"
    labels = gen.build_dataset(raw, seed=11, normal_calls=120)
    gen.write_labels(labels, raw.parent / "labels.csv")
    result = train_and_eval(raw, seed=11)
    assert result.metrics.accuracy >= 0.9
    # l'inondation INVITE (classe la mieux dotée en fenêtres) doit être bien rappelée
    flood = result.metrics.per_class.get("invite_flood", {"support": 0})
    if flood["support"] > 0:
        assert flood["recall"] >= 0.9, flood


def test_reproducible_metrics(tmp_path) -> None:
    raw = tmp_path / "r"
    labels = gen.build_dataset(raw, seed=5, normal_calls=60)
    gen.write_labels(labels, raw.parent / "labels.csv")
    a = train_and_eval(raw, seed=5).metrics.accuracy
    b = train_and_eval(raw, seed=5).metrics.accuracy
    assert a == b


def test_holdout_tool_detected_as_anomaly(trained) -> None:
    _, result = trained
    assert result.holdout_recall >= 0.8  # scan jamais vu, détecté par l'anomalie


def test_isolation_forest_flags_flood() -> None:
    normal = np.random.RandomState(0).normal(5, 1, size=(200, 16))
    model = AnomalyModel(seed=0).fit(normal, feature_names("src"))
    flood = np.full((1, 16), 200.0)
    assert model.predict(flood)[0]
    assert model.score(flood)[0] > model.score(normal).mean()


def test_autoencoder_detects_outlier() -> None:
    rng = np.random.RandomState(0)
    normal = rng.normal(0, 1, size=(300, 10))
    detector = AutoEncoderDetector(seed=0).fit(normal, epochs=60)
    assert not detector.predict(normal).mean() > 0.1  # peu de faux positifs
    outlier = np.full((1, 10), 15.0)
    assert detector.predict(outlier)[0]


def test_onnx_export_and_shap(trained, tmp_path) -> None:
    _, result = trained
    path = tmp_path / "m.onnx"
    assert to_onnx(result.supervised, path)
    assert path.exists() and path.stat().st_size > 0
    import onnxruntime as ort

    sess = ort.InferenceSession(str(path))
    x = np.zeros((1, 16), dtype=np.float32)
    out = sess.run(None, {"input": x})
    assert out
    contribs = explain(result.supervised, np.array([[0.0] * 16, [100.0] + [0.0] * 15]))
    assert len(contribs) == 2 and len(contribs[0]) == 4


def test_ml_detector_end_to_end(trained, tmp_path) -> None:
    raw, result = trained
    save_models(result, tmp_path / "models")
    detector = MlDetector(tmp_path / "models")
    assert detector.available
    from aiids.core.dataset import load_labels
    from aiids.ml.dataset_builder import rows_from_pcap

    labels = load_labels(raw.parent / "labels.csv")
    rows = rows_from_pcap(raw / "attack_invite_flood.pcap", labels)
    alerts = detector.score_rows(rows)
    # l'inondation est signalée soit comme invite_flood (supervisé), soit comme anomalie
    assert any(a.attack_class in ("invite_flood", "unknown") for a in alerts)
    assert any(a.source.startswith("ml_") for a in alerts)
