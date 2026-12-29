"""Enveloppe des modèles pré-entraînés Hugging Face (MiniLM), optionnelle et hors ligne.

Si les modèles ne sont pas en cache local, l'enveloppe se désactive proprement : le reste
du projet fonctionne sans elle (règles + modèles locaux). Télécharger les modèles :
    aiids ml fetch-models
Normalisation d'un message SIP avant embedding : on masque IP, numéros, tags et branches,
pour que le modèle capture la STRUCTURE et non les valeurs propres au labo.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

MODEL_DIR = Path(__file__).resolve().parents[3] / "models" / "pretrained"
MINILM = "sentence-transformers/all-MiniLM-L6-v2"
_MASKS = [
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"), "<IP>"),
    (re.compile(r"branch=[^;\s]+"), "branch=<B>"),
    (re.compile(r"tag=[^;\s]+"), "tag=<T>"),
    (re.compile(r"\b\d{5,}\b"), "<NUM>"),
    (re.compile(r"Call-ID:\s*\S+", re.I), "Call-ID: <CID>"),
]


def normalize_sip(raw: str) -> str:
    """Masque les valeurs variables d'un message SIP (garde la structure)."""
    text = raw
    for pattern, repl in _MASKS:
        text = pattern.sub(repl, text)
    return "\n".join(line.strip() for line in text.splitlines()[:16])


class SipEmbedder:
    """Calcule l'embedding d'un message SIP, si le modèle est disponible hors ligne."""

    def __init__(self, model_dir: Path = MODEL_DIR) -> None:
        self.model_dir = model_dir
        self._model: Any = None
        self.available = False
        self._load()

    def _load(self) -> None:
        import os

        os.environ.setdefault("HF_HUB_OFFLINE", "1")
        os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
        local = self.model_dir / "all-MiniLM-L6-v2"
        if not local.exists():
            return
        try:
            from sentence_transformers import SentenceTransformer

            self._model = SentenceTransformer(str(local), device="cpu")
            self.available = True
        except Exception:  # pragma: no cover - dépend de l'environnement
            self.available = False

    def embed(self, messages: list[str]) -> Any:
        """Embeddings 384-d des messages normalisés."""
        if not self.available:
            raise RuntimeError("modèle MiniLM absent : lancez 'aiids ml fetch-models'")
        normalized = [normalize_sip(m) for m in messages]
        return self._model.encode(normalized, batch_size=64, show_progress_bar=False)


def fetch_models(model_dir: Path = MODEL_DIR) -> bool:
    """Télécharge MiniLM dans le cache local (nécessite un accès réseau une fois)."""
    try:
        from sentence_transformers import SentenceTransformer
    except ImportError:
        return False
    model_dir.mkdir(parents=True, exist_ok=True)
    model = SentenceTransformer(MINILM, device="cpu")
    model.save(str(model_dir / "all-MiniLM-L6-v2"))
    return True
