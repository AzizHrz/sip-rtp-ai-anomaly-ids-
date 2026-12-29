"""Petit autoencodeur PyTorch (style Kitsune) pour l'anomalie inconnue (EF-08)."""

from __future__ import annotations

import numpy as np
import torch
from torch import nn


class AutoEncoder(nn.Module):
    """Autoencodeur dense symétrique."""

    def __init__(self, dim: int, hidden: int = 12, latent: int = 4) -> None:
        super().__init__()
        self.encoder = nn.Sequential(
            nn.Linear(dim, hidden), nn.ReLU(), nn.Linear(hidden, latent), nn.ReLU()
        )
        self.decoder = nn.Sequential(
            nn.Linear(latent, hidden), nn.ReLU(), nn.Linear(hidden, dim)
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        """Reconstruit l'entrée."""
        return self.decoder(self.encoder(x))


class AutoEncoderDetector:
    """Entraîne l'autoencodeur sur le normal ; le seuil suit une loi log-normale des erreurs."""

    def __init__(self, seed: int = 42) -> None:
        self.seed = seed
        self.model: AutoEncoder | None = None
        self.mean: np.ndarray | None = None
        self.std: np.ndarray | None = None
        self.log_mean = 0.0
        self.log_std = 1.0

    def _standardize(self, x: np.ndarray) -> np.ndarray:
        return (x - self.mean) / self.std

    def fit(self, x: np.ndarray, epochs: int = 120) -> AutoEncoderDetector:
        """Entraîne sur des vecteurs normaux."""
        torch.manual_seed(self.seed)
        np.random.seed(self.seed)
        self.mean = x.mean(axis=0)
        self.std = x.std(axis=0) + 1e-6
        data = torch.tensor(self._standardize(x), dtype=torch.float32)
        self.model = AutoEncoder(x.shape[1])
        optim = torch.optim.Adam(self.model.parameters(), lr=0.01)
        loss_fn = nn.MSELoss()
        self.model.train()
        for _ in range(epochs):
            optim.zero_grad()
            loss = loss_fn(self.model(data), data)
            loss.backward()
            optim.step()
        errors = self._errors(x)
        logs = np.log(errors + 1e-9)
        self.log_mean, self.log_std = float(logs.mean()), float(logs.std() + 1e-9)
        return self

    def _errors(self, x: np.ndarray) -> np.ndarray:
        assert self.model is not None
        self.model.eval()
        with torch.no_grad():
            data = torch.tensor(self._standardize(x), dtype=torch.float32)
            recon = self.model(data).numpy()
        return ((self._standardize(x) - recon) ** 2).mean(axis=1)

    def score(self, x: np.ndarray) -> np.ndarray:
        """Score d'anomalie normalisé (écarts-types log au-dessus de la moyenne normale)."""
        logs = np.log(self._errors(x) + 1e-9)
        return (logs - self.log_mean) / self.log_std

    def predict(self, x: np.ndarray, z: float = 3.0) -> np.ndarray:
        """Anomalie si le score dépasse ``z`` écarts-types."""
        return self.score(x) > z
