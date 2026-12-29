# Fiche modèle — Isolation Forest (src window)

- Date : 2026-12-28
- Entrée : fenêtres par IP source (16 caractéristiques)
- Découpage d'évaluation : par outil (scan retenu) + coupe temporelle 70/30
- Export ONNX : oui
- Exactitude (test) : 0.967 ; macro-F1 : 0.650
- Rappel sur l'outil retenu (Isolation Forest) : 1.000

Caractéristiques : voir `src/aiids/ml/features.py`. Graine fixée (reproductible).
