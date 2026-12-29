# Fiche modèle — Autoencodeur (style Kitsune)

- Entrée : vecteurs normalisés (fenêtres par IP source ou flux RTP)
- Rôle : détection d'anomalie inconnue (zero-day) ; seuil = loi log-normale des erreurs d'entraînement
- Architecture : 16→12→4→12→16, ReLU, MSE, Adam (PyTorch CPU)
- Graine fixée (reproductible) ; aucune donnée réelle, entraîné sur le trafic normal du labo
- Limite : complément des règles et du LightGBM, pas un détecteur autonome
