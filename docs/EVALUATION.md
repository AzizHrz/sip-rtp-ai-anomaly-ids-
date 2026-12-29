# Évaluation des détecteurs IA

> Découpage par outil (scan entièrement retenu) et coupe temporelle 70/30.
> Graine fixée (ENF-06). Ligne de base implicite : les règles seules.

## Classifieur supervisé (LightGBM, fenêtres par IP source)

| Classe | Précision | Rappel | F1 | Support |
|---|---|---|---|---|
| bruteforce | 0.15 | 1.00 | 0.27 | 2 |
| invite_flood | 1.00 | 1.00 | 1.00 | 10 |
| malformed | 0.00 | 0.00 | 0.00 | 1 |
| normal | 1.00 | 0.97 | 0.98 | 405 |
| register_flood | 1.00 | 1.00 | 1.00 | 1 |

Exactitude globale : **0.967** ; macro-F1 : **0.650**.

## Généralisation à l'inédit

L'outil *scan* n'est jamais vu à l'entraînement. L'Isolation Forest (appris sur le seul trafic normal) le détecte comme anormal dans **100%** des fenêtres : preuve que l'anomalie non supervisée complète les règles sur l'inconnu.

## Limites

- Trafic synthétique : les métriques sont optimistes par rapport à un vrai réseau.
- Les règles restent le détecteur principal du spoofing et de l'interception ; l'IA cible le DoS, les scans et l'inconnu.
