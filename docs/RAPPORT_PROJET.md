# Rapport de projet — AI-IDS-VoIP

*Matière : Convergence IP & plateforme services — Dr. R. Zagrouba — 3e IDISC, ISI Tunis.*

## 1. Contexte et lien avec le cours

La convergence IP (NGN, IMS, séparation contrôle/transport, SIP, RTP) fait transiter la
voix sur un réseau IP partagé. Cette ouverture apporte les menaces du monde IP. La qualité de
service de la VoIP fournit les grandeurs qui servent de signal : latence (150 ms préférable,
300 ms maximum), gigue (≪ 150 ms), pertes (1–3 %) ; les risques de **confidentialité** et
d'**usurpation d'identité** sont ceux que la VoIP doit maîtriser. Le projet
transforme ces notions en détecteurs.

## 2. Objectif

Détecter trois familles d'attaques sur un réseau VoIP (spoofing, DoS, interception) et produire
un rapport de sécurité automatique, en combinant un moteur de règles (détecteur principal du
spoofing et de l'interception) et des modèles d'IA (DoS, scans, anomalies inconnues).

## 3. Architecture

Cinq étages : capture → corrélateur SIP/SDP/RTP/ARP → détection (règles + IA) → corrélation
d'incidents → rapports. Le **corrélateur** est le cœur : le spoofing et l'interception
apparaissent comme des désaccords entre SIP, SDP, RTP et ARP (par exemple un BYE venu d'une IP
absente du dialogue, ou un flux RTP d'une source non négociée dans le SDP).

## 4. Détection

- **Règles** (31, en YAML) : spoofing (faux BYE, From/Via/Contact incohérents, PAI, rebind),
  interception (RTP hors SDP, SSRC changeant, SRTP rétrogradé, ARP spoofing), DoS (inondations,
  ratio requêtes/réponses, force brute, scan, empreintes d'outils), et QoS du cours
  (latence/gigue/pertes, toujours croisées avec l'état SIP).
- **IA** : LightGBM multi-classes sur des fenêtres par IP source (DoS, scan, force brute),
  Isolation Forest sur le trafic normal (anomalie), autoencodeur PyTorch (inconnu), export ONNX,
  explications SHAP. Enveloppe MiniLM optionnelle pour l'embedding des messages SIP.

## 5. Évaluation

Découpage par **outil** (le scan est entièrement retenu) et coupe **temporelle** — jamais
aléatoire —, graine fixée. Résultats sur le jeu du laboratoire : exactitude ≈ 0,97–0,99 ;
inondations et force brute bien rappelées ; l'outil retenu (scan), jamais vu à l'entraînement,
est détecté à 100 % par l'anomalie non supervisée. **10/10** critères d'acceptation validés
(`docs/ACCEPTATION.md`). Débit hors ligne > 100 000 paquets/s (objectif 20 000). Détail :
`docs/EVALUATION.md`.

## 6. Limites

- Trafic **synthétique** : métriques optimistes ; réentraînement nécessaire sur du trafic réel.
- Pas de déchiffrement TLS/SRTP (métadonnées seulement).
- Résumé LLM et transformeurs : compléments optionnels, hors ligne.

## 7. Perspectives

- Extension **IMS** (CSCF) et SIP-TLS/SRTP via **ET-BERT**.
- **Apprentissage fédéré** entre plusieurs sondes pour partager les modèles sans partager le
  trafic.
- Réentraînement continu à partir des incidents confirmés par l'analyste.

## 8. Éthique

Outil défensif, sans blocage automatique par défaut. Les attaques servant à l'entraînement sont
fabriquées hors ligne ; le laboratoire Docker est isolé (réseau interne, sans accès externe).
