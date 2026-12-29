# Cahier des charges AI-IDS-VoIP

5 novembre 2026

## 1. Contexte et lien avec le cours

Le projet AI-IDS-VoIP est un analyseur de paquets VoIP qui détecte le spoofing, le déni de service et l'interception sur les flux SIP et RTP, puis produit automatiquement un rapport de sécurité. Il est réalisé dans le cadre de la matière *Convergence IP & plateforme services* (Dr. Rachid Zagrouba, 3e IDISC, ISI Tunis).

La convergence IP fait circuler la voix sur un réseau partagé, ce qui l'expose aux menaces du monde IP. Le cours explique comment la voix circule et quelle qualité elle exige ; le projet surveille ce trafic.

| Notion du cours | Traduction dans le projet |
| --- | --- |
| Transport en mode paquet, cœur NGN unique | La voix devient des paquets IP capturables et analysables |
| Séparation contrôle / transport | Deux analyses : signalisation (SIP) et média (RTP/RTCP) |
| Softswitch, MGC, MG, SG ; IMS et CSCF | Équipements à protéger et points de placement des sondes ; extension IMS possible |
| QoS VoIP : latence, gigue, pertes | Caractéristiques fournies aux modèles d'IA |
| Confidentialité, usurpation d'identité | Risques d'interception et de spoofing visés |
| Contraintes : 150 ms préférable, 300 ms maximum | Seuils de dégradation qui signalent un DoS |
| DiffServ, seau à jetons | Surveillance du marquage DSCP ; limitation de débit comme réponse à un DoS |

Une mauvaise valeur de QoS ne prouve pas une attaque, car une congestion produit le même effet. L'outil croise donc toujours les mesures RTP avec l'état SIP.

## 2. Objectifs et périmètre

L'outil doit détecter trois familles d'attaques sur un réseau VoIP de type PME ou laboratoire, en s'appuyant d'abord sur des modèles d'IA pré-entraînés, complétés par des règles et des modèles légers entraînés sur le trafic local.

**Objectifs mesurables**

- Détecter le **spoofing** (usurpation d'identité SIP, faux BYE, détournement d'enregistrement, injection RTP / changement de SSRC).
- Détecter le **DoS** (inondation INVITE, REGISTER, RTP ; force brute et scans SIPVicious ; messages SIP malformés).
- Détecter l'**interception** (ARP spoofing sur le réseau voix, RTP non chiffré ou SRTP rétrogradé, RTP Bleed, changement de chemin média).
- Produire un **rapport de sécurité automatique** (HTML et PDF, plus JSON) avec preuves et explications.
- Rappel par classe d'attaque ≥ 90 % et taux de fausses alertes ≤ 1 % sur le jeu de test du laboratoire.

**Inclus** : analyse hors ligne de PCAP/PCAPNG et capture en direct ; SIP (UDP/TCP 5060), SDP, RTP, RTCP, ARP ; métadonnées de SIP-TLS (5061) et SRTP ; laboratoire Docker (Asterisk, SIPp, outils d'attaque) ; tableau de bord web simple et rapports automatiques.

**Exclus** : déchiffrement TLS/SRTP ; blocage automatique en production (réponse proposée, désactivée par défaut) ; H.323, WebRTC et cœur IMS complet (extensions possibles, phase 6).

## 3. Exigences fonctionnelles

| ID | Exigence | Priorité |
| --- | --- | --- |
| EF-01 | Lire un PCAP/PCAPNG et capturer en direct sur une interface (filtre BPF configurable) | Must |
| EF-02 | Parser SIP selon la RFC 3261 (méthode, codes, Call-ID, From, To, Via, Contact, CSeq, User-Agent, P-Asserted-Identity, Identity) et signaler les messages malformés | Must |
| EF-03 | Parser SDP (c=, m=, a=crypto, RTP/AVP vs RTP/SAVP) et relier chaque flux RTP à son dialogue SIP | Must |
| EF-04 | Calculer par flux RTP : débit, gigue (RFC 3550), pertes, trous de séquence et d'horodatage, changements de SSRC, tailles | Must |
| EF-05 | Suivre la table ARP observée (IP ↔ MAC) et ses changements | Must |
| EF-06 | Moteur de règles YAML versionnées : spoofing, hijack, BYE illégitime, RTP Bleed, SRTP rétrogradé, ARP spoofing, inondations, force brute (ratio 401/407), scans | Must |
| EF-07 | Classification par modèles pré-entraînés (section 4) avec score de confiance | Must |
| EF-08 | Détection d'anomalies non supervisée apprise sur le trafic normal local | Must |
| EF-09 | Seuils QoS du cours : latence > 150 ms (avertissement) / 300 ms (critique), pertes > 3 %, gigue anormale, croisés avec l'état SIP | Must |
| EF-10 | Corrélation des alertes en incidents (même IP, utilisateur ou Call-ID en 60 s) avec gravité | Must |
| EF-11 | Explication de chaque alerte ML (SHAP pour les arbres, tokens influents pour les transformeurs) | Should |
| EF-12 | Rapport automatique HTML et PDF + export JSON : résumé, incidents, chronologie, sources, recommandations, extrait PCAP par incident | Must |
| EF-13 | Résumé en langage naturel du rapport par un LLM local, sans influence sur la détection | Could |
| EF-14 | Tableau de bord web (alertes en direct, incidents, graphes QoS) | Should |
| EF-15 | Interface en ligne de commande : `analyze`, `live`, `train`, `report`, `lab` | Must |
| EF-16 | Réponse optionnelle : règle nftables ou fail2ban proposée, jamais appliquée par défaut | Could |

## 4. Modèles d'IA

Aucun modèle pré-entraîné public n'est spécifique à la VoIP en 2026. Le projet utilise donc des modèles pré-entraînés sur du trafic réseau ou du texte, réutilisés tels quels ou affinés (fine-tuning) sur les données SIP/RTP du laboratoire, plus des modèles légers entraînés localement.

**Modèles pré-entraînés retenus**

| Modèle | Pré-entraînement | Rôle dans le projet | Licence |
| --- | --- | --- | --- |
| `sentence-transformers/all-MiniLM-L6-v2` (22,7 M paramètres) | 1,17 milliard de paires de phrases | SIP est textuel : chaque message (en-têtes normalisés, IP et numéros masqués) devient un vecteur de 384 dimensions ; Isolation Forest / One-Class SVM détecte les messages anormaux (spoofing, fuzzing, scanners) | Apache-2.0 |
| `rdpahalavan/bert-network-packet-flow-header-payload` (DistilBERT) | 1,7 M paquets étiquetés, 24 classes (DoS, DDoS, Port Scan, Fuzzers…) | Classifieur IP générique utilisé tel quel pour scan/DoS, puis affiné sur les paquets SIP du labo (normal, INVITE flood, REGISTER flood, scan, brute force, malformed) | Apache-2.0 |
| ET-BERT (github.com/linwhitehat/ET-BERT, WWW 2022) | Trafic chiffré non étiqueté | Optionnel : classer les flux SIP-TLS et SRTP sans déchiffrer | MIT |
| LLM local via Ollama (par ex. Mistral 7B ou Llama 3.1 8B) | Texte général | Rédiger le résumé du rapport à partir des incidents structurés ; ne décide jamais d'une alerte | Selon le modèle |

Non retenu : `snlucsb/netFound-640M-base` (644 M paramètres, GPU nécessaire).

**Modèles entraînés localement**

| Modèle | Entrée | Attaques couvertes |
| --- | --- | --- |
| LightGBM (ou Random Forest) | Fenêtres 1 s, 10 s, 60 s : comptes par méthode et code SIP, Call-ID uniques, entropie des en-têtes, ratio d'échecs d'authentification | Inondations, force brute, scans ; explications SHAP |
| Isolation Forest | Par flux RTP : débit attendu (codec SDP) vs observé, gigue, pertes, SSRC | Inondation et injection RTP, dérive QoS |
| Autoencodeur (PyTorch, style Kitsune) | Statistiques incrémentales par hôte et par canal | Comportements inconnus (zero-day) |

**Pourquoi :** un modèle appris sur un jeu public générique peut tomber à presque 0 % de rappel sur du trafic réel (Tang et al. 2026). Les modèles pré-entraînés servent de point de départ et d'extracteurs de caractéristiques, toujours affinés et validés sur le labo ; les règles restent le détecteur principal du spoofing et de l'interception.

## 5. Architecture technique

```
1 Capture : PCAP (dpkt) ou direct (BPF) + journaux Asterisk + table ARP
        |
2 Corrélateur SIP/SDP/RTP : parseur RFC 3261, dialogues par Call-ID, tables SDP, stats RTP par SSRC
        |                                   |
3a Règles (principal)                3b Détecteurs IA
   en-têtes SIP vs IP source            MiniLM + IForest (messages SIP anormaux)
   SDP vs source RTP, SSRC              DistilBERT affiné, LightGBM (DoS, scans)
   ARP + SRTP, débits, 401/407          IForest + autoencodeur RTP (QoS, inconnu)
        |                                   |
4 Corrélation d'incidents : IP / utilisateur / Call-ID en 60 s, gravité
        |
5 Rapports et réponse : HTML/PDF/JSON, preuves PCAP, SHAP, résumé LLM (option)
```

Le corrélateur (étage 2) est le cœur de l'outil : spoofing et interception apparaissent comme des désaccords entre SIP, SDP, RTP et ARP. Les incidents confirmés par l'analyste deviennent des données étiquetées pour réentraîner l'IA.

**Arborescence**

```
AI-IDS-VoIP/
  docs/            cahier des charges, architecture, rapport
  src/aiids/
    capture/       pcap, live
    parsers/       sip, sdp, rtp, arp
    core/          correlator, features, state
    rules/         engine.py + rules/*.yaml
    ml/            pretrained, train, infer, explain
    incidents/     correlation, severity
    report/        templates, html, pdf, llm_summary
    web/           tableau de bord FastAPI
    cli.py
  lab/             docker-compose.yml, scenarios, labels
  data/            raw, processed, labels.csv
  models/          modèles + fiches
  tests/
```

## 6. Exigences non fonctionnelles

| ID | Exigence | Cible |
| --- | --- | --- |
| ENF-01 Performance | Analyse hors ligne d'un PCAP | ≥ 20 000 paquets/s sur un portable (CPU seul) |
| ENF-02 Latence | Début d'attaque → alerte (inondation) | ≤ 2 s en direct |
| ENF-03 Inférence | Micro-batch 100 ms à 1 s, export ONNX | < 1 ms par message SIP en moyenne |
| ENF-04 Ressources | Sans GPU ; GPU optionnel pour le fine-tuning | RAM ≤ 4 Go en analyse |
| ENF-05 Qualité | pytest, couverture ≥ 70 % sur `core/` et `rules/`, ruff + mypy | Tous verts |
| ENF-06 Reproductibilité | venv Python 3.11+, `requirements.txt` figé, graines fixées, modèles versionnés avec hash des données | Mêmes métriques en rejouant |
| ENF-07 Sécurité | Sans root (`cap_net_raw`), pas de secrets dans le code | Revue avant livraison |
| ENF-08 Confidentialité | Numéros et IP pseudonymisés pour l'entraînement ; audio RTP non stocké par défaut | Option `--keep-payload` explicite |
| ENF-09 Éthique | Outils d'attaque uniquement dans le labo Docker isolé | Réseau Docker interne sans accès externe |
| ENF-10 Documentation | README, guide d'installation, journal de construction, rapport en français | Livré avec le code |

## 7. Environnement, données et laboratoire

- Linux, Python 3.11+ dans `.venv`, VS Code, Docker + Docker Compose.
- Bibliothèques : dpkt, scapy (tests), pyshark (option), numpy, pandas, scikit-learn, lightgbm, torch (CPU), transformers, sentence-transformers, onnxruntime, shap, river, jinja2, weasyprint, fastapi, uvicorn, typer, pyyaml, pytest.

| Conteneur | Rôle |
| --- | --- |
| `pbx` | Asterisk (option Kamailio), 20 extensions de test |
| `clients` | SIPp : appels normaux, enregistrements, échecs, codecs variés |
| `attacker` | inviteflood, SIPVicious (svmap, svwar, svcrack), Mr.SIP, rtpflood, rtpinsertsound, arpspoof, sipsak |
| `sensor` | AI-IDS-VoIP + tcpdump pour archiver les PCAP |

Jeux publics : INRIA/Nassar 2010 (INVITE flood, SPIT, ~63 600 messages) et RIT/Alvares et al. 2021 (Computer Networks 197 : hijack REGISTER, inondations RTP et REGISTER, BYE, SPIT). Liens à confirmer ; le projet ne doit pas en dépendre.

Étiquetage : chaque scénario d'attaque écrit début, fin, IP attaquante et classe dans `data/labels.csv` ; les paquets sont étiquetés automatiquement.

## 8. Tests et critères d'acceptation

- Découpage par **temps** et par **outil d'attaque**, jamais aléatoire ; un outil entièrement retenu pour tester l'inédit.
- Métriques : rappel par classe, précision, F1, TPR à 1 % puis 0,1 % de FPR, fausses alertes par heure, délai de détection.
- Lignes de base à battre : seuil de débit par IP source et CUSUM.
- Randomiser User-Agent, modèles et rythme de SIPp.

| Scénario | Critère |
| --- | --- |
| Inondation INVITE / REGISTER (10 à 1 000 msg/s) | Détectée en ≤ 2 s, rappel ≥ 95 % |
| Inondation à bas débit (1 à 5 msg/s) | Rappel ≥ 80 % |
| Scan et force brute SIPVicious | 100 % des campagnes, outil identifié |
| Usurpation SIP, faux BYE, hijack REGISTER | 100 % par règles, preuve dans le rapport |
| Injection RTP, changement de SSRC, RTP Bleed | 100 % par règles |
| ARP spoofing (MITM) et SRTP rétrogradé | 100 % |
| Trafic normal 1 h | ≤ 1 fausse alerte par heure |
| Rapport | ≤ 30 s, en français, chaque incident avec preuve et explication |

## 9. Livrables, phases et risques

0. Initialisation : venv, arborescence, outils qualité, journal de construction, ce cahier.
1. Capture et parsing : PCAP, direct, SIP, SDP, RTP/RTCP, ARP, corrélateur (EF-01 à EF-05).
2. Laboratoire : Docker Compose, scénarios, étiquetage, PCAP étiquetés.
3. Règles : moteur YAML, spoofing, interception, DoS, QoS du cours (EF-06, EF-09).
4. IA : caractéristiques, MiniLM, DistilBERT affiné, LightGBM, Isolation Forest, autoencodeur, évaluation, ONNX (EF-07, EF-08, EF-11).
5. Incidents et rapports : corrélation, HTML/PDF/JSON, résumé LLM, tableau de bord, mode direct, CLI (EF-10, EF-12 à EF-16).
6. Validation finale : tests d'acceptation, rapport d'évaluation, documentation, démo ; extensions (ET-BERT, IMS).

Livrables : code et tests, labo Docker, modèles avec fiches, jeux étiquetés, exemples de rapports, README, journal de construction, rapport de projet en français, présentation.

| Risque | Parade |
| --- | --- |
| Modèles pré-entraînés génériques erronés sur la VoIP | Affinage sur le labo ; règles prioritaires pour spoofing et interception |
| Jeux INRIA / RIT introuvables | Le labo suffit |
| Scores trop beaux (fuite, artefacts SIPp) | Découpage par temps et outil, randomisation |
| Trafic chiffré | Métadonnées (tailles, rythme) ; ET-BERT en option |
| Python trop lent | Micro-batch, ONNX, BPF ; module C++ seulement si ENF-01 échoue |
| Pas de GPU | MiniLM et DistilBERT sur CPU ; netFound exclu |

## 10. Sources

Supports de cours (Dr. R. Zagrouba) ; Badea et al. 2026 (Applied Sciences 16:9346) ; Alinoordin et al. 2026 (JIWE 5(3)) ; Sbai et al. 2026 (Cybersecurity 9:109) ; Tang et al. 2026 (arXiv 2609.24393) ; Nazih et al. 2020 (Sensors 20:5875) ; Mirsky et al. 2018 (Kitsune, NDSS) ; Arp et al. 2022 (USENIX Security) ; Enable Security, avis RTP Bleed ES2017-04 ; fiches Hugging Face des modèles cités.
