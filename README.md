# AI-IDS-VoIP

**Système de détection d'intrusion pour la VoIP (trafic SIP/RTP).** Il combine un moteur de
règles transparent et des modèles d'apprentissage automatique pour repérer le **spoofing**,
le **déni de service** et l'**interception**, puis produit automatiquement un rapport de
sécurité (HTML, PDF, JSON).

La voix circule aujourd'hui sur le même réseau IP que le reste : elle hérite donc des mêmes
menaces. Cet outil écoute la signalisation SIP et le média RTP, reconstruit ce qui se passe
réellement sur le réseau (qui appelle qui, quel flux audio, à quelle cadence), puis raisonne
de deux façons complémentaires : des **règles fixes** attrapent les attaques *connues* avec
une explication claire, et l'**IA** attrape les attaques *nouvelles* comme des écarts par
rapport au comportement normal appris.

---

## Points forts

- **Deux voies de détection, un seul verdict.** Un moteur de 31 règles YAML (évaluateur AST
  sûr, aucune exécution de code arbitraire) tourne en parallèle de trois modèles d'IA ; leurs
  résultats sont fusionnés.
- **Corrélation protocolaire.** Des parseurs stricts SIP/SDP/RTP/ARP qui ne plantent jamais
  alimentent un corrélateur qui transforme des paquets isolés en *faits* typés — dialogues
  par `Call-ID`, statistiques de flux RTP (gigue/pertes selon la RFC 3550), compteurs par
  seconde, changements de table ARP.
- **IA explicable.** LightGBM (supervisé), Isolation Forest et un autoencodeur PyTorch
  (non supervisés), avec explications SHAP et export ONNX pour une inférence portable.
- **Évaluation honnête.** Découpage temporel (le passé entraîne, le futur teste) et
  *tool-holdout* : une classe d'attaque entière est retirée de l'entraînement pour prouver
  que le système détecte bien l'inédit.
- **Incidents, pas seulement des alertes.** Les alertes sont regroupées par IP source sur une
  fenêtre de 60 s en incidents gradués *reconnaissance → accès → exploitation → impact*,
  chacun relié à une recommandation.
- **Hors ligne et reproductible.** Le trafic d'attaque utilisé pour l'entraînement et les
  tests est synthétisé hors ligne par un générateur Python — aucun outil offensif, aucun
  conteneur « attaquant ». Graine fixée → résultats reproductibles.

## Résultats

| Indicateur | Valeur |
|---|---|
| Tests | 116 au vert |
| Couverture | 85 % (core/règles > 75 %) |
| Règles de détection | 31 (spoofing 9 · DoS 10 · interception 7 · QoS 5) |
| Classes d'attaque | 9 + normal |
| Exactitude IA | ≈ 0,97–0,99 |
| Classe retirée (`scan`) | 100 % détectée par la voie anomalie |
| Débit hors ligne | > 100 000 paquets/s |
| Génération d'un rapport complet | ~1,5 s |
| Analyse statique | `ruff` + `mypy` propres |

## Architecture

```
PCAP / direct ─► parseurs ─► corrélateur ─┬─► moteur de règles (connu) ─┐
 (SIP·SDP·RTP·ARP)          (faits typés)  │                            ├─► incidents ─► rapport
                                           └─► modèles IA (inédit)  ─────┘            (HTML·PDF·JSON)
```

Le corrélateur est le cœur du système : il convertit les paquets en faits (`sip`,
`rtp_window`, `src_window`, `dst_window`, `arp_change`) que les deux voies de détection
consomment.

## Installation

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install torch --index-url https://download.pytorch.org/whl/cpu   # version CPU seul
pip install -r requirements.txt -r requirements-dev.txt
pip install -e .
```

Capture en direct sans compte root (recommandé) :

```bash
sudo setcap cap_net_raw,cap_net_admin+eip "$(readlink -f .venv/bin/python)"
```

Nécessite Python ≥ 3.11.

## Utilisation

```bash
# 1 · générer le jeu de données étiqueté (hors ligne, reproductible)
aiids lab gen

# 2 · entraîner les modèles d'IA (LightGBM + Isolation Forest + autoencodeur, export ONNX)
aiids ml train

# 3 · analyser une capture et produire le rapport (HTML + PDF + JSON + preuves)
aiids report data/raw/attack_bruteforce.pcap --out reports

# analyse en direct sur une interface
aiids live eth0

# tableau de bord web pour une capture donnée (le PCAP se passe après --pcap)
aiids serve --pcap data/raw/mixed_attack.pcap
```

## Visualisation et SIEM (optionnel)

```bash
aiids detect data/raw/mixed_attack.pcap --rich --svg detect.svg   # console Rich (+ export SVG)
aiids ml train --figures reports/figures                          # confusion, SHAP, scores IForest
aiids report data/raw/mixed_attack.pcap                           # rapport avec 4 graphes SVG
aiids serve --pcap data/raw/mixed_attack.pcap                     # puis http://127.0.0.1:8000/viz
aiids export data/raw/mixed_attack.pcap --append                  # JSON lines ECS pour un SIEM
aiids replay data/raw/mixed_attack.pcap --speed 2 --siem-file siem/data/aiids.jsonl
                                     # rejeu temps réel : /viz en direct (port 8020) + Wazuh
```

Le SIEM Wazuh 4.14 (Docker), ses règles MITRE ATT&CK et la procédure sont dans
[`siem/README.md`](siem/README.md).

## Couverture de détection

| Menace | Technique détectée | Comment |
|---|---|---|
| **Spoofing** | faux `BYE`, identité incohérente, changement de SSRC, SIP malformé | règles au niveau signalisation sur l'état de dialogue corrélé |
| **DoS** | floods d'INVITE/REGISTER, balayage d'extensions, bruteforce d'authentification | compteurs par seconde + score d'anomalie |
| **Interception** | empoisonnement ARP, RTP non chiffré ou injecté, downgrade de chiffrement | diff de table ARP, analyse du flux média et du SDP |

## Pile technique

Python · Typer (CLI) · dpkt/scapy (capture) · LightGBM · scikit-learn · PyTorch · ONNX ·
SHAP · Jinja2 + WeasyPrint (rapports) · FastAPI (tableau de bord) · pytest / ruff / mypy.

## Organisation du projet

```
src/aiids/        paquet principal : capture, parseurs, core (corrélateur/pipeline),
                  règles, ml, incidents, rapport, web, cli
lab/              générateur de trafic étiqueté hors ligne + labo Docker (trafic normal)
tests/            116 tests avec des captures PCAP de référence
docs/             conception, évaluation, exemples de rapports
```

## Sécurité et périmètre

C'est un outil **défensif**. Tout le trafic d'attaque servant à l'entraînement et aux tests
est synthétisé hors ligne sous forme de PCAP étiquetés : le projet ne télécharge aucun outil
offensif et ne fournit aucun conteneur « attaquant ». Le labo Docker optionnel ne fait
tourner que du trafic légitime (Asterisk + SIPp) sur un réseau isolé (`internal: true`).
N'analysez un réseau qu'avec autorisation.


En une phrase
Le corrélateur est la mémoire du système. Les parseurs décodent un paquet isolé ; le corrélateur, lui, se souvient de tout ce qui précède pour donner un sens au paquet courant. Un BYE seul n'est rien ; un BYE « venant d'une IP qui n'a jamais participé à cet appel » est une attaque — et seule la mémoire du dialogue permet de le dire.

Il reçoit des paquets un par un (process(pkt)) et émet des faits typés (type: "sip", "rtp_window", "arp_change"…) que les règles et l'IA consomment ensuite.

1. L'état qu'il maintient (le « quoi se souvenir »)
Dans __init__, il tient plusieurs tables en mémoire :

Attribut	Ce qu'il mémorise	À quoi ça sert
dialogs	un Dialog par Call-ID : participants, état, horodatage	savoir qui est légitimement dans un appel
media / streams	points média annoncés en SDP, flux RTP observés	relier un flux audio à un appel
arp (ArpTable)	association IP → MAC	repérer un empoisonnement ARP
bindings	extension SIP → IP d'enregistrement	repérer une requête venue d'ailleurs
user_agents	dernier User-Agent vu par utilisateur	repérer un changement d'UA suspect
pending_reg	REGISTER en attente de réponse	suivre les enregistrements et les 401
src_stats / dst_stats	compteurs par seconde par IP (SecondBuckets)	mesurer les cadences (floods, scans, bruteforce)
tls_flows	flux SIP sur TLS (port 5061)	savoir ce qui est chiffré
2. L'aiguillage d'un paquet (process)
À chaque paquet :

il incrémente les compteurs et met à jour last_ts ;
détection du changement de seconde : si on passe à une nouvelle seconde, il appelle _tick() qui clôt et émet les fenêtres temporelles ;
il aiguille selon le type : ARP → _on_arp, UDP → _on_udp, TCP → _on_tcp.
En UDP, il distingue SIP (ports de signalisation, ou charge qui « ressemble à du SIP ») du média RTP (test payload[0] & 0xC0 == 0x80, la signature d'un en-tête RTP version 2).

3. Ce qu'il fait pour SIP (_on_sip → _sip_fact)
C'est le cœur de la corrélation. Pour chaque message SIP il construit un fait riche, en croisant le message avec la mémoire. Quelques champs calculés qui n'existeraient pas sans état :

bye_foreign : un BYE dont pkt.src_ip n'est pas dans dialog.participants → faux BYE (coupure d'appel usurpée). Impossible à voir sans se souvenir du dialogue.
bye_orphan : un BYE pour un Call-ID jamais vu.
from_registered_elsewhere : l'utilisateur est enregistré (dans bindings) à une IP, mais la requête vient d'une autre IP → spoofing d'identité.
ua_changed : le User-Agent diffère de celui mémorisé pour cet utilisateur.
via_mismatch / contact_mismatch : l'adresse annoncée dans l'en-tête Via/Contact ne colle pas à l'IP source réelle.
tool : reconnaissance d'outil d'attaque par signature de User-Agent (friendly-scanner → SIPVicious, etc.).
Il met aussi à jour l'état : un INVITE crée un dialogue, un BYE/CANCEL légitime le termine, un REGISTER + réponse 200 crée un binding (et émet register_rebind si l'IP d'enregistrement change).

4. Ce qu'il fait pour le média RTP (_on_media)
Il suit chaque flux RTP (RtpStream) et détecte, par rapport à ce qui a été annoncé en SDP :

rtp_ssrc_change : la source du flux (SSRC) change en plein appel → injection.
rtp_source_mismatch : le flux arrive d'une IP/port différents de ceux négociés.
rtp_unencrypted : média en clair alors qu'il devrait être chiffré.
rtp_unallocated_port : flux vers un port média non annoncé.
Il calcule aussi la gigue et les pertes (via RtpStream, RFC 3550) pour la QoS — exactement les métriques fournies à l'IA.

5. Les fenêtres temporelles (_tick, _src_window, _dst_window, _stream_window)
C'est ici que naissent les détections de cadence, impossibles paquet par paquet. À chaque seconde close, pour chaque IP active il émet un src_window agrégeant sur des fenêtres glissantes :

invites_1s, registers_1s → floods DoS ;
distinct_to_60s, distinct_targets_60s → balayage (scan) d'extensions ;
auth_failures_60s (= 401/403 reçus par l'IP) → bruteforce — astuce clé : l'attaquant est la destination des réponses d'échec, donc le corrélateur va lire dst_stats pour construire ce champ ;
unresolved_ratio_60s → appels jamais aboutis (comportement de scanner).
Un rtp_window agrège le débit du flux (rate_ratio vs le débit attendu), l'état « en appel », etc.

6. Le nettoyage (_evict)
Pour ne pas gonfler indéfiniment, il purge périodiquement les dialogues terminés (après 300 s), les points média (10 s de grâce) et les flux RTP inactifs (60 s). C'est ce qui permet le débit > 100 000 paquets/s.

Le schéma mental

paquet ──► process() ──► met à jour l'ÉTAT (dialogues, bindings, ARP, compteurs/s)
                    └──► émet des FAITS enrichis par cet état :
                           sip (bye_foreign, elsewhere, ua_changed…)
                           rtp_ssrc_change / rtp_window (gigue, pertes)
                           arp_change
                           src_window / dst_window (cadences : flood, scan, bruteforce)
                                                   │
                                                   ▼
                                       règles YAML + modèles IA
L'idée centrale : les parseurs répondent à « qu'est-ce que ce paquet ? », le corrélateur répond à « est-ce cohérent avec tout ce que j'ai vu jusqu'ici ? ». Toute la détection repose sur cette seconde question.