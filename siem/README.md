# SIEM pour AI-IDS-VoIP (Wazuh 4.14)

Ce dossier relie AI-IDS-VoIP à un SIEM. L'IDS écrit ses alertes au format **JSON lines**
avec des champs proches d'**ECS** (`aiids export`). Un **Wazuh single-node** (Docker) lit ce
fichier, applique des règles propres au projet (niveaux, techniques MITRE ATT&CK, escalade,
rafales) et affiche le tout dans son tableau de bord.

Tout est **optionnel** : la démonstration de base (`detect`, `report`, `serve`) n'en a pas besoin.

```
aiids export ──► siem/data/aiids.jsonl ──► wazuh.manager (logcollector JSON → règles 1007xx)
                                               └──► wazuh.indexer ──► wazuh.dashboard (https://127.0.0.1:8443)
```

## Prérequis

- Docker + Docker Compose, environ 4 Go de RAM libres et 5 Go de disque.
- `vm.max_map_count` ≥ 262144 (`cat /proc/sys/vm/max_map_count`). Sinon :
  `sudo sysctl -w vm.max_map_count=262144`.

## Démarrage

```bash
cd siem/wazuh
cp .env.example .env                                      # puis renseignez les mots de passe
cp config/wazuh_dashboard/wazuh.yml.example config/wazuh_dashboard/wazuh.yml
                                                          # et remplacez <API_PASSWORD>
docker compose -f generate-certs.yml run --rm generator   # une seule fois : certificats TLS
docker compose up -d                                       # ~1 à 2 min avant que le tableau de bord réponde
```

Les mots de passe ne sont jamais versionnés : ils sont lus dans `siem/wazuh/.env` (ignoré par
git). Ceux de l'indexeur doivent correspondre aux comptes déclarés dans
`config/wazuh_indexer/internal_users.yml` ; pour en choisir de nouveaux, régénérez les hachages
(documentation Wazuh, « Change the default password »).

Tableau de bord : <https://127.0.0.1:8443> (certificat auto-signé), compte `admin` et mot de
passe `INDEXER_PASSWORD` du fichier `.env`.

## Envoyer les alertes

```bash
touch siem/data/aiids.jsonl            # puis attendre ~1 min que Wazuh détecte le fichier
aiids export data/raw/normal.pcap --append
aiids export data/raw/mixed_attack.pcap --append
```

Wazuh ne lit que les lignes **ajoutées** après sa détection du fichier : utilisez `--append`.
Les PCAP du labo commencent vers t = 1000 s (année 1970) ; `--rebase auto` (défaut) recale les
instants pour que le dernier événement tombe « maintenant ». L'instant d'origine est conservé
dans `aiids.pcap_ts`.

Dans le tableau de bord : **Threat Hunting** ou **MITRE ATT&CK**, requête `rule.groups:aiids`
(ou `rule.groups:aiids and rule.level >= 12` pour les alertes graves).

## Démonstration en temps réel (`aiids replay`)

`aiids replay` rejoue une capture **au rythme de ses horodatages** (ou plus vite avec
`--speed`). Chaque alerte est écrite dans le fichier suivi par Wazuh au moment où le paquet
qui la déclenche est « reçu », et le tableau de bord `/viz` du rejeu se met à jour toutes les
1,5 s (badge « EN DIRECT »). Aucune capture réseau : pas de sudo.

```bash
aiids replay data/raw/mixed_attack.pcap --speed 2 --port 8020 --siem-file siem/data/aiids.jsonl
# http://127.0.0.1:8020/viz  et, à côté, Wazuh avec « Refresh every 5 seconds »
```

Options : `--speed` (1 = temps réel ; la capture mixte dure 101 s), `--no-web` (sans tableau
de bord), `--no-ml`, `--linger` (délai avant le départ, 3 s par défaut, le temps d'ouvrir la page).
Les horodatages envoyés au SIEM suivent l'horloge du rejeu ; l'instant d'origine reste dans
`aiids.pcap_ts`.

## Format exporté (extrait)

```json
{"@timestamp":"2026-12-27T23:42:04.747+00:00",
 "event":{"kind":"alert","module":"aiids","dataset":"aiids.alert","severity":7,...},
 "log":{"level":"high"}, "message":"Nombreux échecs d'authentification ...",
 "rule":{"id":"RECON-BRUTEFORCE","category":"bruteforce",...},
 "source":{"ip":"10.0.0.66"}, "destination":{"ip":"10.0.0.2"},
 "attack_class":"bruteforce", "detector":"rule", "incident_id":"INC-0003",
 "aiids":{"stage":"accès","requirement":"EF-06","pcap":"mixed_attack.pcap","pcap_ts":1065.0}}
```

Un événement `event.dataset = aiids.incident` résume en plus chaque incident corrélé.

## Règles Wazuh (`wazuh/rules/aiids_rules.xml`)

| ID | Niveau | Déclencheur | MITRE |
|---|---|---|---|
| 100700 | 3 | tout événement `event.module = aiids` | — |
| 100710 | 6 | balayage SIP (`scan`) | T1595 |
| 100711 | 10 | force brute (`bruteforce`) | T1110 |
| 100712 | 12 | DoS (`invite_flood`, `register_flood`, `dos`) | T1499.002 |
| 100713 | 12 | faux BYE (`spoofed_bye`) | T1565.002 |
| 100714 | 10 | usurpation d'identité (`spoofing`) | T1036 |
| 100715 | 12 | empoisonnement ARP (`arp_spoof`) | T1557.002 |
| 100716 | 12 | injection RTP | T1565.002 |
| 100717 | 8 | interception (média non chiffré, downgrade) | T1040 |
| 100718 | 5 | dégradation de QoS | — |
| 100719 | 6 | anomalie IA (Isolation Forest) | — |
| 100720 | 6 | SIP malformé | T1595.002 |
| 100730-100733 | 13 / 10 / 7 / 4 | repli par gravité pour les classes non listées | — |
| 100750 / 100751 | 12 / 8 | incident corrélé (high/critical, sinon) | — |
| 100760 | 12 | 20 alertes de la même `source.ip` en 60 s | — |
| 100790 | 14 | alerte d'attaque de gravité `critical` | (hérite) |

Point d'attention : Wazuh évalue les règles sœurs **par niveau décroissant**. Les règles de
repli excluent donc explicitement (`negate="yes"`) les classes déjà couvertes, sinon une
règle générique de niveau plus élevé masquerait la règle MITRE.

Vérification sans tableau de bord :

```bash
head -3 siem/data/aiids.jsonl | docker exec -i aiids-siem-wazuh.manager-1 /var/ossec/bin/wazuh-logtest
```

Le décodeur `wazuh/decoders/aiids_decoders.xml` couvre un second transport : une ligne syslog
`aiids: {json}` venue d'un capteur distant produit les mêmes champs (testé avec `wazuh-logtest`).

## Arrêt et nettoyage

```bash
cd siem/wazuh
docker compose stop          # arrêt (les données restent)
docker compose down          # supprime les conteneurs, garde les volumes
docker compose down -v       # supprime AUSSI les volumes (alertes indexées) — irréversible
```

Les certificats générés appartiennent à root (`config/wazuh_indexer_ssl_certs/`) ; pour les
effacer sans sudo : `docker run --rm -v "$PWD/config:/c" busybox rm -rf /c/wazuh_indexer_ssl_certs`.

## Alternatives étudiées

- **Elastic + Kibana** : même format ECS (ingestion directe par Filebeat/Elastic Agent), mais
  pas de moteur de règles « hôte » équivalent sans licence ; plus lourd (≥ 4 Go).
- **Grafana + Loki** : très léger (≈ 300 Mo) et idéal pour des tableaux de bord de journaux,
  mais ce n'est pas un SIEM (pas de règles de corrélation, ni de MITRE, ni de gestion d'incidents).

Origine des fichiers de configuration : dépôt officiel `wazuh/wazuh-docker`, étiquette
`v4.14.12`, dossier `single-node` (licence GPLv2), adaptés pour ce projet.
