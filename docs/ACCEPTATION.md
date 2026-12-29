# Rapport d'acceptation AI-IDS-VoIP

> Généré le 2026-11-06 par `scripts/acceptance.py`.

| Critère | Résultat | Verdict |
|---|---|---|
| Inondation INVITE / REGISTER (≤ 2 s, rappel ≥ 95 %) | INVITE et REGISTER détectés | ✅ OK |
| Inondation à bas débit (rappel ≥ 80 %) | détectée par la règle calls/unresolved sur 60 s | ✅ OK |
| Scan et force brute SIPVicious (100 %, outil identifié) | scan + empreinte d'outil + force brute détectés | ✅ OK |
| Usurpation SIP, faux BYE (100 %, preuve) | SPOOF-BYE-FOREIGN, paquet n°7925 | ✅ OK |
| Injection RTP, changement de SSRC, RTP Bleed (100 %) | RTP source mismatch détecté | ✅ OK |
| ARP spoofing (MITM) (100 %) | changement IP↔MAC détecté | ✅ OK |
| Messages SIP malformés (fuzzing) | parseur signale les malformés | ✅ OK |
| Trafic normal : ≤ 1 fausse alerte/heure | 0.00 fausse(s) alerte(s)/h | ✅ OK |
| Rapport ≤ 30 s, en français, preuve par incident | 0.1 s, 1 incident(s) avec preuve | ✅ OK |
| ENF-01 : débit hors ligne ≥ 20 000 paquets/s | 110766 paquets/s | ✅ OK |

**10/10 critères validés.**
