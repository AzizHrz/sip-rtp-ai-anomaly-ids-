#!/usr/bin/env bash
# Trafic NORMAL de référence : appels réguliers via SIPp, capturés par tcpdump.
# À lancer DANS le conteneur clients : bash /scen/../scenarios/normal.sh
set -euo pipefail
PBX=172.30.0.2
DUR="${1:-300}"
OUT="/data/normal_$(date +%s).pcap"
tcpdump -i any -w "$OUT" "host $PBX" &
TCPDUMP=$!
trap 'kill $TCPDUMP 2>/dev/null || true' EXIT
# User-Agents variés pour éviter que le modèle apprenne un seul outil
for ua in "Linphone/5.2" "Zoiper/5.5" "MicroSIP/3.21" "Bria/6.8"; do
  sipp "$PBX" -sf /scen/uac_call.xml -s 9000 -m 40 -r 3 -rp 1000 \
       -set ua "$ua" -key field0 10$RANDOM -mp $((10000 + RANDOM % 200)) -timeout 20 -nostdin || true
done
sleep 2
echo "Trafic normal écrit dans $OUT"
