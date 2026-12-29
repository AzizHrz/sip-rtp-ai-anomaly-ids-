#!/usr/bin/env bash
# Fonctions de capture d'écran réelles (X11) utilisées pour le rapport de visualisation.
# Dépendances : xterm, ImageMagick (import), xwininfo ; xdotool optionnel (frappes clavier).
# Usage : source scripts/capture_lib.sh ; term_capture TITRE sortie.png "commande" [attente_s]
export DISPLAY="${DISPLAY:-:0}"
XDO_DIR="${XDO_DIR:-$HOME/.local/opt/xdotool}"
SNGREP="${SNGREP:-$(command -v sngrep || echo "$HOME/.local/opt/sngrep/usr/bin/sngrep")}"
xdo() { LD_LIBRARY_PATH="$XDO_DIR/usr/lib/x86_64-linux-gnu" "$XDO_DIR/usr/bin/xdotool" "$@"; }
wid_of() { xwininfo -name "$1" 2>/dev/null | awk '/Window id/{print $4}'; }

# Capture la fenêtre dont le titre est $1 dans $2.
win_capture() { local wid; wid=$(wid_of "$1"); [ -n "$wid" ] && import -window "$wid" "$2"; }

# Lance une commande dans un xterm titré, attend, capture la fenêtre, la ferme.
term_capture() {
  local title="$1" out="$2" cmd="$3" wait="${4:-6}" geom="${5:-150x46+30+30}"
  xterm -T "$title" -geometry "$geom" -fa 'DejaVu Sans Mono' -fs 10 \
        -bg '#101418' -fg '#e6e9ec' -e bash -c "$cmd; sleep 600" &
  local pid=$!
  sleep "$wait"
  win_capture "$title" "$out"
  kill "$pid" 2>/dev/null
}
