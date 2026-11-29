#!/bin/bash
# The tray against sni-probe (a stand-in StatusNotifierWatcher) on a private session bus and X server:
# 1.4.5's menu (Connect offers the group's first profile at once), connect/disconnect, the System Proxy check and icon, and Exit.
# usage: tray-test.sh CANDIDATE_THRONE SNI_PROBE WORKDIR   (ThroneCore beside CANDIDATE_THRONE)
set -euo pipefail
CAND=$(realpath "$1") PROBE=$(realpath "$2") W=$3
rm -rf "$W" && mkdir -p "$W/data" && W=$(realpath "$W")
printf 'socks5://127.0.0.1:1080#local-socks\n' > "$W/links.txt"
"$CAND" --data-dir "$W/data" --import "$W/links.txt" > /dev/null
Xvfb :97 -screen 0 1280x800x24 > /dev/null 2>&1 &
X=$!
trap 'kill $X 2>/dev/null || true' EXIT
export DISPLAY=:97 CAND PROBE W
dbus-run-session -- bash -c '
  "$PROBE" --click local-socks --click "System Proxy" --click "System Proxy" --click Disconnect --click Exit > "$W/probe.txt" 2>&1 & P=$!
  sleep 1
  timeout 90 "$CAND" --data-dir "$W/data" > "$W/throne.log" 2>&1 & T=$!
  wait $P || { echo "sni-probe failed"; cat "$W/probe.txt"; tail -30 "$W/throne.log"; exit 1; }
  wait $T || { echo "Throne did not exit cleanly on Exit"; tail -30 "$W/throne.log"; exit 1; }
'
cat "$W/probe.txt"
expect() { grep -qxF -- "$1" "$W/probe.txt" || { echo "missing: $1"; exit 1; }; }
for line in $'21\tNot connected\tdisabled' $'24\tProfile: local-socks\t' $'22\tConnect\t' $'26\tRouting: Default\t' \
  $'33\tShow window\t' $'34\tProgram\t' $'38\tRestart\t' $'41\tExit\t' 'icon 64x64 16384 bytes' 'icon 32x32 4096 bytes' \
  $'21\tConnected · local-socks\tdisabled' $'22\tDisconnect\t' $'29\tSystem Proxy\tchecked' $'  25\tlocal-socks\tchecked' \
  'tooltip "[System proxy]\nThrone\n[socks] local-socks@Default"' 'item gone'; do
  expect "$line"
done
# Off, running, system proxy, running, off: four icon changes and back.
sums=$(grep '^icon sum' "$W/probe.txt" | awk '{print $3}' | tr '\n' ' ')
read -r off run proxy run2 off2 _ <<< "$sums"
[[ $off != "$run" && $run != "$proxy" && $run == "$run2" && $off == "$off2" ]] || { echo "icon sequence: $sums"; exit 1; }
echo "tray OK"
