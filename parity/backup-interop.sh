#!/bin/bash
# Backup interop: a 1.4.5 backup restored into throne-rs, and a throne-rs backup restored into 1.4.5.
# usage: backup-interop.sh RELEASE_DIR CANDIDATE_BIN WORK_DIR; exits non-zero when a restore loses data.
set -e
REL=$1
CAND=$(realpath "$2")
T=$REL/thronectl
W=$(realpath -m "$3"); rm -rf "$W"; mkdir -p "$W"
start() { # bin dir port
  # The previous instance on this port may still be shutting down (a restore exits, then restarts).
  for i in $(seq 40); do python3 -c "import socket,sys; s=socket.socket(); s.bind(('127.0.0.1',$3))" 2>/dev/null && break; sleep 0.25; done
  # A process that exits at once (its port still held by the previous one) gets two more tries.
  for attempt in 1 2 3; do
    QT_QPA_PLATFORM=offscreen "$1" --headless --no-resume --restart-mode exit --api-listen 127.0.0.1:$3 --data-dir "$2" > "$2.log" 2>&1 &
    local pid=$!
    for i in $(seq 120); do
      $T --addr 127.0.0.1:$3 --key-file "$2/config/api.key" status >/dev/null 2>&1 && return
      kill -0 $pid 2>/dev/null || break
      sleep 0.25
    done
    kill -0 $pid 2>/dev/null && break
    sleep 2
  done
  echo "no start $1"; tail -20 "$2.log"; }
ctl() { local d=$1 p=$2; shift 2; $T --addr 127.0.0.1:$p --key-file "$d/config/api.key" "$@"; }
printf 'trojan://pw@t.example.com:443#from-ref\nsocks5://1.2.3.4:1080#ref-socks\n' > $W/links.txt
# 1. 1.4.5 makes a backup.
start $REL/Throne $W/ref 47301
ctl $W/ref 47301 import $W/links.txt | tail -1
ctl $W/ref 47301 settings set log_level=debug test_concurrency=33 | tail -1
ctl $W/ref 47301 backup create -o $W/ref.thrbackup | tail -1
ctl $W/ref 47301 shutdown --yes >/dev/null; sleep 2
# 2. throne-rs restores it.
start $CAND $W/cand 47302
ctl $W/cand 47302 backup restore $W/ref.thrbackup --parts profiles,routes,settings --yes | tail -3
sleep 3
start $CAND $W/cand 47302
echo "== throne-rs after restoring 1.4.5's backup"
ctl $W/cand 47302 profiles | head -4
ctl $W/cand 47302 --json settings get | python3 -c "import json,sys;d=json.load(sys.stdin)['settings'];print('log_level',d['log_level'],'test_concurrency',d['test_concurrency'])"
# 3. throne-rs makes a backup; 1.4.5 restores it.
printf 'vless://11111111-2222-3333-4444-555555555555@v.example.com:443?security=tls#from-cand\n' > $W/links2.txt
ctl $W/cand 47302 import $W/links2.txt | tail -1
ctl $W/cand 47302 backup create -o $W/cand.thrbackup | tail -1
ctl $W/cand 47302 shutdown --yes >/dev/null; sleep 2
start $REL/Throne $W/ref2 47303
ctl $W/ref2 47303 backup restore $W/cand.thrbackup --parts profiles,routes,settings --yes | tail -3
sleep 4
start $REL/Throne $W/ref2 47303
echo "== 1.4.5 after restoring throne-rs's backup"
ctl $W/ref2 47303 profiles | head -5
ctl $W/ref2 47303 --json settings get | python3 -c "import json,sys;d=json.load(sys.stdin)['settings'];print('log_level',d['log_level'],'test_concurrency',d['test_concurrency'])"
ctl $W/ref2 47303 shutdown --yes >/dev/null
# Both directions must have brought every profile across.
start $REL/Throne $W/ref2 47303
ctl $W/ref2 47303 profiles | grep -q from-cand
ctl $W/ref2 47303 profiles | grep -q ref-socks
ctl $W/ref2 47303 shutdown --yes >/dev/null
# 4. An archive whose VPN profiles carry installation state (an OTP binding, wrapper programs): both refuse
#    it from a remote client with the same message.
DIR=$(dirname "$(realpath "$0")")
start $REL/Throne $W/vpn 47304
ctl $W/vpn 47304 import "$DIR/import/openvpn-inline.ovpn" > /dev/null
ctl $W/vpn 47304 import "$DIR/import/openconnect-cli.txt" > /dev/null
ctl $W/vpn 47304 shutdown --yes > /dev/null; sleep 2
python3 - "$W/vpn/config/throne.db" <<'PY'
import json, sqlite3, sys
c = sqlite3.connect(sys.argv[1])
for i, t, j in list(c.execute("SELECT id, type, outbound_json FROM profiles")):
    o = json.loads(j)
    if t == "openvpn":
        o["otp_profile_id"] = 4
    else:
        o["hip"] = {"wrapper_path": "/bin/hip"}
        o["tncc"] = {"wrapper_path": "/bin/tncc"}
    c.execute("UPDATE profiles SET outbound_json = ? WHERE id = ?", (json.dumps(o), i))
c.commit()
PY
start $REL/Throne $W/vpn 47304
ctl $W/vpn 47304 backup create -o $W/vpn.thrbackup > /dev/null
ctl $W/vpn 47304 shutdown --yes > /dev/null; sleep 2
refuse() { # bin dir port
  start "$1" "$2" "$3"
  ctl "$2" "$3" backup restore $W/vpn.thrbackup --parts profiles --yes 2>&1 | tail -1 || true
  ctl "$2" "$3" shutdown --yes > /dev/null 2>&1 || true; sleep 1; }
ref_msg=$(refuse $REL/Throne $W/vpn-ref 47305)
cand_msg=$(refuse $CAND $W/vpn-cand 47306)
echo "== 1.4.5:     $ref_msg"
echo "== throne-rs: $cand_msg"
[[ $ref_msg == *"it sets otp_profile_id"*"it sets hip.wrapper_path"* && $ref_msg == "$cand_msg" ]]
# 5. Custom and Xray VLESS profiles carrying what StripForeignState removes: both refuse the archive alike.
start $REL/Throne $W/strip 47307
ctl $W/strip 47307 import "$DIR/import/json-link-custom.txt" > /dev/null
ctl $W/strip 47307 import "$DIR/import/json-link-xrayvless.txt" > /dev/null
ctl $W/strip 47307 shutdown --yes > /dev/null; sleep 2
python3 - "$W/strip/config/throne.db" <<'PY'
import json, sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("DELETE FROM profiles WHERE type NOT IN ('custom', 'xrayvless')")
for i, t, j in list(c.execute("SELECT id, type, outbound_json FROM profiles")):
    o = json.loads(j)
    if t == "custom" and o.get("subtype") == "xrayfullconfig":
        o["config"] = json.dumps({"env": {"A": "1"}, "outbounds": []})
    elif t == "custom" and o.get("name") == "clean":
        o["config"] = json.dumps({"type": "tor", "tag": "tor", "executable_path": "/usr/bin/tor"})
    elif t == "xrayvless" and o.get("tag") == "clean":
        s = o["streamSettings"]
        s["network"] = "xhttp"
        s["xhttpSettings"] = {"path": "/x", "extra": {"downloadSettings": {"address": "d", "sockopt": {"dialerProxy": "x"}, "tlsSettings": {"masterKeyLog": "/k"}}}}
    else:
        continue
    c.execute("UPDATE profiles SET outbound_json = ? WHERE id = ?", (json.dumps(o), i))
c.commit()
PY
start $REL/Throne $W/strip 47307
ctl $W/strip 47307 backup create -o $W/vpn.thrbackup > /dev/null
ctl $W/strip 47307 shutdown --yes > /dev/null; sleep 2
ref_msg=$(refuse $REL/Throne $W/strip-ref 47308)
cand_msg=$(refuse $CAND $W/strip-cand 47309)
echo "== 1.4.5:     $ref_msg"
echo "== throne-rs: $cand_msg"
[[ $ref_msg == *"it sets"* && $ref_msg == "$cand_msg" ]]
echo "backup interop: ok"
