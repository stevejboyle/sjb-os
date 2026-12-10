#!/usr/bin/env bash
# WireGuard remote access gate. A client in the "internet" namespace
# connects to the firewall's wg0 over veth-inet with a config from
# POST /v1/vpn/peers (what `request vpn peer add` uses):
#   - wg0 made, the listen port open in the input chain
#   - the device connects; its address carries vpn and vpn-user.alice
#   - a rule for vpn-user.alice reaches one server; a bob-only one doesn't
#   - disabling alice takes her device out of the tunnel and her tags go;
#     re-enabling brings it back
#   - rekey: the old key stops at the commit, the new config works
#   - the CLI's show vpn / request vpn peer add
#   - full tunnel: the config sends 0.0.0.0/0; no masquerade = a warning
#   - WireGuard off: wg0 gone, the port closed
# Linux only; needs root, nft, conntrack, ping, curl, python3, the kernel's
# WireGuard and wireguard-tools. Binaries from $BIN (./bin).
set -uo pipefail

BIN=${BIN:-./bin}
BIN=$(cd "$BIN" && pwd)
WORK=$(mktemp -d)
SOCK=$WORK/ngfwd.sock
FAILS=0
PIDS=()

CLIENT_CONFS=()
cleanup() {
	rm -f "${CLIENT_CONFS[@]}"
	for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
	wait 2>/dev/null
	./lab/topology.sh down >/dev/null
	if (( FAILS > 0 )); then
		echo "--- ngfwd log ---"; cat "$WORK/ngfwd.log" 2>/dev/null
		echo "--- at the first failure ---"; cat "$WORK/diag.txt" 2>/dev/null
	fi
	rm -rf "$WORK"
}
trap cleanup EXIT

pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS + 1)); (( FAILS == 1 )) && diag >"$WORK/diag.txt" 2>&1; }
# diag: the state behind the first failure (the cleanup has torn it down).
diag() {
	echo "--- commit outputs ---"; cat "$WORK/commit-all.out"
	echo "--- kernel and tools ---"; uname -r; wg --version; command -v wg ip
	echo "--- links in ngfw-fw ---"; ip -n ngfw-fw -d link show | grep -A2 -E "wg0|wireguard"
	echo "--- wg show (ngfw-fw) ---"; ip netns exec ngfw-fw wg show | grep -v "private key"
	echo "--- /etc/wireguard ---"; ls -la /etc/wireguard
	echo "--- GET /v1/netdev ---"; curl -s --unix-socket "$SOCK" http://ngfwd/v1/netdev
	echo "--- show vpn ---"; "$BIN/fwctl" -socket "$SOCK" shell -c "show vpn"
}
check() { local d=$1; shift; if "$@"; then pass "$d"; else fail "$d"; fi; }
fw() { "$BIN/fwctl" -socket "$SOCK" "$@"; }
fwns() { ip netns exec ngfw-fw "$@"; }
inet() { ip netns exec ngfw-inet "$@"; }
api() { curl -s --unix-socket "$SOCK" -X "$1" "http://ngfwd$2" ${3:+-H 'Content-Type: application/json' -d "$3"}; }
commit() { fw load "$1" >/dev/null && fw commit -m "$2" >"$WORK/commit.out" 2>&1 || fail "commit $2: $(tail -1 "$WORK/commit.out")"; { echo "== $2"; cat "$WORK/commit.out"; } >>"$WORK/commit-all.out"; }
waitfor() { # waitfor SECONDS CMD...: until CMD succeeds
	local n=$(($1 * 5)); shift
	for _ in $(seq "$n"); do "$@" && return 0; sleep 0.2; done
	return 1
}
reach() { inet ping -c 1 -W 1 "$1" >/dev/null 2>&1; }
noreach() { ! inet ping -c 2 -W 1 "$1" >/dev/null 2>&1; }
tagged() { api GET /v1/tags | grep -q "\"$1\""; }

command -v wg >/dev/null || { echo "wireguard-tools isn't installed"; exit 1; }
ip link add sjbwgprobe type wireguard 2>/dev/null && ip link del sjbwgprobe || { echo "this kernel has no WireGuard"; exit 1; }

config() { # config FILE ENABLED(on|off) FULL(true|false) MASQ(yes|no)
	cat >"$WORK/$1.yaml" <<EOF
system:
  hostname: fw-vpn
zones:
  - name: users
  - name: internet
  - name: vpn
interfaces:
  - name: veth-users
    zone: users
    address: 10.10.1.1/24
  - name: veth-inet
    zone: internet
    address: 203.0.113.1/24
EOF
	[[ $2 == on ]] && cat >>"$WORK/$1.yaml" <<'EOF'
  - name: wg0
    zone: vpn
    address: 10.99.0.1/24
EOF
	cat >>"$WORK/$1.yaml" <<EOF
addresses:
  - name: users-net
    cidr: 10.10.1.0/24
  - name: srv-alice
    cidr: 10.10.1.10
  - name: srv-bob
    cidr: 10.10.1.11
address_groups:
  - name: vpn-alice
    tag: vpn-user.alice
  - name: vpn-bob
    tag: vpn-user.bob
EOF
	[[ $4 == yes ]] && cat >>"$WORK/$1.yaml" <<'EOF'
nat:
  - name: vpn-out
    type: masquerade
    from: [vpn]
    to: [internet]
EOF
	if [[ $2 == on ]]; then
		cat >>"$WORK/$1.yaml" <<EOF
wireguard:
  enabled: "on"
  listen_interface: veth-inet
  endpoint: 203.0.113.1
  networks: [users-net]
  full_tunnel: $3
EOF
		[[ -s $WORK/peers.yaml ]] && cat "$WORK/peers.yaml" >>"$WORK/$1.yaml"
	fi
	cat >>"$WORK/$1.yaml" <<'EOF'
rules:
  - name: alice-server
    from: [vpn]
    to: [users]
    source: [vpn-alice]
    destination: [srv-alice]
    action: allow
  - name: bob-server
    from: [vpn]
    to: [users]
    source: [vpn-bob]
    destination: [srv-bob]
    action: allow
EOF
	echo "$WORK/$1.yaml"
}
# peers.yaml: the candidate's wireguard_peers, so later loads keep them.
keep_peers() { fw show candidate 2>/dev/null | awk '/^wireguard_peers:/ {p=1; print; next} p && /^[a-z_]+:/ {p=0} p' >"$WORK/peers.yaml"; }

# client NAME CONFIG-FILE: the device in ngfw-inet as interface NAME. Its
# config goes in /etc/wireguard (removed at exit): an AppArmor profile for
# wg (Ubuntu's, on CI runners) lets it open files only there.
client() {
	inet ip link del "$1" 2>/dev/null
	inet ip link add "$1" type wireguard
	mkdir -p -m 0700 /etc/wireguard
	CLIENT_CONFS+=("/etc/wireguard/sjb-gate-$1.conf")
	python3 - "$2" >"/etc/wireguard/sjb-gate-$1.conf" <<'EOF'
import sys
for l in open(sys.argv[1]):
    if l.split("=")[0].strip() not in ("Address", "DNS"):
        sys.stdout.write(l)
EOF
	inet wg setconf "$1" "/etc/wireguard/sjb-gate-$1.conf" || return 1
	inet ip addr add "$(awk -F' = ' '/^Address/ {print $2}' "$2")" dev "$1"
	inet ip link set "$1" up
	inet ip route replace 10.10.1.0/24 dev "$1"
	inet ip route replace 10.99.0.1/32 dev "$1"
}
# add_peer JSON OUT: POST /v1/vpn/peers, the config into OUT.
add_peer() {
	api POST /v1/vpn/peers "$1" >"$WORK/peer.json"
	python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["config"], end="")' "$WORK/peer.json" >"$2" 2>/dev/null
}

# --- run ----------------------------------------------------------------------
./lab/topology.sh up >/dev/null
ip -n ngfw-users addr add 10.10.1.11/24 dev eth0

fwns "$BIN/ngfwd" -state "$WORK/state" -socket "$SOCK" -users "$WORK/users.json" -roles "$WORK/roles.json" -web-users "$WORK/web-users" -unix-accounts=false -ips-dir "" -snmpd "" -lldpd "" -wireguard-dir "$WORK/wireguard" >>"$WORK/ngfwd.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 50); do fw status >/dev/null 2>&1 && break; sleep 0.1; done
for u in alice bob; do api POST /v1/users "{\"name\":\"$u\",\"role\":\"read-only\",\"password\":\"a-long-password-1\"}" >/dev/null; done

# 1. The tunnel, no devices yet.
commit "$(config on on false no)" "vpn on"
check "tunnel: wg0 up with 10.99.0.1/24" waitfor 5 bash -c 'ip -n ngfw-fw -4 addr show dev wg0 | grep -q 10.99.0.1/24'
check "tunnel: listening on 51820" bash -c '[[ $(ip netns exec ngfw-fw wg show wg0 listen-port) == 51820 ]]'
check "tunnel: server key 0600" bash -c "[[ \$(stat -c %a $WORK/wireguard/wg0.key) == 600 ]]"
check "tunnel: the input chain opens udp 51820 on veth-inet" bash -c 'ip netns exec ngfw-fw nft list chain inet ngfw input | grep -q "iifname \"veth-inet\" udp dport 51820 accept comment \"wireguard:wg0\""'

# 2. Alice's laptop.
add_peer '{"name":"alice-laptop","user":"alice"}' "$WORK/alice.conf"
check "add: a config with a private key and AllowedIPs" bash -c "grep -q '^PrivateKey = ' $WORK/alice.conf && grep -q '^AllowedIPs = 10.10.1.0/24, 10.99.0.1/32' $WORK/alice.conf && grep -q '^Endpoint = 203.0.113.1:51820' $WORK/alice.conf"
check "add: the private key is kept nowhere" bash -c "! grep -rqF \"\$(awk -F' = ' '/^PrivateKey/ {print \$2}' $WORK/alice.conf)\" $WORK/state $WORK/wireguard /etc/wireguard 2>/dev/null"
fw commit -m "alice's laptop" >>"$WORK/commit-all.out" 2>&1 || fail "commit alice's laptop"
keep_peers
client wgc "$WORK/alice.conf" || fail "connect: the device's config won't load"
check "connect: the device pings the tunnel address through wg0" waitfor 10 reach 10.99.0.1
check "connect: show vpn peers says connected" waitfor 15 bash -c "$BIN/fwctl -socket $SOCK shell -c 'show vpn peers' | grep -E '^alice-laptop ' | grep -q connected"
check "tags: 10.99.0.2 carries vpn and vpn-user.alice" waitfor 15 bash -c "$(declare -f api tagged); SOCK=$SOCK; tagged vpn-user.alice && tagged vpn"
check "rules: alice reaches her server" waitfor 5 reach 10.10.1.10
check "rules: alice doesn't reach bob's server" noreach 10.10.1.11

# 3. Disable alice, then enable her again.
api PATCH /v1/users/alice '{"disabled":true}' >/dev/null
check "disabled: her device leaves the tunnel" waitfor 15 bash -c '[[ -z $(ip netns exec ngfw-fw wg show wg0 peers) ]]'
check "disabled: show vpn peers says left out" bash -c "$BIN/fwctl -socket $SOCK shell -c 'show vpn peers' | grep -E '^alice-laptop ' | grep -q 'left-out'"
check "disabled: her tags are gone" waitfor 15 bash -c "$(declare -f api tagged); SOCK=$SOCK; ! tagged vpn-user.alice"
check "disabled: her server is out of reach" noreach 10.10.1.10
api PATCH /v1/users/alice '{"disabled":false}' >/dev/null
check "enabled: her device is back" waitfor 15 bash -c '[[ -n $(ip netns exec ngfw-fw wg show wg0 peers) ]]'
check "enabled: she reaches her server again" waitfor 25 reach 10.10.1.10

# 4. Rekey.
add_peer '{"name":"alice-laptop","rekey":true}' "$WORK/alice2.conf"
check "rekey: a new private key" bash -c "! cmp -s <(grep PrivateKey $WORK/alice.conf) <(grep PrivateKey $WORK/alice2.conf)"
fw commit -m "alice rekeyed" >/dev/null 2>&1 || fail "commit rekey"
keep_peers
check "rekey: the old config no longer gets through" bash -c "$(declare -f inet noreach); sleep 1; noreach 10.10.1.10"
client wgc "$WORK/alice2.conf" || fail "rekey: the new config won't load"
check "rekey: the new config works" waitfor 25 reach 10.10.1.10

# 5. The CLI.
check "cli: show vpn" bash -c "$BIN/fwctl -socket $SOCK shell -c 'show vpn' | grep -q 'veth-inet udp 51820'"
"$BIN/fwctl" -socket "$SOCK" shell -c "request vpn peer add bob-phone user bob" >"$WORK/bob.out" 2>&1
check "cli: request vpn peer add prints the config" bash -c "grep -q '^\[Interface\]' $WORK/bob.out && grep -q '^Address = 10.99.0.3/32' $WORK/bob.out"
check "cli: refuses an unknown user" bash -c "! $BIN/fwctl -socket $SOCK shell -c 'request vpn peer add x user nobody' >/dev/null 2>&1"
fw commit -m "bob's phone" >/dev/null 2>&1 || fail "commit bob's phone"
keep_peers

# 6. Full tunnel.
commit "$(config full on true no)" "full tunnel, no masquerade"
check "full: the commit warns about masquerade" grep -qi "masquerade" "$WORK/commit.out"
add_peer '{"name":"alice-laptop","rekey":true}' "$WORK/alice3.conf"
check "full: the config sends everything" grep -q '^AllowedIPs = 0.0.0.0/0' "$WORK/alice3.conf"
api POST /v1/config/revert >/dev/null
commit "$(config fullnat on true yes)" "full tunnel with masquerade"
check "full: no warning with a masquerade entry" bash -c "! grep -qi 'wireguard.*masquerade\|masquerade.*vpn' $WORK/commit.out"

# 7. Off.
rm -f "$WORK/peers.yaml"
commit "$(config off off false no)" "vpn off"
check "off: wg0 gone" waitfor 5 bash -c '! ip -n ngfw-fw link show wg0 >/dev/null 2>&1'
check "off: the port closed" bash -c '! ip netns exec ngfw-fw nft list chain inet ngfw input | grep -q "wireguard:wg0"'
check "off: show vpn says off" bash -c "$BIN/fwctl -socket $SOCK shell -c 'show vpn' | grep -qi off"

echo
if (( FAILS > 0 )); then echo "WIREGUARD GATE: $FAILS check(s) failed"; exit 1; fi
echo "WIREGUARD GATE: all checks passed"
