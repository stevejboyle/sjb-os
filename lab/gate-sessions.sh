#!/usr/bin/env bash
# Sessions gate: established connections across policy commits. A commit
# that changes the policy resets conntrack, so every existing connection is
# re-evaluated against the new rules on its next packet: it can't keep a
# verdict, or a ct mark (rule position, IPS tag), from the old policy.
# Covers rule insertion, reordering, deletion, an IPS-profile change, a
# manual rollback and an automatic rollback, and (7) that a rechecked deny
# stops both directions of a connection whose server keeps sending, and
# (8) that a later commit allowing it lets it carry on.
# Linux only; needs root, nft, conntrack and python3. Binaries from $BIN (./bin).
set -uo pipefail

BIN=${BIN:-./bin}
WORK=$(mktemp -d)
SOCK=$WORK/ngfwd.sock
FAILS=0
PIDS=()

cleanup() {
	for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
	wait 2>/dev/null
	./lab/topology.sh down >/dev/null
	(( FAILS > 0 )) && { echo "--- ngfwd log ---"; cat "$WORK/ngfwd.log" 2>/dev/null; }
	rm -rf "$WORK"
}
trap cleanup EXIT

pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS + 1)); }
fw() { "$BIN/fwctl" -socket "$SOCK" "$@"; }
in_fw() { ip netns exec ngfw-fw "$@"; }

# --- configs ------------------------------------------------------------------
# rules_<name> are rule lists; config NAME writes the full config with them.
head_yaml() {
	cat <<'EOF'
system:
  hostname: fw-lab
zones:
  - name: users
  - name: internet
interfaces:
  - name: veth-users
    zone: users
    address: 10.10.1.1/24
  - name: veth-inet
    zone: internet
    address: 203.0.113.1/24
addresses:
  - name: users-net
    cidr: 10.10.1.0/24
services:
  - name: web
    protocol: tcp
    ports: "80"
  - name: alt
    protocol: tcp
    ports: "8080"
  - name: extra
    protocol: tcp
    ports: "9090"
EOF
}
rule() { # rule NAME SERVICE ACTION [ips_profile]
	printf '  - name: %s\n    from: [users]\n    to: [internet]\n    service: [%s]\n    action: %s\n' "$1" "$2" "$3"
	[[ -n ${4:-} ]] && printf '    ips_profile: %s\n' "$4"
	return 0
}
config() { # config FILE RULE-SPEC... (each spec "name service action [profile]")
	local f=$WORK/$1.yaml; shift
	{ head_yaml; echo "rules:"; for spec in "$@"; do rule $spec; done; } >"$f"
	echo "$f"
}
commit() { # commit FILE MESSAGE [-confirm D]
	local f=$1 m=$2; shift 2
	fw load "$f" >/dev/null && fw commit -m "$m" "$@" >/dev/null || fail "commit $m"
}

# --- sessions -----------------------------------------------------------------
# A session is a TCP connection from users to the echo server that sends a
# line every 0.2 s; its file holds the time of the last echo.
cat >"$WORK/echo.py" <<'EOF'
import socketserver, sys
class H(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            d = self.request.recv(64)
            if not d:
                return
            self.request.sendall(d)
class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
S(("203.0.113.10", int(sys.argv[1])), H).serve_forever()
EOF
cat >"$WORK/client.py" <<'EOF'
import os, socket, sys, time
def stamp(out):  # atomic: a reader never sees a half-written file
    open(out + ".tmp", "w").write(str(time.time())); os.replace(out + ".tmp", out)
port, out = int(sys.argv[1]), sys.argv[2]
s = socket.create_connection(("203.0.113.10", port), timeout=3)
s.settimeout(0.5)
while True:
    try:
        s.sendall(b"x\n")
        if s.recv(64):
            stamp(out)
    except (socket.timeout, BlockingIOError):
        pass
    except OSError:
        sys.exit(0)  # reset or closed: the session is over
    time.sleep(0.2)
EOF

session() { # session NAME PORT: start a session; NAME's file tracks it
	rm -f "$WORK/s-$1"
	ip netns exec ngfw-users python3 "$WORK/client.py" "$2" "$WORK/s-$1" >/dev/null 2>&1 &
	PIDS+=($!)
	sleep 1.5
}
alive() { # alive NAME: an echo came back in the last 1.2 s (waits 2 s first)
	sleep 2
	[[ -f $WORK/s-$1 ]] && python3 -c "import sys,time; sys.exit(0 if time.time()-float(open('$WORK/s-$1').read()) < 1.2 else 1)"
}
expect() { # expect alive|dead DESCRIPTION NAME
	if alive "$3"; then got=alive; else got=dead; fi
	[[ $got == "$1" ]] && pass "$2 ($got)" || fail "$2 (want $1, got $got)"
}
rulebits() { # rulebits PORT: rule position bits (mark >> 16) of the live session's ct entry
	# Sessions denied earlier stay listed until they time out; they carry
	# the denied bit (0x4000), so skip them.
	local m
	for m in $(in_fw conntrack -L -p tcp --dport "$1" 2>/dev/null | grep -o 'mark=[0-9]*' | cut -d= -f2); do
		(( (m & 0x4000) == 0 )) && { echo $(( m >> 16 )); return; }
	done
	echo 0
}

# --- run ----------------------------------------------------------------------
./lab/topology.sh up >/dev/null
in_fw sysctl -qw net.netfilter.nf_conntrack_tcp_loose=1
for port in 80 8080 9090; do
	ip netns exec ngfw-inet python3 "$WORK/echo.py" "$port" >/dev/null 2>&1 &
	PIDS+=($!)
done
# -ips-dir "": no IPS engine here. Rules with a profile still queue to it,
# with bypass, so traffic flows and the ct mark shows the IPS tag.
ip netns exec ngfw-fw "$BIN/ngfwd" -state "$WORK/state" -socket "$SOCK" -users "$WORK/users.json" -roles "$WORK/roles.json" -web-users "$WORK/web-users" -unix-accounts=false -ips-dir "" >>"$WORK/ngfwd.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 50); do fw status >/dev/null 2>&1 && break; sleep 0.1; done

BASE=$(config base "allow-web web allow" "allow-alt alt allow")
commit "$BASE" base
session web1 80
session alt1 8080
expect alive "base: web session" web1
expect alive "base: alt session" alt1

# 1. Insertion: a deny above the allow cuts the established web session;
# the alt session (its rule moved down a place) carries on.
INSERT=$(config insert "deny-web web deny" "allow-web web allow" "allow-alt alt allow")
commit "$INSERT" "insert deny-web above allow-web"
expect dead "insertion: established web session re-evaluated and denied" web1
expect alive "insertion: alt session still allowed by its moved rule" alt1

# 2. Manual rollback to base: allowed again; and a session the base policy
# doesn't allow, set up under a newer revision, is cut by the rollback.
EXTRA=$(config extra "allow-web web allow" "allow-alt alt allow" "allow-extra extra allow")
commit "$EXTRA" "allow extra"
session extra1 9090
expect alive "extra allowed: session on 9090" extra1
fw rollback 1 >/dev/null || fail "rollback 1"
expect dead "manual rollback to base: 9090 session re-evaluated and denied" extra1
session web2 80
expect alive "manual rollback to base: new web session" web2

# 3. Reorder: deny-alt below allow-alt lets alt through; moved above, it cuts it.
BELOW=$(config below "allow-web web allow" "allow-alt alt allow" "deny-alt alt deny")
commit "$BELOW" "deny-alt below allow-alt"
session alt2 8080
expect alive "deny-alt below allow-alt: alt session" alt2
ABOVE=$(config above "allow-web web allow" "deny-alt alt deny" "allow-alt alt allow")
commit "$ABOVE" "move deny-alt above allow-alt"
expect dead "reorder: established alt session re-evaluated and denied" alt2

# 4. Deletion: removing the allow rule cuts its sessions.
commit "$BASE" base
session alt3 8080
expect alive "base again: alt session" alt3
NOALT=$(config noalt "allow-web web allow")
commit "$NOALT" "delete allow-alt"
expect dead "deletion: established alt session re-evaluated and denied" alt3

# 5. IPS-profile change: the established session picks up the rule's tag,
# so the IPS would inspect it from its next packet (no stale, untagged mark).
commit "$BASE" base
session alt4 8080
expect alive "base: alt session, no IPS" alt4
[[ $(rulebits 8080) == 0 ]] && pass "no IPS profile: the session carries no rule tag" || fail "untagged expected, rule bits $(rulebits 8080)"
IPS=$(config ips "allow-web web allow" "allow-alt alt allow default")
commit "$IPS" "allow-alt gets ips_profile default"
expect alive "IPS profile added: alt session still allowed" alt4
[[ $(rulebits 8080) == 2 ]] && pass "IPS profile added: the established session now carries allow-alt's tag (position 2)" ||
	fail "rule bits after the IPS change: $(rulebits 8080), want 2"
IPSMOVED=$(config ipsmoved "deny-none extra deny" "allow-web web allow" "allow-alt alt allow default")
commit "$IPSMOVED" "rule inserted above: allow-alt moves to position 3"
expect alive "rule inserted above: alt session still allowed" alt4
[[ $(rulebits 8080) == 3 ]] && pass "rule moved: the established session's tag follows it (position 3)" ||
	fail "rule bits after the move: $(rulebits 8080), want 3"

# 6. Automatic rollback: a session allowed only by the unconfirmed revision
# is cut when it rolls back.
commit "$BASE" base
commit "$EXTRA" "allow extra, unconfirmed" -confirm 7s
session extra2 9090
expect alive "unconfirmed revision: 9090 session" extra2
sleep 4 # past the 7 s deadline
expect dead "automatic rollback: 9090 session re-evaluated and denied" extra2
session web3 80
expect alive "after automatic rollback: new web session" web3

# A commit that changes nothing in the policy leaves sessions alone.
session alt5 8080
commit "$BASE" "same policy again"
expect alive "unchanged policy: alt session untouched" alt5

# 7. A rechecked deny stops both directions (0.9.20-r02). The servers here
# push on their own (UDP every 0.1 s, TCP a line every 0.1 s) whatever the
# client sends, and the client sends only when poked, so the two phases show:
# until the client's next packet the server's packets still pass (the
# connection is only marked for a recheck); once that packet is rechecked and
# denied, the server's packets must stop too. Explicit deny, default deny
# after the allow is removed, and a tag quarantine, each for UDP and TCP. The
# policy masquerades users -> internet, and a TCP session the new policy
# still allows keeps its NAT entry and keeps flowing.
cat >"$WORK/push.py" <<'EOF'
import socket, sys, threading, time
host = "203.0.113.10"
def udp(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((host, port))
    seen = set()
    def push(addr):
        while True:
            try: s.sendto(b"p", addr)
            except OSError: pass
            time.sleep(0.1)
    while True:
        _, addr = s.recvfrom(64)
        if addr not in seen:
            seen.add(addr)
            threading.Thread(target=push, args=(addr,), daemon=True).start()
def tcp(port):
    l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    l.bind((host, port)); l.listen(16)
    def serve(c):
        threading.Thread(target=lambda: [c.recv(64) for _ in iter(int, 1)], daemon=True).start()
        while True:
            try: c.sendall(b"p\n")
            except OSError: return
            time.sleep(0.1)
    while True:
        c, _ = l.accept()
        threading.Thread(target=serve, args=(c,), daemon=True).start()
for spec in sys.argv[1:]:
    proto, port = spec.split(":")
    threading.Thread(target=udp if proto == "udp" else tcp, args=(int(port),), daemon=True).start()
while True: time.sleep(60)
EOF
cat >"$WORK/pull.py" <<'EOF'
# pull.py udp|tcp PORT OUT POKE: OUT holds the time the server's last packet
# arrived; the client sends only its first packet and one per POKE file.
import os, socket, sys, time
def stamp(out):  # atomic: a reader never sees a half-written file
    open(out + ".tmp", "w").write(str(time.time())); os.replace(out + ".tmp", out)
proto, port, out, poke = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
if proto == "udp":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("203.0.113.10", port))
else:
    s = socket.create_connection(("203.0.113.10", port), timeout=3)
s.settimeout(0.05)
s.send(b"hello")
open(out + ".port.tmp", "w").write(str(s.getsockname()[1])); os.replace(out + ".port.tmp", out + ".port")
while True:
    try:
        if s.recv(4096):
            stamp(out)
    except (socket.timeout, BlockingIOError, ConnectionRefusedError):
        pass
    except OSError:
        sys.exit(0)
    if os.path.exists(poke):
        os.remove(poke)
        try: s.send(b"again")
        except OSError: pass
EOF
ip netns exec ngfw-inet python3 "$WORK/push.py" udp:7000 tcp:7001 tcp:7002 >/dev/null 2>&1 &
PIDS+=($!)
if [[ -n ${APPIDD:-} ]]; then
	ip netns exec ngfw-fw "$APPIDD" >>"$WORK/appidd.log" 2>&1 &
	PIDS+=($!)
fi
sleep 0.5
push_cfg() { # push_cfg NAME [deny|nodeny|quarantine] [push|nopush]: rules users -> internet
	local f=$WORK/$1.yaml
	{
		head_yaml
		cat <<'EOF'
  - name: push-udp
    protocol: udp
    ports: "7000"
  - name: push-tcp
    protocol: tcp
    ports: "7001"
  - name: keep
    protocol: tcp
    ports: "7002"
address_groups:
  - name: quarantined
    tag: quarantine
nat:
  - name: out
    from: [users]
    to: [internet]
    type: masquerade
rules:
EOF
		# APP_MODE=1: an application rule first, so the rules run in App
		# Identification's mode (appidd, if $APPIDD runs it, settles the apps).
		[[ ${APP_MODE:-} == 1 ]] && printf '  - name: no-p2p\n    from: [users]\n    to: [internet]\n    application: [bittorrent]\n    action: deny\n'
		[[ $2 == deny ]] && printf '  - name: deny-push\n    from: [users]\n    to: [internet]\n    service: [push-udp, push-tcp]\n    action: deny\n'
		[[ $2 == quarantine ]] && printf '  - name: deny-quarantined\n    from: [users]\n    to: [internet]\n    source: [quarantined]\n    action: deny\n'
		[[ ${3:-push} == push ]] && printf '  - name: allow-push\n    from: [users]\n    to: [internet]\n    service: [push-udp, push-tcp]\n    action: allow\n'
		printf '  - name: allow-keep\n    from: [users]\n    to: [internet]\n    service: [keep]\n    action: allow\n'
	} >"$f"
	echo "$f"
}
pull() { # pull NAME udp|tcp PORT
	rm -f "$WORK/s-$1" "$WORK/poke-$1"
	ip netns exec ngfw-users python3 "$WORK/pull.py" "$2" "$3" "$WORK/s-$1" "$WORK/poke-$1" >/dev/null 2>&1 &
	PIDS+=($!)
	sleep 1.5
}
poke() { for n in "$@"; do touch "$WORK/poke-$n"; done; sleep 0.5; }
fresh() { # fresh NAME: the server's last packet arrived in the last 1 s (waits 1.5 s first)
	sleep 1.5
	[[ -f $WORK/s-$1 ]] && python3 -c "import sys,time; sys.exit(0 if time.time()-float(open('$WORK/s-$1').read()) < 1.0 else 1)"
}
flow() { # flow flowing|stopped DESCRIPTION NAME
	if fresh "$3"; then got=flowing; else got=stopped; fi
	[[ $got == "$1" ]] && pass "$2 ($got)" || fail "$2 (want $1, got $got)"
}
denied() { # denied udp|tcp PORT NAME: the session's ct entry carries the denied bit
	local m
	m=$(in_fw conntrack -L -p "$1" --dport "$2" --sport "$(cat "$WORK/s-$3.port")" 2>/dev/null | grep -o 'mark=[0-9]*' | head -1 | cut -d= -f2)
	[[ -n $m ]] && (( (m & 0x4000) != 0 ))
}
natentry() { # natentry: the keep session's conntrack entry (client port, NAT reply address)
	in_fw conntrack -L -p tcp --dport 7002 2>/dev/null | grep ESTABLISHED | head -1 |
		sed -E 's/.*sport=([0-9]+) dport=7002 src=203.0.113.10 dst=([0-9.]+).*/\1 \2/'
}

ALLOW7=$(push_cfg allow7 none)
commit "$ALLOW7" "push: allow"
pull keep tcp 7002
flow flowing "NAT: keep session (masqueraded)" keep
NAT0=$(natentry)
[[ $NAT0 == *" 203.0.113.1" ]] && pass "NAT: keep session masqueraded to 203.0.113.1 ($NAT0)" || fail "keep session not masqueraded: '$NAT0'"

if [[ ${APP_MODE:-} == 1 ]]; then
	fwd=$(in_fw nft list chain inet ngfw forward)
	[[ $fwd == *"jump allowed"* ]] &&
		pass "app mode: the ruleset uses App Identification's policy" || fail "app mode: not in the ruleset"
	if [[ -n ${APPIDD:-} ]]; then
		poke keep
		m=$(in_fw conntrack -L -p tcp --dport 7002 2>/dev/null | grep ESTABLISHED | grep -o 'mark=[0-9]*' | head -1 | cut -d= -f2)
		(( (${m:-0} & 0x3000) == 0x3000 )) && pass "app mode: appidd settled the keep session (done + final, mark $m)" ||
			fail "app mode: keep session not settled by appidd (mark ${m:-none})"
	fi
fi

phase() { # phase LABEL CONFIG [setup-cmd]: run one deny case for UDP and TCP
	local label=$1 cfg=$2; shift 2
	commit "$ALLOW7" "push: allow"
	pull "u-$label" udp 7000
	pull "t-$label" tcp 7001
	flow flowing "$label: UDP push stream before the change" "u-$label"
	flow flowing "$label: TCP push stream before the change" "t-$label"
	if [[ -n $cfg ]]; then commit "$cfg" "push: $label"; fi
	if (( $# > 0 )); then "$@" >/dev/null || fail "$label: $*"; fi
	# UDP: the client sends nothing until poked, so this is the phase before
	# its next packet: only marked for a recheck, the server's packets pass.
	flow flowing "$label: UDP, before the client's next packet: server packets still pass" "u-$label"
	denied udp 7000 "u-$label" && fail "$label: UDP marked denied before any client packet" ||
		pass "$label: UDP, before the client's next packet: not marked denied"
	poke "u-$label"
	flow stopped "$label: UDP, after the client's packet is rechecked and denied: the server stream stops" "u-$label"
	denied udp 7000 "u-$label" && pass "$label: UDP session marked denied (dropped both ways)" ||
		fail "$label: UDP session not marked denied"
	# TCP has no such phase: the client's ACK of the server's next segment is
	# its next packet, so the recheck (and deny) follows at once.
	flow stopped "$label: TCP, after the client's ACK is rechecked and denied: the server stream stops" "t-$label"
	denied tcp 7001 "t-$label" && pass "$label: TCP session marked denied (dropped both ways)" ||
		fail "$label: TCP session not marked denied"
}

phase explicit-deny "$(push_cfg deny7 deny)"
phase default-deny "$(push_cfg nopush7 none nopush)"
poke keep
flow flowing "NAT: keep session, still allowed, flows through both policy changes" keep
NAT1=$(natentry)
[[ -n $NAT0 && $NAT1 == "$NAT0" ]] && pass "NAT: keep session's conntrack entry and translation unchanged ($NAT1)" ||
	fail "NAT entry changed: '$NAT0' -> '$NAT1'"
phase quarantine "$(push_cfg quar7 quarantine)" fw tags register 10.10.1.10 quarantine -ttl 300s
fw tags unregister 10.10.1.10 quarantine >/dev/null

# 8. A rule's denial is checked again at the next recheck (0.9.20-r03), on
# one fixed-port UDP flow (think IPsec NAT-T or WireGuard: the same ports,
# no pause). A commit that keeps denying it: the server's packets stay
# dropped while the recheck is pending, and after the client's packet too.
# A commit that allows it again: the client's next packet passes the rules
# and the flow carries on.
commit "$ALLOW7" "push: allow"
pull fixed udp 7000
flow flowing "re-allow: fixed-port UDP flow before the deny" fixed
commit "$(push_cfg deny7 deny)" "push: deny"
poke fixed
flow stopped "re-allow: denied (client's packet rechecked)" fixed
commit "$(push_cfg deny8 deny nopush)" "push: still denied, another policy change"
flow stopped "re-allow: deny kept by a new commit, recheck pending: server packets still dropped" fixed
poke fixed
flow stopped "re-allow: deny kept by a new commit, after the client's packet: still dropped" fixed
denied udp 7000 fixed && pass "re-allow: still marked denied" || fail "re-allow: denied mark lost"
commit "$ALLOW7" "push: allow again"
flow stopped "re-allow: allowed again, before the client's next packet: server packets still dropped" fixed
poke fixed
flow flowing "re-allow: allowed again, after the client's packet: the same flow carries on" fixed
denied udp 7000 fixed && fail "re-allow: still marked denied after the allow" || pass "re-allow: denied mark cleared by the allow"

echo
if (( FAILS > 0 )); then echo "SESSIONS GATE: $FAILS check(s) failed"; exit 1; fi
echo "SESSIONS GATE: all checks passed"
