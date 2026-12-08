#!/usr/bin/env bash
# Bond and LLDP gate. The firewall namespace gets two extra NICs, nic3 and
# nic4 (veths), cabled to a "servers" namespace that bonds its ends too.
#   - a spare nicN stays down; the ruleset drops input on nic*
#   - bond lag1 (active-backup, primary nic3) carries traffic both ways
#   - the active member's link fails: traffic moves to nic4, show
#     interfaces and the metrics say so; the link back: primary again
#   - primary removed: the kernel's preference cleared, nothing else changed;
#     after a failover the old primary's link back doesn't take over
#   - LLDP: the servers' lldpd shows up in show lldp neighbors (on the bond
#     members), and hears the firewall's hostname and SJB-OS description
#   - rx-only: the firewall stops sending
#   - an extra NIC on its own: zone, address, traffic; down again when unused
#   - LLDP off: lldpd stopped, its file gone
#   - bond removed: lag1 gone, members down and free
# Linux only; needs root, nft, conntrack, ping and lldpd. There's no systemd
# here, so a stand-in systemctl starts lldpd the way the unit drop-in does.
# Binaries from $BIN (./bin).
set -uo pipefail

BIN=${BIN:-./bin}
BIN=$(cd "$BIN" && pwd)
WORK=$(mktemp -d)
SOCK=$WORK/ngfwd.sock
FAILS=0
PIDS=()
SRV=ngfw-srv

cleanup() {
	for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
	[[ -s /run/lldpd.pid ]] && kill "$(cat /run/lldpd.pid)" 2>/dev/null
	rm -f "$CONF"
	[[ -s /tmp/sjb-gate-peer.pid ]] && kill "$(cat "/tmp/sjb-gate-peer.pid")" 2>/dev/null
	wait 2>/dev/null
	ip netns del "$SRV" 2>/dev/null
	./lab/topology.sh down >/dev/null
	(( FAILS > 0 )) && { echo "--- lldpd ---"; cat "$WORK/lldpd.log" 2>/dev/null; echo "--- peer lldpd ---"; cat "$WORK/peer.log" 2>/dev/null; echo "--- ngfwd log ---"; cat "$WORK/ngfwd.log" 2>/dev/null; echo "--- systemctl stand-in ---"; cat "$WORK/systemctl.log" 2>/dev/null; }
	rm -rf "$WORK"
}
trap cleanup EXIT

pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS + 1)); }
check() { local d=$1; shift; if "$@"; then pass "$d"; else fail "$d"; fi; }
fw() { "$BIN/fwctl" -socket "$SOCK" "$@"; }
fwns() { ip netns exec ngfw-fw "$@"; }
srv() { ip netns exec "$SRV" "$@"; }
reach() { srv ping -c 1 -W 1 "$@" >/dev/null 2>&1; }
commit() { fw load "$1" >/dev/null && fw commit -m "$2" >/dev/null 2>&1 || fail "commit $2: $(fw commit -m "$2" 2>&1 | tail -1)"; }
waitfor() { # waitfor SECONDS CMD...: until CMD succeeds
	local n=$(($1 * 5)); shift
	for _ in $(seq "$n"); do "$@" && return 0; sleep 0.2; done
	return 1
}

command -v lldpd >/dev/null || { echo "lldpd isn't installed"; exit 1; }

# The stand-in for systemctl (is-active, restart, stop, reset-failed on
# lldpd.service), with the drop-in's condition and command line. lldpd runs
# where ngfwd runs: in ngfw-fw.
# ngfwd writes lldp.ConfPath itself (a throwaway container: nothing else uses it).
CONF=/etc/lldpd.d/sjb-os.conf
cat >"$WORK/systemctl" <<EOF
#!/usr/bin/env bash
echo "systemctl \$*" >>"$WORK/systemctl.log"
q=; [[ \$1 == is-active ]] && { [[ \$2 == --quiet ]] && shift; }
unit=\$2
[[ \$unit == lldpd.service ]] || exit 0
# lldpd renames its processes, so go by its pid file (the default one).
running() { [[ -s /run/lldpd.pid ]] && kill -0 "\$(cat /run/lldpd.pid)" 2>/dev/null; }
killit() { running && kill "\$(cat /run/lldpd.pid)"; }
case \$1 in
is-active) running ;;
reset-failed) exit 0 ;;
stop) killit; for _ in \$(seq 50); do running || exit 0; sleep 0.1; done; exit 1 ;;
restart)
	killit; for _ in \$(seq 50); do running || break; sleep 0.1; done
	[[ -e $CONF ]] || exit 0 # ConditionPathExists
	/usr/sbin/lldpd -x -k -i -O $CONF >>"$WORK/lldpd.log" 2>&1
	for _ in \$(seq 50); do [[ -S /run/lldpd.socket ]] && running && exit 0; sleep 0.1; done; exit 1 ;;
esac
EOF
chmod +x "$WORK/systemctl"

config() { # config FILE BOND(yes|noprimary|no) LLDP(on|rx-only|off)
	{
		cat <<'EOF'
system:
  hostname: fw-bond
zones:
  - name: users
  - name: internet
  - name: servers
interfaces:
  - name: veth-users
    zone: users
    address: 10.10.1.1/24
  - name: veth-inet
    zone: internet
    address: 203.0.113.1/24
EOF
		if [[ $2 == yes || $2 == noprimary ]]; then
			cat <<'EOF'
  - name: lag1
    zone: servers
    address: 10.30.0.1/24
bonds:
  - name: lag1
    members: [nic3, nic4]
EOF
			[[ $2 == yes ]] && echo "    primary: nic3"
		fi
		case $3 in
		on) printf 'lldp:\n  enabled: "on"\n' ;;
		rx-only) printf 'lldp:\n  enabled: "on"\n  mode: rx-only\n' ;;
		esac
		cat <<'EOF'
rules:
  - name: everything
    action: allow
EOF
	} >"$WORK/$1.yaml"
	echo "$WORK/$1.yaml"
}

# --- run ----------------------------------------------------------------------
./lab/topology.sh up >/dev/null
ip netns add "$SRV"
srv ip link set lo up
for i in 3 4; do
	ip link add "nic$i" netns ngfw-fw type veth peer name "s$i" netns "$SRV"
done
# A spare extra NIC with nothing configured on it.
ip link add nic5 netns ngfw-fw type veth peer name s5 netns "$SRV"
fwns ip link set nic5 up
srv ip link add sb0 type bond mode active-backup miimon 100 fail_over_mac active primary s3
for i in 3 4; do srv ip link set "s$i" master sb0; srv ip link set "s$i" up; done
srv ip link set sb0 up
srv ip addr add 10.30.0.10/24 dev sb0
srv ip route add default via 10.30.0.1

rm -f "$CONF"
fwns env PATH="$WORK:$PATH" "$BIN/ngfwd" -state "$WORK/state" -socket "$SOCK" -users "$WORK/users.json" -roles "$WORK/roles.json" -web-users "$WORK/web-users" -unix-accounts=false -ips-dir "" -snmpd "" >>"$WORK/ngfwd.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 50); do fw status >/dev/null 2>&1 && break; sleep 0.1; done

# 1. A bond, LLDP on.
commit "$(config bond yes on)" "bond and LLDP"
check "bond: lag1 created, active-backup, members nic3 and nic4" waitfor 5 bash -c 'fwns() { ip netns exec ngfw-fw "$@"; }; [[ $(fwns cat /sys/class/net/lag1/bonding/mode) == "active-backup 1" && $(fwns cat /sys/class/net/lag1/bonding/slaves) == "nic3 nic4" ]]'
check "bond: fail_over_mac active" bash -c '[[ $(ip netns exec ngfw-fw cat /sys/class/net/lag1/bonding/fail_over_mac) == "active 1" ]]'
check "bond: address 10.30.0.1 on lag1" bash -c 'ip -n ngfw-fw -4 addr show dev lag1 | grep -q 10.30.0.1/24'
check "spare: nic5 kept down" waitfor 5 bash -c '! ip -n ngfw-fw -o link show nic5 | grep -qE "[<,]UP[,>]"'
check "spare: the ruleset drops input on nic*" bash -c 'ip netns exec ngfw-fw nft list chain inet ngfw input | grep -q "iifname \"nic\*\" counter .*drop"'
check "bond: the server pings the firewall through lag1" waitfor 5 reach 10.30.0.1
check "bond: the server reaches the internet through lag1" reach 203.0.113.10
check "bond: nic3 (primary) is active" bash -c '[[ $(ip netns exec ngfw-fw cat /sys/class/net/lag1/bonding/active_slave) == nic3 ]]'
check "bond: show interfaces shows nic3 active, nic4 backup" bash -c "$BIN/fwctl -socket $SOCK shell -c \"show interfaces\" 2>/dev/null | grep -q 'nic3 .*member of lag1, active, up' && $BIN/fwctl -socket $SOCK shell -c \"show interfaces\" 2>/dev/null | grep -q 'nic4 .*member of lag1, backup, up'"

# 2. Failover: the active member's link goes.
srv ip link set s3 down
check "failover: nic4 takes over" waitfor 5 bash -c '[[ $(ip netns exec ngfw-fw cat /sys/class/net/lag1/bonding/active_slave) == nic4 ]]'
check "failover: lag1 now has nic4's MAC" bash -c '[[ $(ip netns exec ngfw-fw cat /sys/class/net/lag1/address) == $(ip netns exec ngfw-fw cat /sys/class/net/nic4/address) ]]'
check "failover: the server still reaches the firewall and the internet" bash -c "$(declare -f reach srv); SRV=$SRV; for _ in 1 2 3 4 5; do reach 10.30.0.1 && reach 203.0.113.10 && exit 0; sleep 1; done; exit 1"
check "failover: show interfaces shows nic3 down, nic4 active" bash -c "$BIN/fwctl -socket $SOCK shell -c \"show interfaces\" 2>/dev/null | grep -q 'nic3 .*backup, down  *1' && $BIN/fwctl -socket $SOCK shell -c \"show interfaces\" 2>/dev/null | grep -q 'nic4 .*active, up'"
sleep 5.5 # the metrics collection is shared for 5 s
metrics=$(fw shell -c "show metrics bond" 2>&1)
check "failover: metrics show nic3 down, nic4 active, one failover" bash -c "grep -q 'sjbos_bond_member_up{bond=\"lag1\",member=\"nic3\"} 0' <<<'$metrics' && grep -q 'sjbos_bond_member_active{bond=\"lag1\",member=\"nic4\"} 1' <<<'$metrics' && grep -q 'sjbos_bond_failovers_total{bond=\"lag1\"} 1' <<<'$metrics'"
srv ip link set s3 up
check "link back: nic3 (primary) active again" waitfor 5 bash -c '[[ $(ip netns exec ngfw-fw cat /sys/class/net/lag1/bonding/active_slave) == nic3 ]]'

# 2b. Primary removed from the config (0.9.20-r02): the kernel must drop
# the preference too, with the bond otherwise untouched; then a failover
# isn't undone when the old primary's link comes back.
bondok() { curl -s --unix-socket "$SOCK" http://ngfwd/v1/netdev | python3 -c 'import json,sys; s=[d for d in json.load(sys.stdin) if d["name"]=="lag1"]; sys.exit(0 if s and s[0]["ok"] and not s[0].get("error") else 1)'; }
nprimary() { ip netns exec ngfw-fw cat /sys/class/net/lag1/bonding/primary; }
nactive() { ip netns exec ngfw-fw cat /sys/class/net/lag1/bonding/active_slave; }
mac0=$(ip netns exec ngfw-fw cat /sys/class/net/lag1/address)
commit "$(config noprimary noprimary on)" "bond primary removed"
check "no primary: the kernel's primary is cleared" waitfor 5 bash -c "$(declare -f nprimary); [[ -z \$(nprimary) ]]"
check "no primary: ip -d shows no primary" bash -c '! ip -n ngfw-fw -d link show lag1 | grep -q " primary "'
check "no primary: members and mode unchanged" bash -c '[[ $(ip netns exec ngfw-fw cat /sys/class/net/lag1/bonding/slaves) == "nic3 nic4" && $(ip netns exec ngfw-fw cat /sys/class/net/lag1/bonding/mode) == "active-backup 1" ]]'
check "no primary: nic3 still active, MAC unchanged (no failover)" bash -c "$(declare -f nactive); [[ \$(nactive) == nic3 && \$(ip netns exec ngfw-fw cat /sys/class/net/lag1/address) == $mac0 ]]"
check "no primary: ngfwd reports lag1 OK" bondok
sleep 11 # a 10 s resync of the already-correct bond changes nothing
check "no primary: still cleared and OK after a resync" bash -c "$(declare -f nprimary bondok); SOCK=$SOCK; [[ -z \$(nprimary) ]] && bondok"
# The lab's peer bond prefers s3; a peer with no preference stays on s4
# too after the failover (otherwise it sends on s3, which the firewall's
# bond, rightly on nic4, treats as its backup member).
srv sh -c 'echo > /sys/class/net/sb0/bonding/primary'
srv ip link set s3 down
check "no primary, failover: nic4 takes over" waitfor 5 bash -c "$(declare -f nactive); [[ \$(nactive) == nic4 ]]"
srv ip link set s3 up
sleep 3
check "no primary, link back: nic4 stays active (nic3 no longer forced)" bash -c "$(declare -f nactive); [[ \$(nactive) == nic4 ]]"
check "no primary: the server still reaches the firewall" bash -c "$(declare -f reach srv); SRV=$SRV; for _ in 1 2 3 4 5; do reach 10.30.0.1 && exit 0; sleep 1; done; exit 1"
srv ip link set sb0 type bond primary s3
commit "$(config bond yes on)" "bond primary nic3 again"
check "primary back: the kernel prefers nic3 again" waitfor 5 bash -c "$(declare -f nprimary); [[ \$(nprimary) == nic3 ]]"
check "primary back: nic3 active" waitfor 5 bash -c "$(declare -f nactive); [[ \$(nactive) == nic3 ]]"

# 3. LLDP both ways. The peer runs in its own /run (lldpd's chroot and
# socket), on the server's bond members.
srv unshare -m sh -c "mount -t tmpfs tmpfs /run && mkdir -p /run/lldpd && exec lldpd -d -k -u /tmp/sjb-gate-peer.socket -p /tmp/sjb-gate-peer.pid -O /dev/null -S 'Test switch' -I s3,s4" >>"$WORK/peer.log" 2>&1 &
PIDS+=($!)
check "LLDP: lldpd running with ngfwd's file" waitfor 10 bash -c "$BIN/fwctl -socket $SOCK shell -c 'show lldp' | grep -q 'on, running'"
check "LLDP: the file names the bond's members" grep -q "configure system interface pattern veth-users,veth-inet,nic3,nic4" "$CONF"
sleep 2
srv lldpcli -u "/tmp/sjb-gate-peer.socket" update >/dev/null 2>&1
lldpcli update >/dev/null 2>&1
check "LLDP: show lldp neighbors lists the server on nic3" waitfor 15 bash -c "$BIN/fwctl -socket $SOCK shell -c 'show lldp neighbors' | grep -E '^nic3 ' | grep -q 'Test switch\|s3'"
check "LLDP: the server hears fw-bond, SJB-OS, on its bond members" waitfor 15 bash -c "ip netns exec $SRV lldpcli -u /tmp/sjb-gate-peer.socket show neighbors | grep -q 'SysName: *fw-bond' && ip netns exec $SRV lldpcli -u /tmp/sjb-gate-peer.socket show neighbors | grep -q 'SysDescr: *SJB-OS'"
check "LLDP: GET /v1/lldp lists the neighbour" bash -c "$BIN/fwctl -socket $SOCK shell -c 'show lldp' | grep -q 'neighbours:  [1-9]'"

if (( FAILS > 0 )); then
	echo "--- firewall's neighbours and statistics"; lldpcli show neighbors; lldpcli show statistics
	echo "--- the server's"; srv lldpcli -u "/tmp/sjb-gate-peer.socket" show neighbors; srv lldpcli -u "/tmp/sjb-gate-peer.socket" show statistics
fi

# 4. rx-only: no more frames from the firewall.
commit "$(config rxonly yes rx-only)" "LLDP rx-only"
check "rx-only: the file says so" grep -q "configure lldp status rx-only" "$CONF"
sleep 2
tx() { lldpcli show statistics ports nic3 2>/dev/null | awk '/Transmitted/ {print $2}'; }
before=$(tx); lldpcli update >/dev/null 2>&1; sleep 2; after=$(tx)
check "rx-only: an update sends nothing on nic3 ($before -> $after)" test -n "$before" -a "$before" = "$after"

# 4b. An extra NIC on its own (0.9.20-r04): nic5, the spare, as an
# interface of its own with a zone and an address; out of the config, down
# again.
f=$(config standalone yes rx-only)
awk '{print} /^interfaces:$/ && !done {print "  - name: nic5\n    zone: servers\n    address: 10.50.0.1/24"; done=1}' "$f" >"$f.tmp" && mv "$f.tmp" "$f"
commit "$f" "nic5 on its own"
srv ip link set s5 up
srv ip addr add 10.50.0.10/24 dev s5
check "standalone: nic5 up with its address" waitfor 5 bash -c 'ip -n ngfw-fw -4 addr show dev nic5 | grep -q 10.50.0.1/24 && ip -n ngfw-fw -o link show nic5 | grep -qE "[<,]UP[,>]"'
check "standalone: nic5 in no bond" bash -c '! ip -n ngfw-fw -o link show nic5 | grep -q master'
check "standalone: the server pings the firewall through nic5" waitfor 5 bash -c "$(declare -f reach srv); SRV=$SRV; reach 10.50.0.1"
check "standalone: ngfwd reports nic5 OK" bash -c "curl -s --unix-socket $SOCK http://ngfwd/v1/netdev | python3 -c 'import json,sys; s=[d for d in json.load(sys.stdin) if d[\"name\"]==\"nic5\"]; sys.exit(0 if s and s[0][\"ok\"] and s[0][\"kind\"]==\"nic\" else 1)'"
commit "$(config rxonly2 yes rx-only)" "nic5 out of the config"
check "standalone: out of the config, nic5 down again" waitfor 5 bash -c '! ip -n ngfw-fw -o link show nic5 | grep -qE "[<,]UP[,>]"'
check "standalone: out of the config, nic5's address gone" bash -c '! ip -n ngfw-fw -4 -o addr show dev nic5 scope global | grep -q inet'
# An address left on a bond member (from use on its own, found on ESXi;
# 0.9.20-r06) would put a route on the member that takes the bond's traffic.
fwns ip addr add 10.30.0.99/24 dev nic3
check "member: an address left on nic3 is cleared by the resync" waitfor 15 bash -c '! ip -n ngfw-fw -4 -o addr show dev nic3 scope global | grep -q inet'
check "member: the server still reaches the firewall through lag1" waitfor 5 bash -c "$(declare -f reach srv); SRV=$SRV; reach 10.30.0.1"
srv ip addr del 10.50.0.10/24 dev s5

# 5. LLDP off, then the bond removed.
commit "$(config nolldp yes off)" "LLDP off"
check "off: lldpd stopped" bash -c '! { [[ -s /run/lldpd.pid ]] && kill -0 "$(cat /run/lldpd.pid)" 2>/dev/null; }'
check "off: its file removed" test ! -e "$CONF"
check "off: show lldp says off" bash -c "$BIN/fwctl -socket $SOCK shell -c 'show lldp' | grep -q 'LLDP: *off'"
commit "$(config nobond no off)" "bond removed"
check "removed: lag1 gone" waitfor 5 bash -c '! ip -n ngfw-fw link show lag1 >/dev/null 2>&1'
check "removed: nic3 and nic4 down and free" bash -c 'for m in nic3 nic4; do o=$(ip -n ngfw-fw -o link show $m); [[ $o != *master* ]] && ! grep -qE "[<,]UP[,>]" <<<"$o" || exit 1; done'

echo
if (( FAILS > 0 )); then echo "BOND GATE: $FAILS check(s) failed"; exit 1; fi
echo "BOND GATE: all checks passed"
