#!/usr/bin/env bash
# TLS and IPS baseline (0.9.18-r02): the same HTTPS workload with the IPS on,
# in three modes (direct: decryption off; observe; decrypt), with resource
# use sampled on the appliance. Optionally an install under the decrypt
# workload, and a long combined run. Test tooling; not shipped.
#
# Usage:
#   tls-baseline.sh DISK.raw                     boot it in QEMU (as boot-test.sh)
#   tls-baseline.sh root@HOST --yes-modify-config
#                                                a running appliance (vSphere):
#                                                BASELINE_KEY = root's SSH key
#                                                (SSH_PORT if not 22)
#
# Environment:
#   MODES="direct observe decrypt"  which modes, in order
#   SECS=120          seconds of load per mode
#   CONC=8            parallel workers making new TLS connections
#   BULK_MB=50        size of each bulk download (one worker, repeated)
#   IPS=on            off: the rule has no IPS profile (to compare)
#   PRE=CMD           run CMD as root on the appliance after the setup (for
#                     experiments, e.g. trying a setting before a build)
#   INSTALL=FILE      install this .upgrade under the decrypt workload, a
#                     third of the way in (as the online install does: fwctl
#                     upgrade apply in its own unit); the installed version's
#                     installer runs it. INSTALL=restart restarts ngfwd
#                     instead. EXPECT_TLS=1: the bundle changes tlsd, so a
#                     new tlsd must run the installed binary afterwards;
#                     EXPECT_TLS=no: it doesn't, so tlsd must keep running
#   ROLLBACK=1        after the install, roll back (checking tlsd is
#                     activated again) and run the decrypt workload again
#                     for ROLLBACK_SECS (120)
#   SOAK=24h          after the modes, run the decrypt workload this long,
#                     in chunks of SOAK_CHUNK seconds (600), each checked
#                     like the decrypt mode
#   OUT=DIR           results (default build/baseline-<time>)
#
# On a real appliance the run adds two veth pairs, two network namespaces,
# two zones, a rule, a decryption rule and a decryption CA if there is none,
# commits them, and sets system decryption per mode; tlsd trusts the run's
# test CA through a /run drop-in. At the end everything it added is
# removed and system decryption is put back as it was; the CA stays if the
# run made it. Use a test VM, not one carrying real traffic: the load and
# the commits affect it.
#
# The client and server run on the appliance itself (namespaces, like the
# soak test), so their CPU counts against the firewall's: the numbers
# compare modes on one appliance, they are not a throughput rating.
set -uo pipefail

TARGET=${1:?usage: tls-baseline.sh DISK.raw | root@HOST --yes-modify-config}
SRC=$(cd "$(dirname "$0")/../.." && pwd)
MODES=${MODES:-direct observe decrypt}
SECS=${SECS:-120}
CONC=${CONC:-8}
BULK_MB=${BULK_MB:-50}
INSTALL=${INSTALL:-}
SOAK=${SOAK:-}
OUT=${OUT:-$SRC/build/baseline-$(date +%Y%m%d-%H%M%S)}
mkdir -p "$OUT"
WORK=$(mktemp -d)
# note, bad, secs, run_load, check, run_mode, run_soak
# shellcheck source=deploy/appliance/baseline-lib.sh
source "$SRC/deploy/appliance/baseline-lib.sh"

retry255() {
	local rc
	for _ in 1 2 3 4 5; do "$@"; rc=$?; ((rc != 255)) && return $rc; sleep 3; done
	return $rc
}

if [[ $TARGET == *.raw ]]; then
	SSH_PORT=${SSH_PORT:-2422}
	ssh-keygen -q -t ed25519 -N '' -C sjb-baseline -f "$WORK/root_key"
	ROOTPW=$(LC_ALL=C tr -dc 'A-HJ-NP-Za-km-z2-9' </dev/urandom | head -c 16)
	LOG=$WORK/console.log
	qemu-system-x86_64 -m "${QEMU_MEM:-6144}" -smp 2 -cpu max -display none -serial "file:$LOG" \
		-fw_cfg "name=opt/sjb/root_ssh_key,file=$WORK/root_key.pub" -fw_cfg "name=opt/sjb/root_password,string=$ROOTPW" \
		-device pvscsi,id=scsi0 -drive "file=$TARGET,format=raw,if=none,id=d0,snapshot=on" -device scsi-hd,drive=d0,bus=scsi0.0 \
		-netdev "user,id=mgmt,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22" -device vmxnet3,netdev=mgmt,addr=0x10 \
		-netdev user,id=inside,restrict=on,net=10.99.0.0/24 -device vmxnet3,netdev=inside,addr=0x11 \
		-netdev user,id=outside,net=10.98.0.0/24 -device vmxnet3,netdev=outside,addr=0x12 &
	QEMU=$!
	trap 'kill $QEMU 2>/dev/null; rm -rf "$WORK"' EXIT
	note "booting $TARGET in QEMU (${QEMU_MEM:-6144} MB, 2 vCPU; console $LOG)"
	for _ in $(seq 600); do grep -q 'SJB-OS ready' "$LOG" 2>/dev/null && break; kill -0 $QEMU 2>/dev/null || { echo "qemu exited"; exit 1; }; sleep 1; done
	SSHOPTS=(-q -p "$SSH_PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=30 -i "$WORK/root_key" -o IdentitiesOnly=yes -o BatchMode=yes)
	HOST=root@127.0.0.1
	ENV="QEMU (TCG, x86-64 emulated), 2 vCPU, ${QEMU_MEM:-6144} MB"
else
	[[ ${2:-} == --yes-modify-config ]] || { echo "a real appliance: this run changes its config and loads it (see the header); add --yes-modify-config"; exit 2; }
	[[ -n ${BASELINE_KEY:-} ]] || { echo "set BASELINE_KEY to root's SSH private key"; exit 2; }
	SSHOPTS=(-q -p "${SSH_PORT:-22}" -o ConnectTimeout=30 -i "$BASELINE_KEY" -o IdentitiesOnly=yes -o BatchMode=yes)
	# A test VM with a throwaway host key: BASELINE_KNOWN_HOSTS=FILE keeps it out of
	# the user's known_hosts (new keys accepted into FILE).
	[[ -n ${BASELINE_KNOWN_HOSTS:-} ]] && SSHOPTS+=(-o UserKnownHostsFile="$BASELINE_KNOWN_HOSTS" -o StrictHostKeyChecking=accept-new)
	HOST=$TARGET
	trap 'rm -rf "$WORK"' EXIT
	ENV="appliance $TARGET"
fi
r() { retry255 ssh "${SSHOPTS[@]}" "$HOST" "$@"; }
for _ in $(seq 40); do r true && break; sleep 3; done
r true || { echo "no root login on $HOST"; exit 1; }
for _ in $(seq 120); do [[ $(r 'systemctl is-active ngfwd') == active ]] && break; sleep 3; done
VERSION=$(r cat /etc/ngfw-version)
HW=$(r 'echo "$(nproc) vCPU, $(awk "/MemTotal/ {printf \"%.1f GB\", \$2/1048576}" /proc/meminfo) RAM, root $(df -h --output=size / | tail -1 | tr -d " "), swap $(awk "/SwapTotal/ {printf \"%.1f GB\", \$2/1048576}" /proc/meminfo), kernel $(uname -r)"')
note "SJB-OS $VERSION on $ENV: $HW"
echo "{\"version\": \"$VERSION\", \"environment\": \"$ENV\", \"hardware\": \"$HW\", \"secs\": $SECS, \"conc\": $CONC, \"bulk_mb\": $BULK_MB}" >"$OUT/run.json"
fw() { r "fwctl shell" <<<"$1"; }

# --- setup ----------------------------------------------------------------------
ORIG_DEC=$(r "fwctl shell -c 'show running'" | awk '/^system:/ {s=1; next} /^[^ ]/ {s=0} s && $1 == "decryption:" {print $2}' | tr -d '"')
note "system decryption before the run: ${ORIG_DEC:-on (unset)}"
r 'cat > /root/baseline-traffic.py' <"$SRC/deploy/appliance/baseline-traffic.py"
r 'set -e
	d=/run/sjb-baseline; mkdir -p $d; cd $d
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout testca.key -subj "/CN=Baseline Test Root" \
		-days 2 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign -out testca.crt 2>/dev/null
	openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout shop.example.key -subj "/CN=shop.example" -out s.csr 2>/dev/null
	printf "subjectAltName=DNS:shop.example\nextendedKeyUsage=serverAuth\n" >s.ext
	openssl x509 -req -in s.csr -CA testca.crt -CAkey testca.key -CAcreateserial -days 2 -extfile s.ext -out shop.example.crt 2>/dev/null
	chmod 644 *.crt
	mkdir -p /run/systemd/system/sjb-tlsd.service.d
	printf "[Service]\nEnvironment=SSL_CERT_FILE=%s/testca.crt\n" $d >/run/systemd/system/sjb-tlsd.service.d/sjb-baseline.conf
	systemctl daemon-reload
	ip link add bl1 type veth peer name blc0; ip addr add 10.87.0.1/24 dev bl1; ip link set bl1 up
	ip link add bl2 type veth peer name bls0; ip addr add 10.88.0.1/24 dev bl2; ip link set bl2 up
	ip netns add blc; ip link set blc0 netns blc; ip -n blc addr add 10.87.0.2/24 dev blc0
	ip -n blc link set blc0 up; ip -n blc link set lo up; ip -n blc route add default via 10.87.0.1
	ip netns add bls; ip link set bls0 netns bls; ip -n bls addr add 10.88.0.2/24 dev bls0
	ip -n bls link set bls0 up; ip -n bls link set lo up; ip -n bls route add default via 10.88.0.1' || { echo "setup failed"; exit 1; }
r 'nohup ip netns exec bls python3 /root/baseline-traffic.py server /run/sjb-baseline >/dev/null 2>&1 &'
out=$(fw $'configure\nset zone blc\nset zone bls\nset interface bl1 zone blc address 10.87.0.1/24\nset interface bl2 zone bls address 10.88.0.1/24\nset service bl-tls protocol tcp ports 443\nset rule bl-out from blc to bls service bl-tls action allow'"$([[ ${IPS:-on} == on ]] && echo ' ips-profile default')"$'\nmove rule bl-out top\nset decryption-rule bl-dec from blc to bls service bl-tls action decrypt\ncommit -m "tls-baseline: setup"\nexit\nexit\n')
[[ $out == *"committed revision"* ]] || { echo "setup commit failed: $out"; exit 1; }
MADE_CA=
if ! fw $'show decryption ca\nexit\n' | grep -q 'BEGIN CERTIFICATE'; then
	fw $'request decryption ca generate\nexit\n' >/dev/null; MADE_CA=1; note "made a decryption CA (none before)"
fi
fw $'show decryption ca\nexit\n' | sed -n '/BEGIN CERT/,/END CERT/p' | r 'cat /run/sjb-baseline/testca.crt - > /run/sjb-baseline/clients.pem'
if [[ -n ${PRE:-} ]]; then note "PRE: $PRE"; r "$PRE" >>"$OUT/pre.log" 2>&1 || bad "PRE failed: $(tail -3 "$OUT/pre.log")"; fi
if [[ ${IPS:-on} == on ]]; then
	for _ in $(seq 120); do [[ $(fw $'show ips\nexit\n') == *INSPECTING* ]] && break; sleep 5; done
	[[ $(fw $'show ips\nexit\n') == *INSPECTING* ]] || bad "the IPS isn't inspecting: $(fw $'show ips\nexit\n' | head -3)"
fi

cleanup() {
	r 'pkill -f "[b]aseline-traffic.py" 2>/dev/null; kill $(cat /root/sample.pid 2>/dev/null) 2>/dev/null; true'
	local dec='delete system decryption'
	[[ -n $ORIG_DEC ]] && dec="set system decryption $ORIG_DEC"
	fw $'configure\ndelete decryption-rule bl-dec\ndelete rule bl-out\ndelete service bl-tls\ndelete interface bl1\ndelete interface bl2\ndelete zone blc\ndelete zone bls\n'"$dec"$'\ncommit -m "tls-baseline: cleanup"\nexit\nexit\n' >"$OUT/cleanup-commit.txt" 2>&1
	r 'ip netns del blc 2>/dev/null; ip netns del bls 2>/dev/null; ip link del bl1 2>/dev/null; ip link del bl2 2>/dev/null
		rm -rf /run/systemd/system/sjb-tlsd.service.d/sjb-baseline.conf /run/sjb-baseline /root/baseline-traffic.py /root/sample.sh /root/sample.pid /root/b.upgrade; systemctl daemon-reload'
	grep -q "committed revision" "$OUT/cleanup-commit.txt" && note "cleaned up: objects removed, system decryption back to ${ORIG_DEC:-unset}${MADE_CA:+ (the CA this run made stays)}" || bad "cleanup commit: $(tail -3 "$OUT/cleanup-commit.txt")"
}

# Cleanup runs once: at the end, or when the run fails or is interrupted
# (the results stay in $OUT). A cleanup problem is reported as one more
# failure; it never turns a failed run into a pass.
CLEANED=
finish() {
	local sig=$1
	if [[ -z $CLEANED ]]; then
		CLEANED=1
		[[ -n $sig ]] && bad "interrupted ($sig)"
		cleanup || bad "cleanup failed"
	fi
	note "done: $FAILS problem(s); results in $OUT"
	exit $((FAILS > 0 ? 1 : 0))
}
trap 'finish INT' INT
trap 'finish TERM' TERM

# Resource samples every 2 s: CPU (all), memory, swap, the RSS of ngfwd,
# tlsd and Suricata, and ngfwd's and tlsd's open files (a leak shows there
# first: 0.9.20-r02's tlsd connection leak).
r 'cat > /root/sample.sh' <<'SH'
#!/bin/bash
# sjb-baseline-sample
rss() { local p; p=$(pgrep -xo "$1") && awk '/VmRSS/ {print $2}' /proc/$p/status || echo 0; }
fds() { local p; p=$(pgrep -xo "$1") && ls /proc/$p/fd | wc -l || echo 0; }
while :; do
	read -r _ u n s i w q sq st _ </proc/stat
	echo "$(date +%s.%N) $((u + n + s + i + w + q + sq + st)) $((i + w)) $(rss ngfwd) $(rss tlsd) $(rss Suricata-Main || rss suricata) $(awk '/MemAvailable/ {a=$2} /SwapTotal/ {t=$2} /SwapFree/ {f=$2} END {print a, t - f}' /proc/meminfo) $(fds ngfwd) $(fds tlsd)"
	sleep 2
done
SH

set_mode() {
	local m=$1 v=on want=DECRYPTING
	case $m in direct) v=off want=OFF ;; observe) v=observe want=OBSERVING ;; esac
	out=$(fw $'configure\nset system decryption '"$v"$'\ncommit -m "tls-baseline: '"$m"$'"\nexit\nexit\n')
	[[ $out == *"committed revision"* ]] || { bad "$m: commit: $out"; return 1; }
	for _ in $(seq 60); do [[ $(fw $'show decryption\nexit\n') == *"$want"* ]] && break; sleep 2; done
	[[ $(fw $'show decryption\nexit\n') == *"$want"* ]] || bad "$m: show decryption isn't $want: $(fw $'show decryption\nexit\n' | grep -m1 state)"
}

# What the restart mode records before and 30 s after the restart.
DIAG='echo "== host to server"; timeout 5 bash -c "</dev/tcp/10.88.0.2/443" && echo reachable || echo unreachable
echo "== as sjb-tls"; timeout 5 setpriv --reuid=sjb-tls --regid=sjb-tls --clear-groups bash -c "</dev/tcp/10.88.0.2/443" && echo reachable || echo unreachable
echo "== syn-sent"; ss -tanp state syn-sent | head -20
echo "== conntrack to the server (zone 0)"; conntrack -L -p tcp --dport 443 -d 10.88.0.2 2>/dev/null | grep -v "zone=" | awk "{print \$4,\$5,\$6,\$7,\$8,\$9,\$10,\$11,\$12}" | sort | uniq -c | sort -rn | head -20
echo "== conntrack -S"; conntrack -S
echo "== ip rule"; ip rule
echo "== table 197-199"; ip route show table 197; ip route show table 198; ip route show table 199
echo "== counters"; nft list ruleset | grep -E "counter packets [1-9]" | head -60
echo "== nft"; nft list ruleset'


# --- the modes ----------------------------------------------------------------------
for m in $MODES; do
	run_mode "$m"
done
[[ -n ${ROLLBACK:-} && -n $INSTALL && $INSTALL != restart ]] && run_rollback
[[ -n $SOAK ]] && run_soak "$SOAK"
finish ""
