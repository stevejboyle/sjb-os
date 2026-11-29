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
#                     instead (DUMP_TLSD=1 also records tlsd's goroutines
#                     30 s after it)
#   SOAK=24h          after the modes, run the decrypt workload this long,
#                     summarised every 10 minutes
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
FAILS=0
note() { echo "$(date -u +%FT%TZ) $*" | tee -a "$OUT/events.log"; }
bad() { FAILS=$((FAILS + 1)); note "FAIL $*"; }
secs() { local v=$1; case $v in *h) echo $((${v%h} * 3600)) ;; *m) echo $((${v%m} * 60)) ;; *s) echo "${v%s}" ;; *) echo "$v" ;; esac; }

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
	SSHOPTS=(-q -o ConnectTimeout=30 -i "$BASELINE_KEY" -o IdentitiesOnly=yes -o BatchMode=yes)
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
	r 'pkill -f "[b]aseline-traffic.py" 2>/dev/null; pkill -f "[s]jb-baseline-sample" 2>/dev/null; true'
	local dec='delete system decryption'
	[[ -n $ORIG_DEC ]] && dec="set system decryption $ORIG_DEC"
	fw $'configure\ndelete decryption-rule bl-dec\ndelete rule bl-out\ndelete service bl-tls\ndelete interface bl1\ndelete interface bl2\ndelete zone blc\ndelete zone bls\n'"$dec"$'\ncommit -m "tls-baseline: cleanup"\nexit\nexit\n' >"$OUT/cleanup-commit.txt" 2>&1
	r 'ip netns del blc 2>/dev/null; ip netns del bls 2>/dev/null; ip link del bl1 2>/dev/null; ip link del bl2 2>/dev/null
		rm -rf /run/systemd/system/sjb-tlsd.service.d/sjb-baseline.conf /run/sjb-baseline /root/baseline-traffic.py /root/sample.sh /root/b.upgrade; systemctl daemon-reload'
	grep -q "committed revision" "$OUT/cleanup-commit.txt" && note "cleaned up: objects removed, system decryption back to ${ORIG_DEC:-unset}${MADE_CA:+ (the CA this run made stays)}" || bad "cleanup commit: $(tail -3 "$OUT/cleanup-commit.txt")"
}

# Resource samples every 2 s: CPU (all), memory, swap, and the RSS of
# ngfwd, tlsd and Suricata.
r 'cat > /root/sample.sh' <<'SH'
#!/bin/bash
# sjb-baseline-sample
rss() { local p; p=$(pgrep -xo "$1") && awk '/VmRSS/ {print $2}' /proc/$p/status || echo 0; }
while :; do
	read -r _ u n s i w q sq st _ </proc/stat
	echo "$(date +%s.%N) $((u + n + s + i + w + q + sq + st)) $((i + w)) $(rss ngfwd) $(rss tlsd) $(rss Suricata-Main || rss suricata) $(awk '/MemAvailable/ {a=$2} /SwapTotal/ {t=$2} /SwapFree/ {f=$2} END {print a, t - f}' /proc/meminfo)"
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

run_load() { # mode secs [install-at]
	local m=$1 s=$2 at=${3:-} since
	since=$(r 'date +%s')
	r 'cat /proc/net/netfilter/nfnetlink_queue; conntrack -S 2>/dev/null' >"$OUT/counters-$m-before.txt" 2>&1
	r 'nohup bash /root/sample.sh > /root/samples.txt 2>&1 &'
	r "nohup ip netns exec blc python3 /root/baseline-traffic.py load 10.88.0.2 /run/sjb-baseline/clients.pem $s $CONC $BULK_MB /root/load.json > /root/load.log 2>&1 &"
	if [[ -n $at ]]; then
		sleep "$at"
		if [[ $INSTALL == restart ]]; then
			note "$m: restarting ngfwd under load"
			r "$DIAG" >"$OUT/diag-before.txt" 2>&1
			r "date +%s.%N > /root/install.t0; systemctl restart ngfwd > /root/install.out 2>&1 && echo \"ngfwd restarted and is running\" >> /root/install.out; date +%s.%N > /root/install.t1" >/dev/null 2>&1
			sleep 30
			r "$DIAG" >"$OUT/diag-after.txt" 2>&1
			if [[ -n ${DUMP_TLSD:-} ]]; then
				r 'p=$(systemctl show -p MainPID --value sjb-tlsd); top -b -n1 -H -p $p | head -30; grep -E "Threads|State" /proc/$p/status
echo "== tlsd sockets by state"; ss -tanp | grep "pid=$p," | awk "{print \$1}" | sort | uniq -c
for ns in sjbd-c sjbd-s; do echo "== $ns sockets by state"; ip netns exec $ns ss -tan | awk "{print \$1}" | sort | uniq -c; done
echo "== tlsd upstream sockets"; ss -tanpi "( dport = :443 )" | grep -A1 "pid=$p," | head -20
t=$(date +%s); kill -QUIT $p; sleep 3; journalctl -u sjb-tlsd --since @$t --no-pager -o cat' >"$OUT/tlsd-dump.txt" 2>&1
			fi
		else
			note "$m: installing $(basename "$INSTALL") under load (the installed $VERSION's installer)"
			r "date +%s.%N > /root/install.t0; systemd-run --unit=sjb-upgrade-baseline --wait --collect --quiet /usr/local/sbin/fwctl upgrade apply /root/b.upgrade > /root/install.out 2>&1; date +%s.%N > /root/install.t1" >/dev/null 2>&1
		fi
		for _ in $(seq 60); do [[ $(r 'systemctl is-active ngfwd' 2>/dev/null) == active ]] && break; sleep 2; done
		r "cat /root/install.out; journalctl -u sjb-upgrade-baseline --no-pager -o cat | tail -20" >"$OUT/install.log" 2>&1
	fi
	while r 'pgrep -f "[b]aseline-traffic.py load" >/dev/null'; do sleep 5; done
	r 'pkill -f "[s]jb-baseline-sample"; true'
	r 'cat /root/load.json' >"$OUT/load-$m.json"
	r 'cat /root/samples.txt' >"$OUT/samples-$m.txt"
	r 'cat /proc/net/netfilter/nfnetlink_queue; conntrack -S 2>/dev/null' >"$OUT/counters-$m-after.txt" 2>&1
	# What tlsd decided, and ngfwd's and the IPS's logs, for the run.
	r "journalctl --since @$since -u sjb-tlsd -u ngfwd -u sjb-ips --no-pager -o short-iso-precise" >"$OUT/journal-$m.txt" 2>&1
	grep -c '"decision":"blocked"' "$OUT/journal-$m.txt" | xargs -I{} echo "      $m: tlsd logged {} blocked connection(s)"
	[[ -n $at ]] && r 'cat /root/install.t0 /root/install.t1' >"$OUT/install-times.txt"
	python3 "$WORK/report.py" "$m" "$OUT" | tee -a "$OUT/summary.txt"
}

cat >"$WORK/report.py" <<'PY'
import json, os, statistics, sys
m, out = sys.argv[1], sys.argv[2]
recs = json.load(open(f"{out}/load-{m}.json"))
samples = [l.split() for l in open(f"{out}/samples-{m}.txt") if len(l.split()) >= 8]
small = [r for r in recs if r["kind"] == "small"]
ok = [r for r in small if not r["outcome"].startswith("error")]
fails = {}
for r in recs:
    if r["outcome"].startswith("error"):
        k = r["kind"] + " " + r["outcome"]
        fails[k] = fails.get(k, 0) + 1
t = sorted(x["total"] * 1000 for x in ok)
pct = lambda p: round(t[min(len(t) - 1, int(len(t) * p))], 1) if t else None
span = (max(r["t0"] + r["total"] for r in recs) - min(r["t0"] for r in recs)) if recs else 1
bulk = [r for r in recs if r["kind"] == "bulk" and not r["outcome"].startswith("error")]
ips = [r for r in recs if r["kind"] == "ips"]
paths = {}
for r in ok:
    paths[r["outcome"]] = paths.get(r["outcome"], 0) + 1
cpu = []
for a, b in zip(samples, samples[1:]):
    dt, di = int(b[1]) - int(a[1]), int(b[2]) - int(a[2])
    if dt > 0:
        cpu.append(100 * (dt - di) / dt)
col = lambda i: [int(s[i]) for s in samples]
res = {
    "mode": m, "requests_ok": len(ok), "requests_failed": len(small) - len(ok),
    "handshakes_per_s": round(len(ok) / span, 1),
    "latency_ms": {"p50": pct(0.5), "p95": pct(0.95), "p99": pct(0.99), "max": round(t[-1], 1) if t else None},
    "tls_handshake_ms_p95": round(sorted(x["tls"] * 1000 for x in ok if "tls" in x)[int(len(ok) * 0.95)] , 1) if ok else None,
    "bulk_mbps": round(sum(r["bytes"] for r in bulk) * 8 / 1e6 / sum(r["total"] for r in bulk), 1) if bulk else None,
    "paths": paths, "failures": fails,
    "ips_test": {k: sum(1 for r in ips if (r["outcome"].startswith("error")) == (k == "blocked")) for k in ("answered", "blocked")},
    "ips_test_answers": sorted({r["outcome"] for r in ips}),
    "cpu_pct": {"mean": round(statistics.mean(cpu), 1), "max": round(max(cpu), 1)} if cpu else None,
    "rss_mb_max": {"ngfwd": round(max(col(3)) / 1024), "tlsd": round(max(col(4)) / 1024), "suricata": round(max(col(5)) / 1024)} if samples else None,
    "mem_available_mb_min": round(min(col(6)) / 1024) if samples else None,
    "swap_used_mb_max": round(max(col(7)) / 1024) if samples else None,
}
if m == "decrypt" and os.path.exists(f"{out}/install-times.txt"):
    t0, t1 = [float(x) for x in open(f"{out}/install-times.txt").read().split()]
    srt = sorted(small, key=lambda r: r["t0"])
    bad = [r for r in srt if r["outcome"].startswith("error") and t0 - 5 <= r["t0"] <= t1 + 120]
    okt = [r["t0"] + r["total"] for r in srt if not r["outcome"].startswith("error")]
    gaps = [b - a for a, b in zip(okt, okt[1:]) if t0 - 5 <= a <= t1 + 120]
    log = open(f"{out}/install.log").read()
    mem = [l for l in log.splitlines() if "install memory" in l]
    after = [r for r in srt if r["t0"] > t1 + 30 and not r["outcome"].startswith("error")]
    res["install"] = {"seconds": round(t1 - t0, 1), "failed_requests": len(bad), "failure_kinds": sorted({r["outcome"] for r in bad}),
                      "longest_gap_s": round(max(gaps), 2) if gaps else None,
                      "recovered_after_s": round(max((r["t0"] - t1 for r in bad), default=0), 1),
                      "memory": mem[-1] if mem else "not reported", "paths_after": sorted({r["outcome"] for r in after}),
                      # From 30 s after the install: everything must work again.
                      "failed_after": sum(1 for r in recs if r["kind"] != "ips" and r["t0"] > t1 + 30 and r["outcome"].startswith("error")),
                      "ips_test_outside": {k: sum(1 for r in ips if not (t0 - 5 <= r["t0"] <= t1 + 30) and r["outcome"].startswith("error") == (k == "blocked")) for k in ("answered", "blocked")},
                      "result": "ok" if "is running" in log else log.strip().splitlines()[-1] if log.strip() else "?"}
print(json.dumps(res))
json.dump(res, open(f"{out}/summary-{m}.json", "w"), indent=1)
PY

# --- the modes ----------------------------------------------------------------------
for m in $MODES; do
	set_mode "$m" || continue
	note "$m: ${SECS}s of load ($CONC workers on new connections, one ${BULK_MB} MB bulk download repeated, the IPS test signature every 5 s)"
	if [[ $m == decrypt && -n $INSTALL ]]; then
		[[ $INSTALL == restart ]] || r 'cat > /root/b.upgrade' <"$INSTALL"
		run_load "$m" "$SECS" $((SECS / 3))
	else
		run_load "$m" "$SECS"
	fi
	s=$(cat "$OUT/summary-$m.json")
	# Checks: no unexpected failures outside an install; the IPS test
	# signature is seen only when decrypted.
	python3 - "$s" "$m" "${INSTALL:+install}" <<'PY' || FAILS=$((FAILS + 1))
import json, sys
s, m, inst = json.loads(sys.argv[1]), sys.argv[2], sys.argv[3]
want = {"direct": "real-cert/direct", "observe": "real-cert/tlsd", "decrypt": "decrypted/tlsd"}[m]
probs = []
if s["requests_ok"] < 50: probs.append(f"only {s['requests_ok']} requests")
if not (m == "decrypt" and inst):
    other = {k: v for k, v in s["failures"].items() if not k.startswith("ips ")}
    if s["requests_failed"] or other: probs.append(f"failures {other}")
    if set(s["paths"]) != {want}: probs.append(f"paths {s['paths']}, want only {want}")
ips = s["ips_test"]
if m == "decrypt" and inst:
    # During the install ngfwd restarts and traffic bypasses tlsd (fail-open),
    # so the IPS can't see the test signature then; outside it, it must.
    i = s["install"]
    ips = i["ips_test_outside"]
    if i["result"] != "ok": probs.append(f"install: {i['result']}")
    if i["paths_after"] != [want]: probs.append(f"after the install: paths {i['paths_after']}, want only {want}")
    if i["failed_after"]: probs.append(f"{i['failed_after']} failed request(s) from 30 s after the install")
if m == "decrypt" and (ips["answered"] or not ips["blocked"]): probs.append(f"IPS test signature over decrypted HTTPS not blocked: {ips}")
if m != "decrypt" and (ips["blocked"] or not ips["answered"]): probs.append(f"IPS test signature blocked without decryption (it can't see it): {ips}")
if probs:
    print("FAIL", m, "; ".join(probs)); sys.exit(1)
print("ok", m)
PY
done

if [[ -n $SOAK ]]; then
	set_mode decrypt
	total=$(secs "$SOAK"); start=$(date +%s); n=0
	note "soak: the decrypt workload for $SOAK, summarised every 10 minutes"
	while (( $(date +%s) - start < total )); do
		n=$((n + 1)); chunk=$(( total - ($(date +%s) - start) )); ((chunk > 600)) && chunk=600
		run_load "soak-$(printf %03d $n)" "$chunk" >/dev/null
		note "soak chunk $n: $(python3 -c 'import json,sys; s=json.load(open(sys.argv[1])); print(f"{s[\"requests_ok\"]} ok, {s[\"requests_failed\"]} failed, p95 {s[\"latency_ms\"][\"p95\"]} ms, cpu {s[\"cpu_pct\"]}, rss {s[\"rss_mb_max\"]}, avail {s[\"mem_available_mb_min\"]} MB, swap {s[\"swap_used_mb_max\"]} MB")' "$OUT/summary-soak-$(printf %03d $n).json")"
	done
fi

cleanup
note "done: $FAILS problem(s); results in $OUT"
exit $((FAILS > 0))
