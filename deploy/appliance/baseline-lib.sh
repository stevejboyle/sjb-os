# baseline-lib.sh: the load, verdict and soak steps of tls-baseline.sh
# (sourced; test tooling, not shipped). tools/baseline-lib-test.sh drives
# these with a stubbed appliance.
#
# Needs: r (run a command on the appliance), set_mode, OUT, SRC, CONC,
# BULK_MB, and for installs INSTALL, VERSION, DIAG.
#
# Every failure goes through bad, which counts it in FAILS; nothing resets
# FAILS, so a later good chunk or the cleanup can't hide an earlier failure.

FAILS=${FAILS:-0}
REPORT=${REPORT:-$SRC/deploy/appliance/baseline_report.py}
note() { echo "$(date -u +%FT%TZ) $*" | tee -a "$OUT/events.log"; }
bad() { FAILS=$((FAILS + 1)); note "FAIL $*"; }
secs() { local v=$1; case $v in *h) echo $((${v%h} * 3600)) ;; *m) echo $((${v%m} * 60)) ;; *s) echo "${v%s}" ;; *) echo "$v" ;; esac; }

# run_load NAME SECS [INSTALL_AT]: the workload, then its results and summary
# in $OUT. Returns 1 (after bad) when there are no usable results.
run_load() {
	local m=$1 s=$2 at=${3:-} since
	since=$(r 'date +%s')
	# No stale results from an earlier run can stand in for this one's.
	r 'rm -f /root/load.json /root/load.log /root/install.t0 /root/install.t1' || { bad "$m: can't reach the appliance"; return 1; }
	rm -f "$OUT/load-$m.json" "$OUT/summary-$m.json"
	r 'cat /proc/net/netfilter/nfnetlink_queue; conntrack -S 2>/dev/null' >"$OUT/counters-$m-before.txt" 2>&1
	# One sampler at a time. (Matching "sjb-baseline-sample" never worked: that
	# is a comment in the script, not in its command line, so every chunk of a
	# soak left one more sampler running.) Its PID is kept in /root/sample.pid.
	r 'kill $(cat /root/sample.pid 2>/dev/null) 2>/dev/null; nohup bash /root/sample.sh > /root/samples.txt 2>&1 & echo $! > /root/sample.pid'
	r "nohup ip netns exec blc python3 /root/baseline-traffic.py load 10.88.0.2 /run/sjb-baseline/clients.pem $s $CONC $BULK_MB /root/load.json > /root/load.log 2>&1 &"
	if [[ -n $at ]]; then
		sleep "$at"
		tlsd_state >"$OUT/tlsd-before.txt"
		if [[ $INSTALL == restart ]]; then
			note "$m: restarting ngfwd under load"
			r "$DIAG" >"$OUT/diag-before.txt" 2>&1
			r "date +%s.%N > /root/install.t0; systemctl restart ngfwd > /root/install.out 2>&1 && echo \"ngfwd restarted and is running\" >> /root/install.out; date +%s.%N > /root/install.t1" >/dev/null 2>&1
			sleep 30
			r "$DIAG" >"$OUT/diag-after.txt" 2>&1
		else
			note "$m: installing $(basename "$INSTALL") under load (the installed $VERSION's installer)"
			r "date +%s.%N > /root/install.t0; systemd-run --unit=sjb-upgrade-baseline --wait --collect --quiet /usr/local/sbin/fwctl upgrade apply /root/b.upgrade > /root/install.out 2>&1; date +%s.%N > /root/install.t1" >/dev/null 2>&1
		fi
		for _ in $(seq 60); do [[ $(r 'systemctl is-active ngfwd' 2>/dev/null) == active ]] && break; sleep 2; done
		r "cat /root/install.out; journalctl -u sjb-upgrade-baseline --no-pager -o cat | tail -20" >"$OUT/install.log" 2>&1
		r 'echo "version $(cat /etc/ngfw-version)"; fwctl upgrade status 2>&1 | head -20' >"$OUT/after-install.txt" 2>&1
		tlsd_state >"$OUT/tlsd-after.txt"
	fi
	while r 'pgrep -f "[b]aseline-traffic.py load" >/dev/null'; do sleep 5; done
	r 'kill $(cat /root/sample.pid 2>/dev/null) 2>/dev/null; rm -f /root/sample.pid; true'
	r 'cat /root/samples.txt' >"$OUT/samples-$m.txt"
	r 'cat /proc/net/netfilter/nfnetlink_queue; conntrack -S 2>/dev/null' >"$OUT/counters-$m-after.txt" 2>&1
	# What tlsd decided, and ngfwd's and the IPS's logs, for the run.
	r "journalctl --since @$since -u sjb-tlsd -u ngfwd -u sjb-ips --no-pager -o short-iso-precise" >"$OUT/journal-$m.txt" 2>&1
	[[ -n $at ]] && r 'cat /root/install.t0 /root/install.t1' >"$OUT/install-times.txt"
	if ! r 'cat /root/load.json' >"$OUT/load-$m.json" || [[ ! -s $OUT/load-$m.json ]]; then
		bad "$m: the workload left no results ($(r 'tail -3 /root/load.log' 2>&1 | tr '\n' ' '))"
		return 1
	fi
	local out rc
	out=$(python3 "$REPORT" summary "$m" "$OUT" 2>&1); rc=$?
	echo "$out" | tee -a "$OUT/summary.txt"
	((rc == 0)) || { bad "$m: no summary: $out"; return 1; }
}

# tlsd_state: the running tlsd's process, when it started, and whether its
# binary has the installed one's content ("binary installed"; an install
# rewrites the file even when unchanged, so /proc/PID/exe can say
# "(deleted)" for a current tlsd).
tlsd_state() {
	r 'p=$(systemctl show -p MainPID --value sjb-tlsd); echo "exe $(readlink /proc/$p/exe 2>/dev/null)"; echo "pid $p"; echo "started $(ps -o lstart= -p $p 2>/dev/null)"
		cmp -s /proc/$p/exe /usr/local/sbin/tlsd 2>/dev/null && echo "binary installed" || echo "binary other"'
}

# check NAME WANT [install [tls]]: the shared verdict on NAME's summary.
check() {
	local out rc
	out=$(python3 "$REPORT" check "$1" "$OUT" "$2" ${3:+"$3"} ${4:+"$4"} 2>&1); rc=$?
	echo "$out" | tee -a "$OUT/summary.txt"
	((rc == 0)) || bad "$1: $out"
	return $rc
}

# run_mode MODE: one mode of the baseline, with the install or restart in
# decrypt mode when INSTALL is set.
run_mode() {
	local m=$1
	set_mode "$m" || return 1
	note "$m: ${SECS}s of load ($CONC workers on new connections, one ${BULK_MB} MB bulk download repeated, the IPS test signature every 5 s)"
	if [[ $m == decrypt && -n ${INSTALL:-} ]]; then
		[[ $INSTALL == restart ]] || r 'cat > /root/b.upgrade' <"$INSTALL"
		run_load "$m" "$SECS" $((SECS / 3)) || return 1
		local tls=
		case ${EXPECT_TLS:-} in no) tls=notls ;; ?*) tls=tls ;; esac
		check "$m" "$m" install $tls
	else
		run_load "$m" "$SECS" || return 1
		check "$m" "$m"
	fi
}

# run_rollback: roll the install back under the decrypt workload's absence,
# check the previous tlsd was activated (a new process on the restored
# binary), then the decrypt workload again.
run_rollback() {
	local before
	before=$(tlsd_state | awk '$1 == "pid" {print $2}')
	note "rollback: fwctl upgrade rollback (tlsd is process $before)"
	r 'fwctl upgrade rollback' >"$OUT/rollback.log" 2>&1 || bad "rollback: $(tail -3 "$OUT/rollback.log")"
	tlsd_state >"$OUT/tlsd-after-rollback.txt"
	local pid exe
	pid=$(awk '$1 == "pid" {print $2}' "$OUT/tlsd-after-rollback.txt")
	exe=$(awk '$1 == "binary" {print $2}' "$OUT/tlsd-after-rollback.txt")
	if [[ -n ${EXPECT_TLS:-} && $EXPECT_TLS != no ]]; then
		grep -q "^TLS decryption: tlsd" "$OUT/rollback.log" || bad "rollback: no TLS activation reported: $(tail -3 "$OUT/rollback.log")"
		[[ $pid != "$before" && $pid != 0 ]] || bad "rollback: tlsd is still process $before"
	fi
	[[ $exe == installed ]] || bad "rollback: tlsd doesn't run the restored /usr/local/sbin/tlsd ($(tr '\n' ' ' <"$OUT/tlsd-after-rollback.txt"))"
	note "rollback: $(grep -m1 '^TLS decryption' "$OUT/rollback.log" || echo 'no TLS activation'); now $(r cat /etc/ngfw-version)"
	# A rollback stops the IPS and tlsd (sjb-migrate undo) and the restored
	# ngfwd starts them again: wait for both, and say how long it took.
	local t0=$SECONDS ips= dec=
	for _ in $(seq 120); do
		[[ -z $ips && $(fw $'show ips\nexit\n') == *INSPECTING* ]] && ips=$((SECONDS - t0))
		[[ -z $dec && $(fw $'show decryption\nexit\n') == *DECRYPTING* ]] && dec=$((SECONDS - t0))
		[[ -n $ips && -n $dec ]] && break
		sleep 5
	done
	[[ -n $ips ]] || bad "rollback: the IPS isn't inspecting 10 minutes after the rollback"
	[[ -n $dec ]] || bad "rollback: decryption isn't back 10 minutes after the rollback"
	note "rollback: decrypting again ${dec:-?} s and the IPS inspecting ${ips:-?} s after the rollback finished"
	run_load after-rollback "${ROLLBACK_SECS:-120}" || return 1
	check after-rollback decrypt
}

# run_soak DURATION: the decrypt workload in chunks of SOAK_CHUNK seconds
# (default 600), each held to the same verdict as the decrypt mode.
run_soak() {
	local total chunk=${SOAK_CHUNK:-600} n name left
	set_mode decrypt || return 1
	total=$(secs "$1")
	note "soak: the decrypt workload for $1, checked every $chunk s"
	for ((n = 1; (n - 1) * chunk < total; n++)); do
		name=soak-$(printf %03d "$n")
		left=$((total - (n - 1) * chunk)); ((left > chunk)) && left=$chunk
		run_load "$name" "$left" >/dev/null || continue
		# The chunk's verdict leads its line: its request counts alone can
		# read "0 failed" while it fails (traffic not decrypted, the IPS
		# test not blocked), as 0.9.20-r02's soak did.
		# (check runs here, not in $(...): its failure count must stick.)
		local v
		check "$name" decrypt >/dev/null
		v=$(tail -1 "$OUT/summary.txt")
		[[ $v == "ok $name" ]] && v=ok || v="FAIL (${v#FAIL "$name" })"
		note "soak chunk $n: $v; $(python3 "$REPORT" line "$OUT/summary-$name.json" 2>&1)"
	done
}
