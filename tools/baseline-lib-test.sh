#!/usr/bin/env bash
# baseline-lib-test.sh: the TLS baseline's run, verdict and soak steps
# (deploy/appliance/baseline-lib.sh) against a stubbed appliance, offline.
# Each workload "run" hands back a prepared result file, so failed traffic,
# missing or broken results, wrong paths and an IPS that blocks nothing can
# be shown to fail the run; a good run must pass. Run by make harness-test.
set -u
cd "$(dirname "$0")/.." || exit 2
SRC=$PWD
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

# Result files: good, and each way a chunk can be wrong.
python3 - "$T" <<'PY'
import json, sys
d = sys.argv[1]
def rec(kind, outcome, t0, n=1000):
    r = {"kind": kind, "outcome": outcome, "t0": t0, "total": 0.1, "bytes": 0 if outcome.startswith("error") else n}
    if not outcome.startswith("error"):
        r["tls"] = 0.05
    return r
def results(small="decrypted/tlsd", failed=0, ips="error:response:TimeoutError"):
    recs = [rec("small", small, i * 0.1) for i in range(100)]
    recs += [rec("small", "error:response:incomplete", 10 + i * 0.1) for i in range(failed)]
    recs += [rec("bulk", "decrypted/tlsd", 1, 50 << 20)]
    recs += [rec("ips", ips, i * 5) for i in range(4)]
    return json.dumps(recs)
for name, data in {
    "good": results(), "failed": results(failed=100), "direct": results(small="real-cert/direct"),
    "ipsoff": results(ips="decrypted/tlsd"), "ipscert": results(ips="error:tls:SSLCertVerificationError"),
    "broken": '[{"kind": "small"', "empty": "",
}.items():
    open(f"{d}/{name}.json", "w").write(data)
PY

pass=0 fail=0
expect() { # DESC WANT_FAILS(0|>0) GOT_FAILS
	if [[ $2 == 0 && $3 == 0 || $2 != 0 && $3 -gt 0 ]]; then pass=$((pass + 1))
	else fail=$((fail + 1)); printf '  FAIL %s: want %s failures, got %s\n' "$1" "$2" "$3"; fi
}

# scenario DESC WANT LOADS... -- CMD...: run CMD with the workload handing
# back the LOADS in turn ("missing": no result file at all).
scenario() {
	local desc=$1 want=$2; shift 2
	local loads=()
	while [[ $1 != -- ]]; do loads+=("$1"); shift; done
	shift
	printf '%s\n' "${loads[@]}" >"$T/queue"
	rm -rf "$T/out"; mkdir -p "$T/out"
	got=$(
		OUT=$T/out FAILS=0 CONC=8 BULK_MB=50 SECS=1 INSTALL=
		# shellcheck source=deploy/appliance/baseline-lib.sh
		source deploy/appliance/baseline-lib.sh
		set_mode() { return 0; }
		r() {
			case $1 in
			'cat /root/load.json')
				local next; next=$(head -1 "$T/queue"); sed -i.bak 1d "$T/queue"
				[[ $next == missing || -z $next ]] && return 1
				cat "$T/$next.json" ;;
			'date +%s') echo 0 ;;
			pgrep*) return 1 ;;
			*) return 0 ;;
			esac
		}
		"$@" >/dev/null 2>&1
		echo "$FAILS"
	)
	expect "$desc" "$want" "${got:-nothing}"
}

scenario "good decrypt mode" 0 good -- run_mode decrypt
env_soak() { SOAK_CHUNK=1 run_soak 3s; }
scenario "good soak, three chunks" 0 good good good -- env_soak
scenario "soak: 100 failed requests in a chunk" 1 good failed good -- env_soak
scenario "soak: a chunk left no results" 1 good missing good -- env_soak
scenario "soak: an empty result file" 1 good empty good -- env_soak
scenario "soak: unreadable results (report error)" 1 good broken good -- env_soak
scenario "soak: traffic not decrypted" 1 good direct good -- env_soak
scenario "soak: the IPS blocked nothing" 1 good ipsoff good -- env_soak
scenario "soak: IPS probes failed before their request" 1 good ipscert good -- env_soak
scenario "soak: a failed chunk, then good ones" 1 failed good good -- env_soak
scenario "decrypt mode: failed requests" 1 failed -- run_mode decrypt
scenario "decrypt mode: no results" 1 missing -- run_mode decrypt

# A failing chunk's line leads with FAIL and why, though its requests
# didn't fail (0.9.20-r04: 0.9.20-r02's soak read "0 failed" while failing).
printf '%s\n' good direct >"$T/queue"; rm -rf "$T/out"; mkdir -p "$T/out"
lines=$(
	OUT=$T/out FAILS=0 CONC=8 BULK_MB=50 SECS=1 INSTALL=
	source deploy/appliance/baseline-lib.sh
	set_mode() { return 0; }
	r() { case $1 in 'cat /root/load.json') local next; next=$(head -1 "$T/queue"); sed -i.bak 1d "$T/queue"; cat "$T/$next.json" ;; 'date +%s') echo 0 ;; pgrep*) return 1 ;; *) return 0 ;; esac; }
	SOAK_CHUNK=1 run_soak 2s >/dev/null 2>&1
	grep 'soak chunk' "$T/out/events.log"
)
if grep -q 'soak chunk 1: ok; 100 ok, 0 failed' <<<"$lines" && grep -q "soak chunk 2: FAIL (paths .*real-cert/direct.*); 100 ok, 0 failed" <<<"$lines"; then
	pass=$((pass + 1))
else
	fail=$((fail + 1)); printf '  FAIL the soak chunk lines lead with the verdict:\n%s\n' "$lines"
fi

# The soak's summary line runs (it once had a quoting error that raised
# SyntaxError without failing the run).
mkdir -p "$T/l"; cp "$T/good.json" "$T/l/load-x.json"
if python3 deploy/appliance/baseline_report.py summary x "$T/l" >/dev/null &&
	[[ $(python3 deploy/appliance/baseline_report.py line "$T/l/summary-x.json") == "100 ok, 0 failed"* ]]; then
	pass=$((pass + 1))
else
	fail=$((fail + 1)); echo "  FAIL the soak summary line"
fi

echo "baseline-lib-test: $pass passed, $fail failed"
((fail == 0))
