# tlsd outage under load (0.9.18-r02), sourced by gate-decrypt.sh after
# tlsd is up: it uses the gate's helpers (pass, fail, fw, in_fw, start_tlsd)
# and its files. Short HTTPS requests every 100 ms, four long-lived
# streaming connections and probes of the server a rule resets run while
# tlsd is stopped for 10 s and started again.
#
# Each request is classified by evidence, not by a timeout: the
# certificate's issuer (the SJB-OS CA = decrypted) and the address the
# server saw (203.0.113.1, the firewall's loop address = through tlsd;
# 10.10.1.10, the client = direct). show decryption and the Prometheus
# state are polled alongside; ngfwd's log gives the transitions. Results
# (raw records, polls, transitions, summary) go to $OUTAGE_OUT if set.

cat "$WORK/testca.crt" "$WORK/sjb-ca.crt" >"$WORK/both-cas.crt"
le() { python3 -c 'import sys; sys.exit(0 if sys.argv[1] and float(sys.argv[1]) <= float(sys.argv[2]) else 1)' "$1" "$2" 2>/dev/null; }

cat >"$WORK/load.py" <<'PY'
import json, socket, ssl, sys, threading, time
ca, dur, out = sys.argv[1], float(sys.argv[2]), sys.argv[3]
workers = int(sys.argv[4]) if len(sys.argv) > 4 else 1
ctx = ssl.create_default_context(cafile=ca)
lock, recs, stop = threading.Lock(), [], time.time() + dur

def rec(**r):
    with lock:
        recs.append(r)

def issuer_of(s):
    return dict(x[0] for x in s.getpeercert()["issuer"]).get("commonName", "?")

def classify(issuer, body):
    via = "tlsd" if "seen from 203.0.113.1" in body else "direct" if "seen from 10.10.1.10" in body else "?"
    return ("decrypted" if issuer.startswith("SJB-OS") else "real-cert") + "/" + via

def short():
    n = 0
    while time.time() < stop:
        n += 1
        t0 = time.time()
        try:
            with socket.create_connection(("203.0.113.10", 443), timeout=3) as raw, ctx.wrap_socket(raw, server_hostname="shop.example") as s:
                iss = issuer_of(s)
                s.sendall(f"GET /short{n} HTTP/1.0\r\nHost: shop.example\r\n\r\n".encode())
                data = b""
                while c := s.recv(4096):
                    data += c
            rec(kind="short", t0=t0, t1=time.time(), outcome=classify(iss, data.decode(errors="replace")))
        except Exception as e:
            rec(kind="short", t0=t0, t1=time.time(), outcome="error:" + type(e).__name__)
        time.sleep(max(0, 0.1 - (time.time() - t0)))

def long(i):
    t0, lines, last, iss, buf, end = time.time(), 0, None, "?", b"", "?"
    try:
        with socket.create_connection(("203.0.113.10", 443), timeout=3) as raw, ctx.wrap_socket(raw, server_hostname="shop.example") as s:
            iss = issuer_of(s)
            s.sendall(b"GET /stream HTTP/1.0\r\nHost: shop.example\r\n\r\n")
            s.settimeout(dur)
            end = "still-open"
            while time.time() < stop:
                c = s.recv(4096)
                if not c:
                    end = "eof"
                    break
                buf += c
                if buf.count(b"\n") > lines:
                    lines, last = buf.count(b"\n"), time.time()
    except Exception as e:
        end = "error:" + type(e).__name__
    rec(kind="long", i=i, t0=t0, last=last, lines=lines, end=end, t1=time.time(), outcome=classify(iss, buf.decode(errors="replace")))

def deny():
    while time.time() < stop:
        t0 = time.time()
        try:
            with socket.create_connection(("203.0.113.11", 443), timeout=1.5) as raw:
                try:
                    with ctx.wrap_socket(raw, server_hostname="shop.example") as s:
                        s.sendall(b"GET /deny HTTP/1.0\r\nHost: shop.example\r\n\r\n")
                        o = "ANSWERED" if s.recv(4096) else "tls-closed"
                except Exception as e:
                    o = "tls-refused:" + type(e).__name__
        except ConnectionRefusedError:
            o = "reset"
        except Exception as e:
            o = "tcp:" + type(e).__name__
        rec(kind="deny", t0=t0, outcome=o)
        time.sleep(0.25)

ts = [threading.Thread(target=short) for _ in range(workers)] + [threading.Thread(target=deny)] + [threading.Thread(target=long, args=(i,)) for i in range(4)]
for t in ts:
    t.start()
for t in ts:
    t.join()
json.dump(recs, open(out, "w"))
PY

cat >"$WORK/analyse.py" <<'PY'
import datetime, json, re, sys
recs = json.load(open(sys.argv[1]))
t0, t1, mode = float(sys.argv[4]), float(sys.argv[5]), sys.argv[6]
through = "decrypted/tlsd" if mode == "decrypt" else "real-cert/tlsd"
direct = "real-cert/direct"
short = sorted((r for r in recs if r["kind"] == "short"), key=lambda r: r["t0"])
before = [r for r in short if r["t1"] < t0]
during = [r for r in short if t0 <= r["t0"] < t1]
after = [r for r in short if r["t0"] >= t1]
fd = next((r for r in during if r["outcome"] == direct), None)
lost = [r for r in during if r["outcome"] != direct and (not fd or r["t0"] < fd["t0"])]
fb = next((r for r in after if r["outcome"] == through), None)
long = [r for r in recs if r["kind"] == "long"]
deny = [r for r in recs if r["kind"] == "deny"]
polls = [l.split() for l in open(sys.argv[2]) if len(l.split()) >= 2]
def poll(after, states, col=1):
    return next((round(float(p[0]) - after, 2) for p in polls if float(p[0]) > after and len(p) > col and p[col] in states), None)
def logt(pat, after):
    for l in open(sys.argv[3]):
        m = re.search(r"time=(\S+)", l)
        if re.search(pat, l) and m:
            t = datetime.datetime.fromisoformat(m.group(1).replace("Z", "+00:00")).timestamp()
            if t > after:
                return round(t - after, 2)
r = {
    "mode": mode,
    "before_through": sum(x["outcome"] == through for x in before), "before_n": len(before),
    "bypass_s": round(fd["t0"] - t0, 2) if fd else None,
    "lost_in_detection": len(lost), "lost_kinds": sorted({x["outcome"] for x in lost}),
    "lost_window_s": round(lost[-1]["t0"] - t0, 2) if lost else 0,
    "during_n": len(during),
    "after_bypass_not_direct": sum(1 for x in during if fd and x["t0"] > fd["t0"] and x["outcome"] != direct),
    "resume_s": round(fb["t0"] - t1, 2) if fb else None,
    "after_n": len(after),
    "after_failed": sum(1 for x in after if x["outcome"] not in (through, direct) or (fb and x["t0"] > fb["t0"] and x["outcome"] != through)),
    "short_total": len(short),
    "long": [[x["outcome"], x["end"], x["lines"]] for x in long],
    "long_last_line_s": [round(x["last"] - t0, 2) if x["last"] else None for x in long],
    "deny_total": len(deny), "deny_answered": sum(x["outcome"] == "ANSWERED" for x in deny),
    "deny_during": sorted({x["outcome"] for x in deny if t0 <= x["t0"] < t1}),
    "status_down_s": poll(t0, ("UNAVAILABLE",)), "status_up_s": poll(t1, ("DECRYPTING", "OBSERVING")),
    "metric_down_s": poll(t0, ("unavailable",), 2), "metric_up_s": poll(t1, ("decrypting", "observing"), 2),
    "log_down_s": logt(r"tlsd isn.t answering", t0), "log_up_s": logt(r"tlsd is up", t1),
}
print(json.dumps(r))
PY

cat >"$WORK/poll.sh" <<SH
while :; do
	st=\$("$BIN/fwctl" -socket "$SOCK" shell -c 'show decryption' 2>/dev/null | awk '/^state/ {sub(/:\$/, "", \$2); print \$2}')
	m=\$(curl -s -m 1 -H "Authorization: Bearer \$(cat "$WORK/mkey")" http://127.0.0.1:8080/metrics | awk '/^sjbos_decryption_state\{/ && \$2 == 1 {sub(/.*state="/, ""); sub(/".*/, ""); print}')
	echo "\$(date +%s.%N) \${st:-?} \${m:-?}"
	sleep 0.25
done
SH

# A reset rule with tlsd in the path: tlsd accepts the connection, the rule
# rejects tlsd's leg round the loop, and the kernel's reset for that leg is
# routed to the client's real address (the loop keeps it), where it doesn't
# match the client's connection. tlsd waits out its loop timeout (5 s), then
# resets the client: refused, never answered, but not at once. Pinned here
# so a change to it is seen (documented in the guide).
probe() { ip netns exec ngfw-users python3 -c '
import socket, ssl, sys, time
ctx = ssl.create_default_context(cafile=sys.argv[1]); t = time.time()
try:
    with socket.create_connection(("203.0.113.11", 443), timeout=9) as raw, ctx.wrap_socket(raw, server_hostname="shop.example") as s:
        s.sendall(b"GET / HTTP/1.0\r\n\r\n"); print("ANSWERED" if s.recv(100) else "closed", round(time.time() - t, 2))
except ConnectionRefusedError: print("refused", round(time.time() - t, 2))
except Exception as e: print(type(e).__name__, round(time.time() - t, 2))' "$WORK/both-cas.crt"; }
dp=$(probe)
[[ $dp == ConnectionResetError\ * ]] && le "${dp#* }" 6.5 && ! le "${dp#* }" 3.9 &&
	pass "deny rule with tlsd in the path: the client is reset after ${dp#* } s (tlsd's loop timeout), never answered" || fail "deny rule through tlsd: $dp (want ConnectionResetError after 4-6.5 s)"

out=$(curl -s --unix-socket "$SOCK" -d '{"name":"gate-outage","scopes":["metrics:read"]}' http://ngfwd/v1/api-keys)
python3 -c 'import json,sys; print(json.load(sys.stdin)["key"])' <<<"$out" >"$WORK/mkey" 2>/dev/null || fail "outage: no metrics key: $out"
in_fw bash "$WORK/poll.sh" >"$WORK/poll.log" 2>&1 &
POLL=$!
ip netns exec ngfw-users python3 "$WORK/load.py" "$WORK/both-cas.crt" 26 "$WORK/load.json" "${OUTAGE_WORKERS:-1}" &
LOAD=$!
sleep 6
T0=$(date +%s.%N)
kill "$TLSD_PID"; wait "$TLSD_PID" 2>/dev/null; TLSD_PID=
sleep 10
T1=$(date +%s.%N)
start_tlsd
wait $LOAD
kill $POLL 2>/dev/null; wait $POLL 2>/dev/null

res=$(python3 "$WORK/analyse.py" "$WORK/load.json" "$WORK/poll.log" "$WORK/ngfwd.log" "$T0" "$T1" "$MODE")
echo "      outage measurements ($MODE): $res"
if [[ -n ${OUTAGE_OUT:-} ]]; then
	mkdir -p "$OUTAGE_OUT"
	cp "$WORK/load.json" "$OUTAGE_OUT/load-$MODE.json"; cp "$WORK/poll.log" "$OUTAGE_OUT/poll-$MODE.log"
	grep -E 'tlsd (is up|isn.t answering)' "$WORK/ngfwd.log" >"$OUTAGE_OUT/ngfwd-transitions-$MODE.log"
	echo "$res" >"$OUTAGE_OUT/summary-$MODE.json"
fi
j() { python3 -c 'import json,sys; v=json.loads(sys.argv[1]).get(sys.argv[2]); print("" if v is None else (v if isinstance(v, (int, float, str)) else json.dumps(v)))' "$res" "$1"; }

how="through tlsd"; [[ $MODE == decrypt ]] && how="decrypted (the SJB-OS CA's certificate, the firewall's loop address)"
(($(j before_n) > 10)) && [[ $(j before_through) == "$(j before_n)" ]] &&
	pass "outage: before it, every short request was $how ($(j before_through) of $(j before_n))" || fail "outage: before it, $(j before_through) of $(j before_n) through tlsd"
le "$(j bypass_s)" 4 &&
	pass "outage: new connections bypass tlsd $(j bypass_s) s after it stopped (the real certificate, the client's own address); $(j lost_in_detection) refused in the first $(j lost_window_s) s ($(j lost_kinds))" ||
	fail "outage: bypass after $(j bypass_s) s (want <= 4), lost $(j lost_in_detection) $(j lost_kinds)"
[[ $(j after_bypass_not_direct) == 0 ]] && (($(j during_n) > 30)) &&
	pass "outage: once bypassing, every short request answered directly ($(j during_n) in the 10 s, fail-open)" || fail "outage: $(j after_bypass_not_direct) of $(j during_n) not direct after the bypass"
python3 -c 'import json,sys; l=json.loads(sys.argv[1])["long"]; sys.exit(0 if len(l) == 4 and all(o.endswith("/tlsd") and e != "still-open" for o, e, _ in l) else 1)' "$res" &&
	pass "outage: the 4 established connections through tlsd were cut when it stopped, as documented (last data at $(j long_last_line_s) s; $(j long))" ||
	fail "outage: long-lived connections $(j long), last data at $(j long_last_line_s)"
python3 -c 'import json,sys; d=json.loads(sys.argv[1])["deny_during"]; sys.exit(0 if "reset" in d and set(d) <= {"reset", "tcp:TimeoutError", "tls-refused:TimeoutError"} else 1)' "$res" &&
	[[ $(j deny_answered) == 0 ]] && (($(j deny_total) >= 30)) &&
	pass "outage: the deny rule held throughout ($(j deny_total) probes, none answered; during the outage: $(j deny_during))" || fail "outage: the deny rule: $(j deny_answered) of $(j deny_total) probes answered (want 0 of 30 or more), during the outage $(j deny_during)"
le "$(j resume_s)" 8 && [[ $(j after_failed) == 0 ]] &&
	pass "outage: tlsd started again, inspection resumed $(j resume_s) s later, no request failed ($(j after_n) after the restart)" ||
	fail "outage: resumed after $(j resume_s) s (want <= 8), $(j after_failed) of $(j after_n) failed"
[[ -n $(j status_down_s) && -n $(j metric_down_s) && -n $(j log_down_s) && -n $(j status_up_s) && -n $(j metric_up_s) && -n $(j log_up_s) ]] &&
	pass "outage: show decryption, sjbos_decryption_state and ngfwd's log agree: unavailable at $(j status_down_s) / $(j metric_down_s) / $(j log_down_s) s after the stop, back at $(j status_up_s) / $(j metric_up_s) / $(j log_up_s) s after the start" ||
	fail "outage: status $(j status_down_s)/$(j status_up_s), metric $(j metric_down_s)/$(j metric_up_s), log $(j log_down_s)/$(j log_up_s)"
curl -s --unix-socket "$SOCK" -X DELETE http://ngfwd/v1/api-keys/gate-outage >/dev/null
