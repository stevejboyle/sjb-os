#!/usr/bin/env python3
"""Summaries and verdicts for tls-baseline.sh (test tooling; not shipped).

The three-mode baseline and every soak chunk go through the same checks.

  baseline_report.py summary MODE OUT      write OUT/summary-MODE.json and print it
  baseline_report.py check MODE OUT [WANT] [install [tls|notls]]
                                           the verdict: exit 0 (ok) or 1 (problems,
                                           printed); WANT is the mode whose path
                                           is expected (direct, observe, decrypt;
                                           default MODE)
  baseline_report.py line OUT/summary-X.json
                                           one line for the soak log

Missing or unreadable results are an error (exit 2), never a pass.

Records come from baseline-traffic.py load: outcome is the path the request
took ("decrypted/tlsd", "real-cert/direct", ...) or "error:PHASE:WHAT", PHASE
being tcp, tls, request or response. The IPS blocks by dropping the
connection's packets, so a blocked probe sent its request and then timed out
or was reset (BLOCKING). An HTTP response of any kind, unsuccessful, malformed
or cut short, means the request went through: never evidence of blocking
("http"). A probe that failed before its request (tcp, tls: certificates
too) is an unrelated failure ("other").
"""
import json
import os
import statistics
import sys

WANT = {"direct": "real-cert/direct", "observe": "real-cert/tlsd", "decrypt": "decrypted/tlsd"}


class Missing(Exception):
    pass


def failed(r):
    return r["outcome"].startswith("error")


def phase(r):
    parts = r["outcome"].split(":")
    return parts[1] if len(parts) > 2 else "?"


# Transport failures after the request that an IPS drop produces.
BLOCKING = {"TimeoutError", "ConnectionResetError", "ConnectionAbortedError", "BrokenPipeError"}


def what(r):
    return r["outcome"].split(":", 2)[2] if len(r["outcome"].split(":")) > 2 else "?"


def ips_counts(recs):
    c = {"answered": 0, "blocked": 0, "http": 0, "other": 0}
    for r in recs:
        if not failed(r):
            c["answered"] += 1
        elif phase(r) in ("request", "response") and what(r) in BLOCKING:
            c["blocked"] += 1
        elif phase(r) in ("request", "response"):
            c["http"] += 1  # a response (any status), malformed or cut short, or another error
        else:
            c["other"] += 1
    return c


def load(path, what):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        raise Missing(f"no {what} ({path})")
    except (OSError, ValueError) as e:
        raise Missing(f"unreadable {what} ({path}): {e}")


def summarise(m, out):
    recs = load(f"{out}/load-{m}.json", "load results")
    if not isinstance(recs, list) or not recs:
        raise Missing(f"no requests recorded in {out}/load-{m}.json")
    samples = []
    sp = f"{out}/samples-{m}.txt"
    if os.path.exists(sp):
        with open(sp) as f:
            samples = [l.split() for l in f if len(l.split()) >= 8]
    small = [r for r in recs if r["kind"] == "small"]
    ok = [r for r in small if not failed(r)]
    fails = {}
    for r in recs:
        if failed(r):
            k = r["kind"] + " " + r["outcome"]
            fails[k] = fails.get(k, 0) + 1
    t = sorted(x["total"] * 1000 for x in ok)
    pct = lambda p: round(t[min(len(t) - 1, int(len(t) * p))], 1) if t else None
    span = (max(r["t0"] + r["total"] for r in recs) - min(r["t0"] for r in recs)) or 1
    bulk = [r for r in recs if r["kind"] == "bulk" and not failed(r)]
    ips = [r for r in recs if r["kind"] == "ips"]
    paths = {}
    for r in recs:
        if r["kind"] != "ips" and not failed(r):
            paths[r["outcome"]] = paths.get(r["outcome"], 0) + 1
    cpu = []
    for a, b in zip(samples, samples[1:]):
        dt, di = int(b[1]) - int(a[1]), int(b[2]) - int(a[2])
        if dt > 0:
            cpu.append(100 * (dt - di) / dt)
    col = lambda i: [int(s[i]) for s in samples]
    res = {
        "mode": m, "requests_ok": len(ok), "requests_failed": len(small) - len(ok),
        "bulk_ok": len(bulk), "bulk_failed": sum(1 for r in recs if r["kind"] == "bulk" and failed(r)),
        "handshakes_per_s": round(len(ok) / span, 1),
        "latency_ms": {"p50": pct(0.5), "p95": pct(0.95), "p99": pct(0.99), "max": round(t[-1], 1) if t else None},
        "tls_handshake_ms_p95": round(sorted(x["tls"] * 1000 for x in ok if "tls" in x)[int(len(ok) * 0.95)], 1) if ok else None,
        "bulk_mbps": round(sum(r["bytes"] for r in bulk) * 8 / 1e6 / sum(r["total"] for r in bulk), 1) if bulk else None,
        "paths": paths, "failures": fails,
        "ips_test": ips_counts(ips),
        "ips_test_answers": sorted({r["outcome"] for r in ips}),
        "cpu_pct": {"mean": round(statistics.mean(cpu), 1), "max": round(max(cpu), 1)} if cpu else None,
        "rss_mb_max": {"ngfwd": round(max(col(3)) / 1024), "tlsd": round(max(col(4)) / 1024), "suricata": round(max(col(5)) / 1024)} if samples else None,
        "mem_available_mb_min": round(min(col(6)) / 1024) if samples else None,
        "swap_used_mb_max": round(max(col(7)) / 1024) if samples else None,
        # Open files, from samplers that record them (0.9.20-r04): a leak
        # shows here before it shows in memory.
        "open_files_max": {"ngfwd": max(col(8)), "tlsd": max(col(9))} if samples and all(len(s) >= 10 for s in samples) else None,
    }
    if os.path.exists(f"{out}/install-times.txt"):
        with open(f"{out}/install-times.txt") as f:
            t0, t1 = [float(x) for x in f.read().split()]
        srt = sorted(small, key=lambda r: r["t0"])
        bad = [r for r in srt if failed(r) and t0 - 5 <= r["t0"] <= t1 + 120]
        okt = [r["t0"] + r["total"] for r in srt if not failed(r)]
        gaps = [b - a for a, b in zip(okt, okt[1:]) if t0 - 5 <= a <= t1 + 120]
        log = ""
        if os.path.exists(f"{out}/install.log"):
            with open(f"{out}/install.log") as f:
                log = f.read()
        mem = [l for l in log.splitlines() if "install memory" in l]
        tls = [l for l in log.splitlines() if l.startswith("TLS decryption")]
        after = [r for r in recs if r["kind"] != "ips" and r["t0"] > t1 + 30]
        def state(name):
            st = {}
            if os.path.exists(f"{out}/{name}"):
                with open(f"{out}/{name}") as f:
                    for l in f:
                        k, _, v = l.strip().partition(" ")
                        st[k] = v
            return st
        tlsd, tlsd0 = state("tlsd-after.txt"), state("tlsd-before.txt")
        res["install"] = {
            "seconds": round(t1 - t0, 1), "failed_requests": len(bad), "failure_kinds": sorted({r["outcome"] for r in bad}),
            "longest_gap_s": round(max(gaps), 2) if gaps else None,
            "memory": mem[-1] if mem else "not reported", "tls_activation": tls[-1] if tls else "not reported",
            "tlsd_before": tlsd0, "tlsd_after": tlsd,
            "paths_after": sorted({r["outcome"] for r in after if not failed(r)}),
            # From 30 s after the install: everything must work again.
            "failed_after": sum(1 for r in after if failed(r)),
            "ips_test_outside": ips_counts([r for r in ips if not (t0 - 5 <= r["t0"] <= t1 + 30)]),
            "result": "ok" if "is running" in log else (log.strip().splitlines()[-1] if log.strip() else "?"),
        }
    return res


def verdict(s, want_mode, install=False, tls=""):
    """The problems with one summary (empty: it passed)."""
    want = WANT[want_mode]
    probs = []
    if s["requests_ok"] < 50:
        probs.append(f"only {s['requests_ok']} requests completed")
    if s.get("bulk_ok", 1) < 1:
        probs.append("no bulk download completed")
    ips = s["ips_test"]
    if install:
        i = s.get("install")
        if not i:
            return probs + ["no install results"]
        ips = i["ips_test_outside"]
        if i["result"] != "ok":
            probs.append(f"install: {i['result']}")
        if i["paths_after"] != [want]:
            probs.append(f"after the install: paths {i['paths_after']}, want only {want}")
        if i["failed_after"]:
            probs.append(f"{i['failed_after']} failed request(s) from 30 s after the install")
        after_st = i.get("tlsd_after", {})
        if after_st.get("binary", "installed") != "installed":
            probs.append(f"after the install tlsd doesn't run the installed binary (it runs {after_st.get('exe')!r})")
        # The new tlsd must be a new process (the installer reports it from
        # 0.9.18-r03; an older installer leaves it to the new ngfwd).
        before, after = i.get("tlsd_before", {}).get("pid"), i.get("tlsd_after", {}).get("pid")
        if tls == "tls" and (not after or after in ("0", before)):
            probs.append(f"the install didn't activate a new tlsd (process {before} before, {after} after; installer: {i['tls_activation']})")
        if tls == "notls" and (before != after or i["tls_activation"] != "not reported"):
            probs.append(f"the install restarted tlsd though it didn't change it (process {before} before, {after} after; installer: {i['tls_activation']})")
    else:
        other = {k: v for k, v in s["failures"].items() if not k.startswith("ips ")}
        if other:
            probs.append(f"failures {other}")
        if set(s["paths"]) != {want}:
            probs.append(f"paths {s['paths']}, want only {want}")
    if ips.get("other"):
        probs.append(f"{ips['other']} IPS probe(s) failed before their request was sent (not evidence of blocking): {s['ips_test_answers']}")
    if ips.get("http"):
        probs.append(f"{ips['http']} IPS probe(s) got an HTTP error or an unusable response (not evidence of blocking): {s['ips_test_answers']}")
    if want_mode == "decrypt":
        if ips["answered"] or not ips["blocked"]:
            probs.append(f"IPS test signature over decrypted HTTPS not blocked: {ips}")
    elif ips["blocked"] or not ips["answered"]:
        probs.append(f"IPS test signature blocked without decryption (it can't see it): {ips}")
    return probs


def line(s):
    return (f"{s['requests_ok']} ok, {s['requests_failed']} failed, bulk {s.get('bulk_ok', '?')} ok, "
            f"p95 {s['latency_ms']['p95']} ms, cpu {s['cpu_pct']}, rss {s['rss_mb_max']}, "
            f"avail {s['mem_available_mb_min']} MB, swap {s['swap_used_mb_max']} MB, open files {s.get('open_files_max')}, IPS {s['ips_test']}")


def main(argv):
    try:
        if argv[1] == "summary":
            m, out = argv[2], argv[3]
            res = summarise(m, out)
            with open(f"{out}/summary-{m}.json", "w") as f:
                json.dump(res, f, indent=1)
            print(json.dumps(res))
            return 0
        if argv[1] == "check":
            m, out = argv[2], argv[3]
            want = argv[4] if len(argv) > 4 and argv[4] in WANT else m
            install = "install" in argv[4:]
            tls = "tls" if "tls" in argv[4:] else "notls" if "notls" in argv[4:] else ""
            probs = verdict(load(f"{out}/summary-{m}.json", "summary"), want, install, tls)
            if probs:
                print("FAIL", m, "; ".join(probs))
                return 1
            print("ok", m)
            return 0
        if argv[1] == "line":
            print(line(load(argv[2], "summary")))
            return 0
    except Missing as e:
        print("FAIL", e)
        return 2
    except (KeyError, TypeError, ValueError, IndexError) as e:
        print("FAIL malformed results:", type(e).__name__, e)
        return 2
    sys.exit(__doc__)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
