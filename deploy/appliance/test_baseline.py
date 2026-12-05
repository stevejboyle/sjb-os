#!/usr/bin/env python3
"""Offline tests for the TLS baseline harness (baseline-traffic.py and
baseline_report.py): no network, no appliance. Run by make harness-test.

  python3 -m unittest deploy/appliance/test_baseline.py
"""
import importlib.util
import json
import os
import ssl
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def module(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, file))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


traffic = module("baseline_traffic", "baseline-traffic.py")
sys.path.insert(0, HERE)
report = module("baseline_report", "baseline_report.py")

CLIENT, FW = "10.87.0.2", "10.88.0.1"


def put(path, v, raw=False):
    with open(path, "w") as f:
        f.write(v if raw else json.dumps(v))


class Raw:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def getsockname(self):
        return (CLIENT, 40000)


class TLS:
    """A TLS connection answering with data (in pieces), or failing."""

    def __init__(self, data=b"", issuer="SJB-OS Decryption CA", fail=None):
        self.data, self.issuer, self.fail, self.sent = data, issuer, fail, b""

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def getpeercert(self):
        return {"issuer": ((("commonName", self.issuer),),)}

    def sendall(self, b):
        self.sent += b

    def recv(self, n):
        if not self.data:
            if self.fail:
                raise self.fail
            return b""
        c, self.data = self.data[:7], self.data[7:]
        return c


def response(body, status="200 OK", length=None, extra=b""):
    n = len(body) if length is None else length
    return f"HTTP/1.0 {status}\r\nServer: test\r\nContent-Length: {n}\r\n".encode() + extra + b"\r\n" + body


def fetch(tls=None, wrap_error=None, connect_error=None):
    def connect(addr, timeout):
        if connect_error:
            raise connect_error
        return Raw()

    def wrap(raw, server_hostname):
        if wrap_error:
            raise wrap_error
        return tls

    r, _ = traffic.fetch("10.88.0.2", None, "/small", connect=connect, wrap=wrap)
    return r


class FetchTest(unittest.TestCase):
    def test_complete_decrypted(self):
        body = f"seen from {FW}\n".encode() + b"x" * 1000
        r = fetch(TLS(response(body)))
        self.assertEqual(r["outcome"], "decrypted/tlsd")
        self.assertEqual(r["bytes"], len(body))  # the payload alone
        self.assertEqual(r["header_bytes"], len(response(body)) - len(body))
        self.assertIn("tls", r)

    def test_complete_direct(self):
        body = f"seen from {CLIENT}\n".encode() + b"x" * 10
        self.assertEqual(fetch(TLS(response(body), issuer="Baseline Test Root"))["outcome"], "real-cert/direct")

    def test_truncated_body(self):
        # The reviewer's case: a 50 MB Content-Length, 76 bytes in all, a clean close.
        data = response(f"seen from {FW}\n".encode(), length=50 << 20)[:76]
        r = fetch(TLS(data))
        self.assertEqual(r["outcome"], "error:response:incomplete")
        self.assertEqual(r["bytes"], 0)

    def test_short_body_with_headers_complete(self):
        r = fetch(TLS(response(b"seen from x\n", length=5000)))
        self.assertEqual(r["outcome"], "error:response:incomplete")

    def test_unsuccessful_status(self):
        r = fetch(TLS(response(b"no", status="503 Service Unavailable")))
        self.assertEqual(r["outcome"], "error:response:status-503")

    def test_malformed(self):
        for data in (b"garbage", b"", b"HTTP/1.0 200 OK\r\nContent-Length: 2", b"HTTP/1.0 OK\r\n\r\nxx", b"HTTP/1.0 200 OK\r\nno colon\r\n\r\n"):
            with self.subTest(data=data):
                self.assertEqual(fetch(TLS(data))["outcome"], "error:response:malformed")

    def test_no_length(self):
        data = b"HTTP/1.0 200 OK\r\nServer: x\r\n\r\nseen from x\n"
        self.assertEqual(fetch(TLS(data))["outcome"], "error:response:no-length")

    def test_certificate_failure(self):
        r = fetch(wrap_error=ssl.SSLCertVerificationError("certificate verify failed"))
        self.assertEqual(r["outcome"], "error:tls:SSLCertVerificationError")

    def test_connect_failure(self):
        self.assertEqual(fetch(connect_error=ConnectionRefusedError())["outcome"], "error:tcp:ConnectionRefusedError")

    def test_reset_mid_response(self):
        r = fetch(TLS(response(b"seen", length=100)[:30], fail=ConnectionResetError()))
        self.assertEqual(r["outcome"], "error:response:ConnectionResetError")

    def test_timeout_after_request(self):
        # What an IPS drop looks like: the request is sent, nothing comes back.
        t = TLS(fail=TimeoutError())
        r = fetch(t)
        self.assertEqual(r["outcome"], "error:response:TimeoutError")
        self.assertIn(b"GET /small", t.sent)


def rec(kind, outcome, t0=0.0, total=0.1, n=1000):
    r = {"kind": kind, "outcome": outcome, "t0": t0, "total": total, "bytes": 0 if outcome.startswith("error") else n}
    if not outcome.startswith("error"):
        r["tls"] = total / 2
    return r


def run(mode="decrypt", small=100, small_outcome="decrypted/tlsd", ips=None, bulk=2, extra=()):
    ips = ["error:response:TimeoutError"] * 5 if ips is None and mode == "decrypt" else ips or ["real-cert/direct"] * 5
    recs = [rec("small", small_outcome, t0=i * 0.1) for i in range(small)]
    recs += [rec("bulk", "decrypted/tlsd" if mode == "decrypt" else report.WANT[mode], n=50 << 20) for _ in range(bulk)]
    recs += [rec("ips", o, t0=i * 5) for i, o in enumerate(ips)]
    recs += list(extra)
    return recs


class ReportTest(unittest.TestCase):
    def verdict(self, recs, mode="decrypt", want=None):
        with tempfile.TemporaryDirectory() as d:
            put(f"{d}/load-{mode}.json", recs)
            return report.verdict(report.summarise(mode, d), want or mode)

    def test_ok(self):
        self.assertEqual(self.verdict(run()), [])
        self.assertEqual(self.verdict(run("direct", small_outcome="real-cert/direct"), "direct"), [])

    def test_failed_requests(self):
        p = self.verdict(run(extra=[rec("small", "error:response:incomplete")] * 100))
        self.assertTrue(any("failures" in x for x in p), p)

    def test_incomplete_bulk(self):
        p = self.verdict(run(bulk=0, extra=[rec("bulk", "error:response:incomplete")]))
        self.assertTrue(any("bulk" in x for x in p), p)

    def test_wrong_path(self):
        p = self.verdict(run(small_outcome="real-cert/direct"))
        self.assertTrue(any("paths" in x for x in p), p)

    def test_ips_not_enforced(self):
        p = self.verdict(run(ips=["decrypted/tlsd"] * 5))
        self.assertTrue(any("not blocked" in x for x in p), p)

    def test_ips_failures_before_request_are_not_blocking(self):
        # Probes that never got their request out prove nothing about the IPS.
        p = self.verdict(run(ips=["error:tls:SSLCertVerificationError"] * 5))
        self.assertTrue(any("before their request" in x for x in p) and any("not blocked" in x for x in p), p)
        self.assertEqual(report.ips_counts([rec("ips", "error:tcp:ConnectionRefusedError")])["blocked"], 0)

    def test_ips_evidence(self):
        # Only a timeout or reset after the request is evidence of blocking;
        # an HTTP response of any kind, or a malformed one, never is.
        cases = {
            "error:response:TimeoutError": "blocked",
            "error:response:ConnectionResetError": "blocked",
            "error:request:BrokenPipeError": "blocked",
            "error:response:status-503": "http",
            "error:response:status-403": "http",
            "error:response:malformed": "http",
            "error:response:no-length": "http",
            "error:response:incomplete": "http",
            "error:tls:SSLCertVerificationError": "other",
            "error:tcp:ConnectionRefusedError": "other",
            "decrypted/tlsd": "answered",
        }
        for outcome, want in cases.items():
            with self.subTest(outcome=outcome):
                c = report.ips_counts([rec("ips", outcome)])
                self.assertEqual(c[want], 1, c)
                self.assertEqual(sum(c.values()), 1, c)

    def test_http_errors_never_pass_as_blocking(self):
        for o in ("error:response:status-503", "error:response:malformed", "error:response:incomplete"):
            with self.subTest(outcome=o):
                p = self.verdict(run(ips=[o] * 5))
                self.assertTrue(any("not blocked" in x for x in p) and any("HTTP error" in x for x in p), p)
        # Mixed in with real blocks they still fail the verdict.
        p = self.verdict(run(ips=["error:response:TimeoutError"] * 4 + ["error:response:status-503"]))
        self.assertTrue(any("HTTP error" in x for x in p), p)
        # Timeouts and resets after the request pass.
        self.assertEqual(self.verdict(run(ips=["error:response:TimeoutError", "error:response:ConnectionResetError"] * 3)), [])

    def test_fetched_503_is_not_blocking(self):
        # End to end: the server answers 503; the probe's record is an HTTP
        # error, not a block.
        r = fetch(TLS(response(b"busy", status="503 Service Unavailable")))
        self.assertEqual(report.ips_counts([dict(r, kind="ips")])["http"], 1)
        r = fetch(TLS(fail=TimeoutError()))
        self.assertEqual(report.ips_counts([dict(r, kind="ips")])["blocked"], 1)

    def test_ips_blocked_without_decryption(self):
        p = self.verdict(run("observe", small_outcome="real-cert/tlsd", ips=["error:response:TimeoutError"] * 3), "observe")
        self.assertTrue(any("without decryption" in x for x in p), p)

    def test_missing_and_malformed_results(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(report.main(["r", "summary", "decrypt", d]), 2)
            put(f"{d}/load-decrypt.json", "[{", raw=True)
            self.assertEqual(report.main(["r", "summary", "decrypt", d]), 2)
            put(f"{d}/load-decrypt.json", [])
            self.assertEqual(report.main(["r", "summary", "decrypt", d]), 2)
            put(f"{d}/load-decrypt.json", [{"kind": "small"}])
            self.assertEqual(report.main(["r", "summary", "decrypt", d]), 2)
            self.assertEqual(report.main(["r", "check", "decrypt", d]), 2)  # no summary

    def install(self, log, exe, tls="tls", pid=42, same=True):
        with tempfile.TemporaryDirectory() as d:
            # The install from 2 to 4 s; requests before and long after.
            recs = run(small=60) + [rec("small", "decrypted/tlsd", t0=40 + i * 0.1) for i in range(60)]
            recs += [rec("ips", "error:response:TimeoutError", t0=50)]
            put(f"{d}/load-decrypt.json", recs)
            put(f"{d}/install-times.txt", "2 4", raw=True)
            put(f"{d}/install.log", log, raw=True)
            put(f"{d}/tlsd-before.txt", "exe /usr/local/sbin/tlsd (deleted)\npid 41\n", raw=True)
            binary = "installed" if same else "other"
            put(f"{d}/tlsd-after.txt", f"exe {exe}\npid {pid}\nstarted now\nbinary {binary}\n", raw=True)
            return report.verdict(report.summarise("decrypt", d), "decrypt", install=True, tls=tls)

    def test_install_activates_tlsd(self):
        ok = "SJB-OS 0.3.1 is running.\nTLS decryption: tlsd restarted on the new version (process 42); connections it was carrying were cut\n"
        self.assertEqual(self.install(ok, "/usr/local/sbin/tlsd"), [])
        p = self.install(ok, "/usr/local/sbin/tlsd (deleted)", same=False)
        self.assertTrue(any("installed binary" in x for x in p), p)
        # Rewritten with the same content: "(deleted)", but current.
        self.assertEqual(self.install("SJB-OS 0.3.1 is running.\n", "/usr/local/sbin/tlsd (deleted)", tls="notls", pid=41), [])
        # An older installer reports nothing; a new process on the installed
        # binary (the new ngfwd restarted it) is the evidence.
        self.assertEqual(self.install("SJB-OS 0.3.1 is running.\n", "/usr/local/sbin/tlsd"), [])
        p = self.install("SJB-OS 0.3.1 is running.\n", "/usr/local/sbin/tlsd", pid=41)
        self.assertTrue(any("didn't activate" in x for x in p), p)
        self.assertEqual(self.install("SJB-OS 0.3.1 is running.\n", "/usr/local/sbin/tlsd", tls=""), [])
        # An install that doesn't change tlsd must leave it running.
        self.assertEqual(self.install("SJB-OS 0.3.1 is running.\n", "/usr/local/sbin/tlsd", tls="notls", pid=41), [])
        p = self.install(ok, "/usr/local/sbin/tlsd", tls="notls")
        self.assertTrue(any("didn't change it" in x for x in p), p)

    def test_check_and_line(self):
        with tempfile.TemporaryDirectory() as d:
            put(f"{d}/load-decrypt.json", run())
            self.assertEqual(report.main(["r", "summary", "decrypt", d]), 0)
            self.assertEqual(report.main(["r", "check", "decrypt", d]), 0)
            self.assertEqual(report.main(["r", "line", f"{d}/summary-decrypt.json"]), 0)
            put(f"{d}/load-soak-001.json", run(small_outcome="real-cert/direct"))
            self.assertEqual(report.main(["r", "summary", "soak-001", d]), 0)
            self.assertEqual(report.main(["r", "check", "soak-001", d, "decrypt"]), 1)


    def test_open_files(self):
        # New samplers add ngfwd's and tlsd's open files; old ones don't.
        with tempfile.TemporaryDirectory() as d:
            put(f"{d}/load-decrypt.json", run())
            rows = ["100.0 1000 500 120000 30000 550000 4800000 0 40 12", "102.0 1100 520 120000 31000 550000 4790000 0 44 15"]
            put(f"{d}/samples-decrypt.txt", "\n".join(rows) + "\n", raw=True)
            s = report.summarise("decrypt", d)
            self.assertEqual(s["open_files_max"], {"ngfwd": 44, "tlsd": 15})
            self.assertIn("open files {'ngfwd': 44, 'tlsd': 15}", report.line(s))
            put(f"{d}/samples-decrypt.txt", "\n".join(r.rsplit(" ", 2)[0] for r in rows) + "\n", raw=True)
            self.assertIsNone(report.summarise("decrypt", d)["open_files_max"])


if __name__ == "__main__":
    unittest.main()
