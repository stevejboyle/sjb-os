#!/usr/bin/env python3
"""TLS and IPS baseline traffic (test tooling; not shipped). Used by
tls-baseline.sh, on the appliance, in network namespaces behind the firewall.

  baseline-traffic.py server DIR
      HTTPS on 443 with DIR/shop.example.crt|key:
        /small            about 1 KB
        /bulk?mb=N        N MB, streamed
        /SJB-IPS-TEST-*   a small answer; the path matches SJB-OS's test
                          signatures, so the IPS sees it only when decrypted
      every answer starts "seen from ADDR" (the address the server saw).

  baseline-traffic.py load SERVER CAFILE SECONDS CONCURRENCY BULK_MB OUT.json
      CONCURRENCY workers make new TLS connections for /small as fast as they
      can; one worker downloads /bulk repeatedly; every 5 s one request for
      /SJB-IPS-TEST-CRITICAL. Every request is recorded: start, latency,
      outcome. The outcome says what it went through, by evidence: the
      certificate's issuer (the SJB-OS CA = decrypted) and the address the
      server saw (the client's own = not through tlsd). A request counts only
      with status 200 and the whole body Content-Length promised; anything
      else is error:PHASE:WHAT (tcp, tls, request or response; WHAT is the
      exception or status-NNN, no-length, incomplete, malformed).
"""
import http.server
import json
import socket
import socketserver
import ssl
import sys
import threading
import time

NAME = "shop.example"


def server(d):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(f"{d}/{NAME}.crt", f"{d}/{NAME}.key")

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def do_GET(self):
            head = f"seen from {self.client_address[0]}\n".encode()
            if self.path.startswith("/bulk"):
                mb = int(self.path.partition("mb=")[2] or 10)
                self.send_response(200)
                self.send_header("Content-Length", str(len(head) + mb * (1 << 20)))
                self.end_headers()
                self.wfile.write(head)
                chunk = b"\0" * (1 << 16)
                for _ in range(mb * 16):
                    self.wfile.write(chunk)
                return
            body = head + b"x" * 1000
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
        allow_reuse_address = True
        request_queue_size = 256

        # The TLS handshake runs in the connection's own thread, with a
        # time limit. Wrapping the listening socket would do it in accept():
        # one client whose hello never arrives (a firewall restart flushing
        # conntrack mid-handshake) would then stop the server for everyone.
        def process_request_thread(self, request, client_address):
            try:
                request.settimeout(15)
                request = ctx.wrap_socket(request, server_side=True)
            except (OSError, ssl.SSLError):
                self.shutdown_request(request)
                return
            super().process_request_thread(request, client_address)

    s = S(("0.0.0.0", 443), H)
    s.serve_forever()


class BadResponse(Exception):
    pass


def parse_response(data):
    """(status, headers, body) of an HTTP/1.x response read to EOF; raises
    BadResponse when it is malformed."""
    head, sep, body = data.partition(b"\r\n\r\n")
    if not sep:
        raise BadResponse("malformed")
    lines = head.split(b"\r\n")
    parts = lines[0].split(b" ", 2)
    if len(parts) < 2 or not parts[0].startswith(b"HTTP/1.") or not parts[1].isdigit():
        raise BadResponse("malformed")
    headers = {}
    for l in lines[1:]:
        k, c, v = l.partition(b":")
        if not c:
            raise BadResponse("malformed")
        headers[k.strip().lower().decode(errors="replace")] = v.strip().decode(errors="replace")
    return int(parts[1]), headers, body


def check_response(data):
    """The payload of a complete 200 response; raises BadResponse naming what
    is wrong (status-NNN, no-length, incomplete, malformed)."""
    status, headers, body = parse_response(data)
    if status != 200:
        raise BadResponse(f"status-{status}")
    n = headers.get("content-length")
    if n is None or not n.isdigit():
        raise BadResponse("no-length")
    if len(body) != int(n):
        # A TLS connection closed early (even cleanly) leaves a short body.
        raise BadResponse("incomplete")
    return len(data) - len(body), body


def fetch(srv, ctx, path, timeout=10, me=None, connect=socket.create_connection, wrap=None):
    """One request on a new connection. The record's outcome is the path it
    took, by evidence (the certificate's issuer: the SJB-OS CA = decrypted;
    the address the server saw: the client's own = not through tlsd), or
    error:PHASE:WHAT. bytes is the payload, header_bytes the headers."""
    wrap = wrap or ctx.wrap_socket
    t0 = time.time()
    step = "tcp"
    try:
        with connect((srv, 443), timeout=timeout) as raw:
            me = me or raw.getsockname()[0]
            t_tcp = time.time()
            step = "tls"
            with wrap(raw, server_hostname=NAME) as s:
                t_tls = time.time()
                issuer = dict(x[0] for x in s.getpeercert()["issuer"]).get("commonName", "?")
                step = "request"
                s.sendall(f"GET {path} HTTP/1.0\r\nHost: {NAME}\r\n\r\n".encode())
                step = "response"
                chunks = []
                while c := s.recv(1 << 16):
                    chunks.append(c)
        data = b"".join(chunks)
        hdr, body = check_response(data)
        head = body[:200].decode(errors="replace")
        via = "direct" if head.startswith(f"seen from {me}\n") else "tlsd" if head.startswith("seen from") else "?"
        outcome = ("decrypted" if issuer.startswith("SJB-OS") else "real-cert") + "/" + via
        return dict(t0=t0, tcp=t_tcp - t0, tls=t_tls - t0, total=time.time() - t0, bytes=len(body), header_bytes=hdr, outcome=outcome), me
    except BadResponse as e:
        return dict(t0=t0, total=time.time() - t0, bytes=0, outcome=f"error:response:{e}"), me
    except Exception as e:
        return dict(t0=t0, total=time.time() - t0, bytes=0, outcome=f"error:{step}:{type(e).__name__}"), me


def load(srv, ca, secs, conc, bulk_mb, out):
    ctx = ssl.create_default_context(cafile=ca)
    stop = time.time() + float(secs)
    lock, recs = threading.Lock(), []
    me = [None]

    def rec(**r):
        with lock:
            recs.append(r)

    def get(path, timeout=10):
        r, me[0] = fetch(srv, ctx, path, timeout, me[0])
        return r

    def small():
        while time.time() < stop:
            rec(kind="small", **get("/small"))

    def bulk():
        while time.time() < stop:
            rec(kind="bulk", **get(f"/bulk?mb={bulk_mb}", timeout=30))

    def ips():
        while time.time() < stop:
            rec(kind="ips", **get("/SJB-IPS-TEST-CRITICAL", timeout=5))
            time.sleep(5)

    ts = [threading.Thread(target=small) for _ in range(int(conc))] + [threading.Thread(target=bulk), threading.Thread(target=ips)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    json.dump(recs, open(out, "w"))


if __name__ == "__main__":
    if sys.argv[1] == "server":
        server(sys.argv[2])
    elif sys.argv[1] == "load":
        load(*sys.argv[2:8])
    else:
        sys.exit(__doc__)
