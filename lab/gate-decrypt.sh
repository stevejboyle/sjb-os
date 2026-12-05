#!/usr/bin/env bash
# TLS decryption gate: ngfwd, tlsd and the cleartext loop in the namespace
# lab. A client in users makes HTTPS connections to a server in internet
# (which answers with the address it saw, so a connection through tlsd shows
# the firewall's); the gate checks what tlsd decided, what crossed the
# forward chain, that the security rules still decide, exclusions, pinned
# clients, bad server certificates and fail-open.
#
# Linux only; needs root, nft, conntrack, python3 and openssl. Binaries from
# $BIN (./bin), built for this machine. MODE=observe checks observe mode
# (0.9.9-r04); the default checks decryption.
set -uo pipefail

BIN=${BIN:-./bin}
MODE=${MODE:-decrypt}
WORK=$(mktemp -d)
SOCK=$WORK/ngfwd.sock
FAILS=0
PIDS=()
TLSD_PID=

cleanup() {
	for p in "${PIDS[@]}" $TLSD_PID; do kill "$p" 2>/dev/null; done
	wait 2>/dev/null
	nsenter --net=/run/netns/ngfw-fw ./deploy/appliance/rootfs/usr/local/sbin/sjb-decrypt-net down >/dev/null 2>&1
	./lab/topology.sh down >/dev/null
	if ((FAILS > 0)); then
		echo "--- ngfwd log ---"; tail -40 "$WORK/ngfwd.log" 2>/dev/null
		echo "--- tlsd log ---"; tail -40 "$WORK/tlsd.log" 2>/dev/null
	fi
	rm -rf "$WORK"
}
trap cleanup EXIT

pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS + 1)); }
fw() { "$BIN/fwctl" -socket "$SOCK" "$@"; }
in_fw() { ip netns exec ngfw-fw "$@"; }
# nsenter keeps the mount namespace, so the loop's namespaces (bind mounts
# under /run/netns) made here are seen by tlsd.
in_fw_net() { nsenter --net=/run/netns/ngfw-fw "$@"; }

id sjb-tls >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin sjb-tls
./lab/topology.sh up >/dev/null
ip -n ngfw-inet addr add 203.0.113.11/24 dev eth0 # a server the rules deny
in_fw_net ./deploy/appliance/rootfs/usr/local/sbin/sjb-decrypt-net up >/dev/null || { fail "loop setup"; exit 1; }

# --- test PKI: a "public" root the firewall trusts, and server certificates --
cd "$WORK"
openssl_cert() { # NAME DAYS-BACK DAYS-VALID SIGNER(ca|self)
	local n=$1
	openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$n.key" -subj "/CN=$n" -out "$n.csr" 2>/dev/null
	printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$n" >"$n.ext"
	if [[ $4 == self ]]; then
		openssl x509 -req -in "$n.csr" -signkey "$n.key" -days "$3" -extfile "$n.ext" -out "$n.crt" 2>/dev/null
	else
		openssl x509 -req -in "$n.csr" -CA testca.crt -CAkey testca.key -CAcreateserial -days "$3" -extfile "$n.ext" -out "$n.crt" 2>/dev/null
		if [[ $2 != 0 ]]; then # expired: back-date by re-signing with a fixed past window
			openssl x509 -req -in "$n.csr" -CA testca.crt -CAkey testca.key -CAcreateserial -not_before 20200101000000Z -not_after 20200201000000Z \
				-extfile "$n.ext" -out "$n.crt" 2>/dev/null
		fi
	fi
}
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout testca.key -subj "/CN=Lab Public Root" \
	-days 30 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign -out testca.crt 2>/dev/null
for n in shop.example www.bank.example app.example; do openssl_cert $n 0 30 ca; done
openssl_cert old.example 1 30 ca
openssl_cert bad.example 0 30 self
cd - >/dev/null

# --- the server: HTTPS on 443 with a certificate per server name ------------
cat >"$WORK/server.py" <<'EOF'
import http.server, socketserver, ssl, sys
w = sys.argv[1]
ctxs = {}
for n in ["shop.example", "www.bank.example", "app.example", "old.example", "bad.example"]:
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.load_cert_chain(f"{w}/{n}.crt", f"{w}/{n}.key")
    ctxs[n] = c
base = ctxs["shop.example"]
base.sni_callback = lambda s, name, _: setattr(s, "context", ctxs.get(name, base)) or None
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/stream"):
            # A long-lived connection: a line every 100 ms for up to 2 min.
            import time
            self.send_response(200); self.end_headers()
            try:
                for i in range(1200):
                    self.wfile.write(f"line {i} seen from {self.client_address[0]}\n".encode()); self.wfile.flush()
                    time.sleep(0.1)
            except OSError:
                pass
            return
        body = f"seen from {self.client_address[0]} path {self.path}\n".encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
s = S(("0.0.0.0", 443), H)
s.socket = base.wrap_socket(s.socket, server_side=True)
s.serve_forever()
EOF
ip netns exec ngfw-inet python3 "$WORK/server.py" "$WORK" >/dev/null 2>&1 &
PIDS+=($!)

# client NAME ADDR[:PORT] CA-FILE PATH: GET https://NAME/PATH at ADDR, trusting
# CA-FILE; prints the answer, or ERROR: reason.
cat >"$WORK/client.py" <<'EOF'
import socket, ssl, sys
name, addr, ca, path = sys.argv[1:5]
addr, _, port = addr.partition(":")
ctx = ssl.create_default_context(cafile=ca)
try:
    with socket.create_connection((addr, int(port or 443)), timeout=6) as raw:
        with ctx.wrap_socket(raw, server_hostname=name) as s:
            issuer = dict(x[0] for x in s.getpeercert()["issuer"]).get("commonName", "?")
            s.sendall(f"GET {path} HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
            data = b""
            while chunk := s.recv(4096):
                data += chunk
            print(data.decode(errors="replace").split("\r\n\r\n", 1)[-1].strip(), "| issuer:", issuer)
except Exception as e:
    print("ERROR:", type(e).__name__, e)
EOF
client() { ip netns exec ngfw-users python3 "$WORK/client.py" "$@"; }

# --- ngfwd and tlsd -----------------------------------------------------------
# The API (for the outage test's metrics) needs its key file.
echo "gate-tags tags:read $(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')" >"$WORK/keys"
in_fw "$BIN/ngfwd" -state "$WORK/state" -socket "$SOCK" -users "$WORK/users.json" -roles "$WORK/roles.json" -web-users "$WORK/web-users" -unix-accounts=false -ips-dir "" -frr "" -kea "" -ip "" \
	-tlsd "$BIN/tlsd" -decryption-ca "$WORK/ca" -decryption-policy "$WORK/policy.json" -tlsd-socket "$WORK/tlsd.sock" \
	-api-listen 127.0.0.1:8080 -api-keys "$WORK/keys" >>"$WORK/ngfwd.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 50); do fw status >/dev/null 2>&1 && break; sleep 0.1; done

start_tlsd() {
	nsenter --net=/run/netns/ngfw-fw env SSL_CERT_FILE="$WORK/testca.crt" "$BIN/tlsd" -policy "$WORK/policy.json" -ca "$WORK/ca" \
		-learned "$WORK/learned.json" -status "$WORK/tlsd.sock" -builtin ./deploy/appliance/rootfs/usr/share/sjb-os/decryption-exclusions.txt \
		>>"$WORK/tlsd.log" 2>&1 &
	TLSD_PID=$!
	for _ in $(seq 50); do [[ -S $WORK/tlsd.sock ]] && break; sleep 0.1; done
	sleep 2.5 # ngfwd's health check fills decrypt_ready
}

SYSTEM_MODE=""
[[ $MODE == observe ]] && SYSTEM_MODE="  decryption: observe"
cat >"$WORK/fw.yaml" <<EOF
system:
  hostname: fw-lab
$SYSTEM_MODE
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
  - name: denied-server
    cidr: 203.0.113.11
  - name: web-server
    cidr: 203.0.113.10
# A published server, the other way round: users reach the internet-side
# server through a port forward on the firewall's users-side address. The
# port forward translates before the decryption hand-over, so the
# decryption rule and tlsd see the server's real address and port.
nat:
  - name: fwd-https
    type: port-forward
    interface: veth-users
    protocol: tcp
    public_port: "8443"
    server: web-server
    server_port: "443"
  # Hairpin: published on the internet side, reached by users through the
  # firewall's internet-side address; decrypted like any other connection.
  - name: hairpin-https
    type: port-forward
    interface: veth-inet
    protocol: tcp
    public_port: "9443"
    server: web-server
    server_port: "443"
services:
  - name: https
    protocol: tcp
    ports: "443"
decryption_exclusions:
  - name: lab-bank
    domains: [bank.example]
decryption_rules:
  - name: users-out
    from: [users]
    to: [internet]
    service: [https]
    action: decrypt
rules:
  - name: no-denied-server
    from: [users]
    to: [internet]
    destination: [denied-server]
    action: reset
  - name: web-out
    from: [users]
    to: [internet]
    service: [https]
    action: allow
EOF
fw load "$WORK/fw.yaml" >/dev/null && fw commit -m decryption >/dev/null || { fail "commit"; exit 1; }
fw shell -c "request decryption ca generate" >/dev/null 2>&1 || fail "generate the CA"
fw shell -c "show decryption ca" | sed -n '/BEGIN CERT/,/END CERT/p' >"$WORK/sjb-ca.crt"
grep -q "BEGIN CERTIFICATE" "$WORK/sjb-ca.crt" && pass "decryption CA generated; its certificate shown by show decryption ca" || fail "CA certificate"
[[ $(stat -c %a "$WORK/ca/ca.key") == 600 ]] && pass "CA key is mode 600" || fail "CA key mode $(stat -c %a "$WORK/ca/ca.key")"
start_tlsd

# Count plaintext HTTP crossing the forward chain on the loop (what App
# Identification and the IPS see).
in_fw nft -f - <<'EOF'
table ip gate {
	chain count {
		type filter hook forward priority filter - 20; policy accept;
		iifname "sjbd-c" tcp dport 443 @ih,0,32 0x47455420 counter comment "plaintext GET on the loop"
		iifname "sjbd-c" tcp dport 443 counter comment "loop"
	}
}
EOF
plaintext() { in_fw nft list chain ip gate count | awk '/plaintext GET/ {for (i=1;i<=NF;i++) if ($i=="packets") print $(i+1)}'; }
looped() { in_fw nft list chain ip gate count | awk '/comment "loop"/ {for (i=1;i<=NF;i++) if ($i=="packets") print $(i+1)}'; }
lastlog() { grep '^ngfw-decrypt ' "$WORK/tlsd.log" | tail -1; }

sd=$(fw shell -c "show decryption")
grep -qE "state +(DECRYPTING|OBSERVING)" <<<"$sd" && pass "show decryption: $(awk '/^state/ {print $2}' <<<"$sd")" || fail "show decryption: $(grep state <<<"$sd")"

if [[ $MODE == observe ]]; then
	out=$(client shop.example 203.0.113.10 "$WORK/testca.crt" /observed)
	[[ $out == *"seen from 203.0.113.1 "*"issuer: Lab Public Root"* ]] && pass "observe: through tlsd, real certificate ($out)" || fail "observe: $out"
	lastlog | grep -q '"decision":"would-decrypt"' && pass "observe: logged would-decrypt" || fail "observe log: $(lastlog)"
	(($(plaintext) == 0 && $(looped) > 0)) && pass "observe: loop carried only ciphertext" || fail "observe: plaintext $(plaintext) looped $(looped)"
else
	out=$(client shop.example 203.0.113.10 "$WORK/sjb-ca.crt" /SJB-IPS-TEST-CRITICAL)
	[[ $out == *"seen from 203.0.113.1 path /SJB-IPS-TEST-CRITICAL"*"issuer: SJB-OS Decryption CA"* ]] && pass "decrypted: client trusts the SJB-OS CA ($out)" || fail "decrypt: $out"
	lastlog | grep -q '"decision":"decrypted".*"server_name":"shop.example"' && pass "decryption log: decrypted shop.example" || fail "log: $(lastlog)"
	(($(plaintext) > 0)) && pass "plaintext request crossed the forward chain ($(plaintext) packet)" || fail "no plaintext on the loop"

	out=$(client shop.example 10.10.1.1:8443 "$WORK/sjb-ca.crt" /published)
	[[ $out == *"path /published"*"issuer: SJB-OS Decryption CA"* ]] && pass "port forward, then decryption: translated before the hand-over ($out)" || fail "published + decrypt: $out"
	lastlog | grep -q '"decision":"decrypted".*"server_name":"shop.example"' && pass "decryption log: the forwarded connection decrypted" || fail "log: $(lastlog)"

	out=$(client shop.example 203.0.113.1:9443 "$WORK/sjb-ca.crt" /hairpin)
	[[ $out == *"path /hairpin"*"issuer: SJB-OS Decryption CA"* ]] && pass "hairpin, then decryption: users reach the internet-side port forward, decrypted ($out)" || fail "hairpin + decrypt: $out"

	out=$(client www.bank.example 203.0.113.10 "$WORK/testca.crt" /)
	[[ $out == *"issuer: Lab Public Root"* ]] && pass "excluded name keeps the server's own certificate" || fail "exclusion: $out"
	lastlog | grep -q '"decision":"excluded"' && pass "logged excluded" || fail "log: $(lastlog)"

	out=$(client app.example 203.0.113.10 "$WORK/testca.crt" /)
	[[ $out == ERROR* ]] && lastlog | grep -q '"decision":"learned"' && pass "client rejecting the certificate is learned ($out)" || fail "pinned 1st: $out $(lastlog)"
	out=$(client app.example 203.0.113.10 "$WORK/testca.crt" /)
	[[ $out == *"issuer: Lab Public Root"* ]] && pass "learned server passes through after" || fail "pinned 2nd: $out"
	grep -q app.example <<<"$(fw shell -c 'show decryption learned')" && pass "show decryption learned lists it" || fail "learned list"

	cat "$WORK/sjb-ca.crt" "$WORK/ca/untrusted.crt" >"$WORK/both.crt"
	out=$(client bad.example 203.0.113.10 "$WORK/both.crt" /)
	[[ $out == *"issuer: SJB-OS Untrusted"* ]] && pass "bad server certificate re-signed with the untrusted CA" || fail "bad cert: $out"
	out=$(client old.example 203.0.113.10 "$WORK/sjb-ca.crt" /)
	[[ $out == ERROR* ]] && pass "expired server certificate: a client trusting only the SJB-OS CA refuses it" || fail "expired: $out"

	t0=$(date +%s.%N)
	out=$(client shop.example 203.0.113.11 "$WORK/sjb-ca.crt" /)
	dt=$(python3 -c "import sys; print(round($(date +%s.%N) - $t0, 2))")
	[[ $out == ERROR* ]] && lastlog | grep -q '"decision":"blocked".*security rules' && pass "the security rules still deny decrypted traffic" || fail "deny: $out $(lastlog)"
	# 0.9.20-r04: the loop leg is reset, so the client isn't kept waiting
	# for tlsd's 5 s loop timeout.
	python3 -c "import sys; sys.exit(0 if $dt < 1.5 else 1)" && pass "a deny rule on decrypted traffic closes the client at once (${dt} s)" || fail "deny on decrypted traffic took ${dt} s (want under 1.5 s)"

	out=$(ip netns exec ngfw-users python3 -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1); s.sendto(b"x", ("203.0.113.10", 443)); print("sent")')
	grep -qE 'packets [1-9].*quic' <<<"$(in_fw nft list chain inet ngfw decrypt)" && pass "QUIC dropped for decrypted traffic" || fail "QUIC not dropped"

	# 0.9.20-r04: a client that hangs up mid-handshake (no certificate alert;
	# a timed-out client does that too) isn't taken for a pinned app at once.
	# Two such handshakes leave the server decrypted; the third learns it,
	# for that client only.
	abandon() { ip netns exec ngfw-users python3 -c '
import socket, ssl
ctx = ssl.create_default_context(); i, o = ssl.MemoryBIO(), ssl.MemoryBIO()
tls = ctx.wrap_bio(i, o, server_hostname="shop.example")
try: tls.do_handshake()
except ssl.SSLWantReadError: pass
s = socket.create_connection(("203.0.113.10", 443), timeout=5); s.sendall(o.read())
try: s.recv(1)
except Exception: pass
s.close()'; }
	for n in 1 2; do
		abandon; sleep 0.5
		lastlog | grep -q '"decision":"failed".*abandoned' || fail "abandoned handshake $n not logged as failed: $(lastlog)"
		out=$(client shop.example 203.0.113.10 "$WORK/sjb-ca.crt" /)
		[[ $out == *"issuer: SJB-OS"* ]] && pass "after $n abandoned handshake(s) the server is still decrypted" || fail "abandoned $n: $out $(lastlog)"
	done
	abandon; sleep 0.5
	lastlog | grep -q '"decision":"learned".*abandoned the TLS handshake 3 times' && pass "the third abandoned handshake learns it" || fail "third abandon: $(lastlog)"
	learned=$(fw shell -c 'show decryption learned')
	grep -qE '^10\.10\.1\.10 +shop\.example' <<<"$learned" && pass "learned for that client only (show decryption learned names it)" || fail "learned list: $learned"
	fw shell -c 'request decryption learned clear' >/dev/null
fi

# ngfwd checks tlsd every 2 s; each check's connection must close (0.9.20-r02:
# they were left open, thousands a day, until tlsd hit its limits). tlsd's
# socket count stays flat over five checks and more.
socks() { find /proc/"$TLSD_PID"/fd -lname 'socket:*' 2>/dev/null | wc -l; }
s1=$(socks); sleep 12; s2=$(socks)
((s2 - s1 <= 1)) && pass "ngfwd's health checks close their tlsd connections (tlsd sockets $s1 -> $s2 over 12 s)" ||
	fail "tlsd connections pile up: sockets $s1 -> $s2 over 12 s"

# --- a policy commit while a decrypted connection streams --------------------------
# A commit that changes the policy has established connections re-evaluated
# (a recheck label, 0.9.19-r02; before, a conntrack flush, which cut both of
# these). A decrypted connection through tlsd and a routed one must survive
# it while the rules still allow them.
cat "$WORK/testca.crt" "$WORK/sjb-ca.crt" >"$WORK/both-cas.crt"
le() { python3 -c 'import sys; sys.exit(0 if sys.argv[1] and float(sys.argv[1]) <= float(sys.argv[2]) else 1)' "$1" "$2" 2>/dev/null; }
cat >"$WORK/stream.py" <<'PY'
import socket, ssl, sys, time
ctx = ssl.create_default_context(cafile=sys.argv[1]); dur = float(sys.argv[2])
t0, lines, last, buf, end = time.time(), 0, None, b"", "?"
try:
    with socket.create_connection(("203.0.113.10", 443), timeout=5) as raw, ctx.wrap_socket(raw, server_hostname="shop.example") as s:
        s.sendall(b"GET /stream HTTP/1.0\r\nHost: shop.example\r\n\r\n"); s.settimeout(5); end = "still-open"
        while time.time() - t0 < dur:
            c = s.recv(4096)
            if not c:
                end = "eof"; break
            buf += c
            if buf.count(b"\n") > lines:
                lines, last = buf.count(b"\n"), time.time()
except Exception as e:
    end = "error:" + type(e).__name__
print(lines, round((last or t0) - t0, 2), end)
PY
ip netns exec ngfw-users python3 "$WORK/stream.py" "$WORK/both-cas.crt" 14 >"$WORK/stream.out" 2>&1 &
SP=$!
sleep 4
cp "$WORK/fw.yaml" "$WORK/fw-commit.yaml"
cat >>"$WORK/fw-commit.yaml" <<'EOF'
  - name: extra-for-the-commit-test
    from: [users]
    to: [internet]
    destination: [denied-server]
    action: deny
EOF
tc=$(date +%s.%N)
fw load "$WORK/fw-commit.yaml" >/dev/null && fw commit -m "policy change while streaming" >/dev/null || fail "commit while streaming"
wait $SP
read -r sl slast send <"$WORK/stream.out"
# Lines arrive every 100 ms: a connection that survived has its last line
# near the end (14 s) and is still open.
[[ $send == still-open ]] && le 12.5 "$slast" &&
	pass "a policy commit while a decrypted connection streams: it carries on (${sl} lines, the last at ${slast} s of 14)" ||
	fail "a policy commit cut the decrypted stream: $(cat "$WORK/stream.out") (the commit at $(echo "$tc" | cut -c1-14))"
fw load "$WORK/fw.yaml" >/dev/null && fw commit -m "back" >/dev/null

# --- tlsd outage under load (lab/gate-decrypt-outage.sh) -------------------------
. ./lab/gate-decrypt-outage.sh

# --- fail-open ---------------------------------------------------------------
kill $TLSD_PID; wait $TLSD_PID 2>/dev/null; TLSD_PID=
sleep 3
out=$(client shop.example 203.0.113.10 "$WORK/testca.crt" /direct)
[[ $out == *"seen from 10.10.1.10 path /direct"* ]] && pass "tlsd down: traffic passes undecrypted (fail-open)" || fail "fail-open: $out"
grep -q "UNAVAILABLE" <<<"$(fw shell -c 'show decryption')" && pass "show decryption says unavailable" || fail "state while down"
start_tlsd
out=$(client shop.example 203.0.113.10 "$WORK/testca.crt" /back)
[[ $out == *"seen from 203.0.113.1 "* ]] || [[ $MODE != observe && $out == ERROR* ]] && pass "tlsd back: connections handed to it again" || fail "back: $out"

# --- decryption off ------------------------------------------------------------
sed -i 's/^  hostname: fw-lab/  hostname: fw-lab\n  decryption: "off"/; /^  decryption: observe/d' "$WORK/fw.yaml"
fw load "$WORK/fw.yaml" >/dev/null && fw commit -m off >/dev/null
grep -q "chain decrypt " <<<"$(in_fw nft list table inet ngfw)" && fail "decrypt chain still there" || pass "decryption off: no hand-over chain"

# The same commit while a routed (undecrypted) connection streams.
ip netns exec ngfw-users python3 "$WORK/stream.py" "$WORK/both-cas.crt" 14 >"$WORK/stream.out" 2>&1 &
SP=$!
sleep 4
sed -i 's/^  hostname: fw-lab/  hostname: fw-lab\n  decryption: "off"/; /^  decryption: observe/d' "$WORK/fw-commit.yaml"
fw load "$WORK/fw-commit.yaml" >/dev/null && fw commit -m "policy change while streaming, routed" >/dev/null || fail "commit while streaming (routed)"
wait $SP
read -r sl slast send <"$WORK/stream.out"
[[ $send == still-open ]] && le 12.5 "$slast" &&
	pass "a policy commit while a routed connection streams: it carries on (${sl} lines, the last at ${slast} s of 14)" ||
	fail "a policy commit cut the routed stream: $(cat "$WORK/stream.out")"

echo
((FAILS == 0)) && echo "decryption gate: all checks passed" || echo "decryption gate: $FAILS failed"
exit $((FAILS > 0))
