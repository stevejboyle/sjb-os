#!/usr/bin/env bash
# ips-nic-test.sh: two focused checks on an image, in QEMU (test tooling;
# not shipped). Lighter than boot-test.sh:
#
#  1. IPS blocks are kept for good (0.9.20-r03): a connection the IPS blocks
#     gets conntrack label 2 and stays dropped after a commit that would
#     let it through: (a) its rule's profile changed to alert only, (b) the
#     IPS profile taken off the rule altogether.
#  2. A vNIC added while the VM runs (QEMU monitor device_add) is named nic3
#     within about 10 seconds (0.9.20-r04), and works as an interface of its
#     own: zone, address, link up, traffic.
#
# Needs qemu-system-x86_64, ssh and python3 (nix shell nixpkgs#qemu).
#
#   deploy/appliance/ips-nic-test.sh build/appliance/sjb-os-<v>.raw [NEW.upgrade]
#
# With NEW.upgrade, the image is upgraded to it first (a revision on the
# last released image) and the checks test the new version.
set -uo pipefail
IMG=${1:?usage: ips-nic-test.sh DISK.raw [NEW.upgrade]}
NEWBUNDLE=${2:-}
SRC=$(cd "$(dirname "$0")/../.." && pwd)
SSH_PORT=${SSH_PORT:-2622}
WORK=$(mktemp -d)
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS  $*"; }
bad() { fail=$((fail + 1)); echo "FAIL  $*"; }

ssh-keygen -q -t ed25519 -N '' -C sjb-ips-nic-test -f "$WORK/root_key"
PW=$(LC_ALL=C tr -dc 'A-HJ-NP-Za-km-z2-9' </dev/urandom | head -c 16)
qemu-system-x86_64 -m 6144 -smp 2 -cpu max -display none -serial "file:$WORK/console.log" \
	-monitor "unix:$WORK/monitor,server,nowait" \
	-fw_cfg "name=opt/sjb/root_ssh_key,file=$WORK/root_key.pub" -fw_cfg "name=opt/sjb/root_password,string=$PW" \
	-device pvscsi,id=scsi0 -drive "file=$IMG,format=raw,if=none,id=d0,snapshot=on" -device scsi-hd,drive=d0,bus=scsi0.0 \
	-netdev "user,id=mgmt,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22" -device vmxnet3,netdev=mgmt,addr=0x10 \
	-netdev user,id=inside,restrict=on,net=10.99.0.0/24 -device vmxnet3,netdev=inside,addr=0x11 \
	-netdev user,id=outside,net=10.98.0.0/24 -device vmxnet3,netdev=outside,addr=0x12 &
QEMU=$!
trap 'kill $QEMU 2>/dev/null; rm -rf "$WORK"' EXIT
for _ in $(seq 600); do grep -q 'SJB-OS ready' "$WORK/console.log" 2>/dev/null && break; kill -0 $QEMU 2>/dev/null || { echo "qemu exited"; exit 1; }; sleep 1; done
SSHOPTS=(-q -p "$SSH_PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=30 -i "$WORK/root_key" -o IdentitiesOnly=yes -o BatchMode=yes)
r() { local rc; for _ in 1 2 3 4 5; do ssh "${SSHOPTS[@]}" root@127.0.0.1 "$@"; rc=$?; ((rc != 255)) && return $rc; sleep 3; done; return $rc; }
cli() { r 'fwctl shell' <<<"$1"$'\nexit\nexit\n' 2>&1; }
qmon() { python3 -c 'import socket,sys,time
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); time.sleep(0.5); s.recv(65536)
s.sendall((sys.argv[2]+"\n").encode()); time.sleep(1.5); print(s.recv(65536).decode(errors="replace"))' "$WORK/monitor" "$1"; }
for _ in $(seq 40); do r true && break; sleep 3; done
for _ in $(seq 120); do [[ $(r 'systemctl is-active ngfwd') == active ]] && break; sleep 3; done
BASEV=$(r cat /etc/ngfw-version)
echo "SJB-OS $BASEV"
if [[ -n $NEWBUNDLE ]]; then
	r 'cat > /tmp/new.upgrade' <"$NEWBUNDLE"
	out=$(r fwctl upgrade apply /tmp/new.upgrade 2>&1)
	for _ in $(seq 120); do [[ $(r 'systemctl is-active ngfwd') == active ]] && break; sleep 3; done
	NEWV=$(r cat /etc/ngfw-version)
	[[ $NEWV != "$BASEV" && $out == *"is running"* ]] &&
		ok "upgraded $BASEV in place to $NEWV; the checks below test $NEWV" || { bad "upgrade: ${out: -400}"; exit 1; }
	r 'rm -f /tmp/new.upgrade'
fi

# --- 1. IPS blocks kept for good ---------------------------------------------
# Client 10.83.0.2 and server 10.84.0.2 on either side, the boot test's
# traffic helper as the server (an echo server on 9099).
r 'set -e
	ip link add ip1 type veth peer name ipc0; ip addr add 10.83.0.1/24 dev ip1; ip link set ip1 up
	ip link add ip2 type veth peer name ips0; ip addr add 10.84.0.1/24 dev ip2; ip link set ip2 up
	ip netns add ipc; ip link set ipc0 netns ipc; ip -n ipc addr add 10.83.0.2/24 dev ipc0
	ip -n ipc link set ipc0 up; ip -n ipc link set lo up; ip -n ipc route add default via 10.83.0.1
	ip netns add ipsrv; ip link set ips0 netns ipsrv; ip -n ipsrv addr add 10.84.0.2/24 dev ips0
	ip -n ipsrv link set ips0 up; ip -n ipsrv link set lo up; ip -n ipsrv route add default via 10.84.0.1
	cat > /root/ips-traffic.py' <"$SRC/deploy/appliance/boot-ips-traffic.py"
r 'nohup ip netns exec ipsrv python3 /root/ips-traffic.py server >/dev/null 2>&1 &'
# A client holding one connection: a line echoed, the test signature (no
# echo: blocked), then, once /root/go-N exists (after the commit), one more
# line. Results in /root/held-N.txt.
r 'cat > /root/held.py' <<'EOF'
import os, socket, sys, time
n, port = sys.argv[1], int(sys.argv[2])
out = open(f"/root/held-{n}.txt", "w")
def say(*a):
    out.write(" ".join(map(str, a)) + "\n"); out.flush()
def echo(s, data):
    try:
        s.sendall(data)
        return "echoed" if s.recv(256) else "closed"
    except OSError as e:
        return "no-echo" if isinstance(e, socket.timeout) else "error:" + type(e).__name__
s = socket.socket(); s.settimeout(5)
s.bind(("10.83.0.2", port)); s.connect(("10.84.0.2", 9099))
say("before", echo(s, b"hello\n"))
say("signature", echo(s, b"SJB-IPS-TEST-CRITICAL\n"))
for _ in range(600):
    if os.path.exists(f"/root/go-{n}"): break
    time.sleep(1)
time.sleep(1)
say("after-commit", echo(s, b"hello again\n"))
EOF
out=$(cli $'configure\nset zone ipscli\nset zone ipssrv\nset interface ip1 zone ipscli address 10.83.0.1/24\nset interface ip2 zone ipssrv address 10.84.0.1/24\nset ips-profile lax critical alert major alert minor alert informational alert\nset rule ips-test from ipscli to ipssrv action allow ips-profile default\ncommit -m "ips-nic-test: ips"')
[[ $out == *"committed revision"* ]] || bad "ips commit: ${out: -300}"
for _ in $(seq 150); do
	n=$(cli 'show ips' | grep -oE 'running, [0-9]+ signatures loaded' | grep -oE '[0-9]+')
	[[ ${n:-0} -gt 10000 ]] && break
	sleep 4
done
[[ ${n:-0} -gt 10000 ]] && ok "IPS running with $n signatures" || bad "IPS never loaded: $(cli 'show ips' | tail -5)"
plain=$(r 'ip netns exec ipc python3 /root/ips-traffic.py stream 10.84.0.2 10.83.0.2 3')
[[ $plain == 3 ]] && ok "allowed traffic flows (3 of 3 lines echoed)" || bad "plain stream: $plain"
r 'grep -q "^2 " /etc/xtables/connlabel.conf || echo "2 sjb-ips-blocked" >>/etc/xtables/connlabel.conf'

held() { # N PORT COMMIT-SCRIPT LABEL
	local n=$1 port=$2 res lab
	r "rm -f /root/go-$n /root/held-$n.txt; nohup ip netns exec ipc python3 /root/held.py $n $port >/dev/null 2>&1 &"
	for _ in $(seq 30); do [[ $(r "grep -c . /root/held-$n.txt 2>/dev/null") == 2 ]] && break; sleep 1; done
	res=$(r "cat /root/held-$n.txt")
	lab=$(r "conntrack -L -p tcp --sport $port -o labels 2>/dev/null")
	[[ $res == *"before echoed"*"signature no-echo"* ]] && ok "$4: the connection worked, then the test signature was blocked" ||
		bad "$4: before the commit: $res"
	[[ $lab == *sjb-ips-blocked* ]] && ok "$4: the blocked connection carries label 2 (sjb-ips-blocked)" || bad "$4: labels: $lab"
	out=$(cli "$3")
	[[ $out == *"committed revision"* ]] || bad "$4: commit: ${out: -300}"
	sleep 3
	r "touch /root/go-$n"
	for _ in $(seq 20); do [[ $(r "grep -c . /root/held-$n.txt") == 3 ]] && break; sleep 1; done
	res=$(r "cat /root/held-$n.txt")
	lab=$(r "conntrack -L -p tcp --sport $port -o labels 2>/dev/null")
	[[ $res == *"after-commit no-echo"* || $res == *"after-commit error"* ]] &&
		ok "$4: after the commit the connection is still dropped ($(tail -1 <<<"$res"))" || bad "$4: after the commit: $res"
	[[ -z $lab || $lab == *sjb-ips-blocked* ]] && ok "$4: label 2 still set (or the entry gone)" || bad "$4: labels after: $lab"
	# A new connection gets through, so the commit really allows it.
	plain=$(r 'ip netns exec ipc python3 /root/ips-traffic.py stream 10.84.0.2 10.83.0.2 2')
	[[ $plain == 2 ]] && ok "$4: a new connection under the new policy flows" || bad "$4: new connection: $plain"
}
held a 41001 $'configure\nset rule ips-test ips-profile lax\ncommit -m "ips-nic-test: alert only"' "profile changed to alert only"
out=$(cli $'configure\nset rule ips-test ips-profile default\ncommit -m "ips-nic-test: default again"')
[[ $out == *"committed revision"* ]] || bad "back to the default profile: ${out: -300}"
sleep 20 # Suricata reloads its rules file
held b 41002 $'configure\ndelete rule ips-test ips-profile\ncommit -m "ips-nic-test: no ips profile"' "IPS profile taken off the rule"
cli $'configure\ndelete rule ips-test\ndelete interface ip1\ndelete interface ip2\ndelete zone ipscli\ndelete zone ipssrv\ndelete ips-profile lax\ncommit -m "ips-nic-test: cleanup"' >/dev/null

# --- 2. A vNIC added while running ---------------------------------------------
# On its own slirp network (10.96.0.0/24); reachability is a TCP connection to
# the slirp gateway, which slirp hands to this host's SSH_PORT, so the
# appliance's own sshd answers (as in boot-test.sh's bond check).
before=$(r 'ls /sys/class/net | grep -c "^nic"')
qmon "netdev_add user,id=hot3,net=10.96.0.0/24" >/dev/null
qmon "device_add vmxnet3,netdev=hot3,id=hotnic,addr=0x13" >/dev/null
t0=$(date +%s)
for _ in $(seq 40); do r 'test -e /sys/class/net/nic3' && break; sleep 1; done
dt=$(($(date +%s) - t0))
link=$(r 'ip -o link show nic3; cat /etc/systemd/network/10-nic3.link 2>/dev/null')
[[ $before == 0 && $link == *"nic3:"* && $link == *MACAddress=* && $dt -le 20 ]] &&
	ok "a vNIC added while running was named nic3 in ${dt}s, kept by MAC in 10-nic3.link" || bad "naming (${dt}s, nic before $before): $link"
[[ $link != *",UP"* ]] && ok "unused, nic3 is kept down" || bad "nic3 not down while unused: $link"
out=$(cli $'configure\nset zone hotz\nset interface nic3 zone hotz address 10.96.0.15/24\ncommit -m "ips-nic-test: nic3"')
[[ $out == *"committed revision"* ]] || bad "nic3 commit: ${out: -300}"
for _ in $(seq 20); do [[ $(r 'ip -4 -br addr show nic3') == *10.96.0.15/24* ]] && break; sleep 1; done
st=$(r 'ip -4 -br addr show nic3')
[[ $st == *UP*10.96.0.15/24* ]] && ok "nic3 up with 10.96.0.15/24: $st" || bad "nic3 state: $st"
bt=$(r "timeout 8 bash -c 'exec 3<>/dev/tcp/10.96.0.2/$SSH_PORT; head -c 7 <&3'" 2>/dev/null)
[[ $bt == SSH-2.0 ]] && ok "traffic flows through nic3 (TCP via its network's gateway)" || bad "nic3 traffic: [$bt]"
sh=$(cli 'show interfaces')
grep -q 'nic3' <<<"$sh" && ok "show interfaces lists nic3: $(grep nic3 <<<"$sh" | head -1 | tr -s ' ')" || bad "show interfaces: $sh"
out=$(cli $'configure\ndelete interface nic3\ndelete zone hotz\ncommit -m "ips-nic-test: nic3 removed"')
for _ in $(seq 20); do [[ $(r 'ip -o link show nic3') != *",UP"* ]] && break; sleep 1; done
[[ $(r 'ip -o link show nic3') != *",UP"* ]] && ok "taken out of the config, nic3 goes down again" || bad "nic3 still up: $(r 'ip -o link show nic3')"

echo "ips-nic-test: $pass passed, $fail failed"
((fail == 0))
