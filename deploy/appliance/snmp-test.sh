#!/usr/bin/env bash
# snmp-test.sh: a focused check of SJB-OS-MIB on an image, in QEMU (test
# tooling; not shipped). Lighter than boot-test.sh's SNMP part: it boots
# the image, turns SNMP v3 on, and checks the MIB's subtree, names and the
# agent's config (a trap receiver is set, so the trap monitors are in it;
# nothing listens for the traps). Needs qemu-system-x86_64, ssh and net-snmp's tools
# (nix shell nixpkgs#qemu nixpkgs#net-snmp).
#
#   deploy/appliance/snmp-test.sh build/appliance/sjb-os-<v>.raw
set -uo pipefail
IMG=${1:?usage: snmp-test.sh DISK.raw}
SRC=$(cd "$(dirname "$0")/../.." && pwd)
MIBDIR=$SRC/deploy/appliance/rootfs/usr/share/sjb-os/mibs
BASE=.1.3.6.1.4.1.67878.1
OLD=.1.3.6.1.4.1.8072.9999.9999.7
SSH_PORT=${SSH_PORT:-2522} SNMP_PORT=${SNMP_PORT:-18261}
WORK=$(mktemp -d)
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS  $*"; }
bad() { fail=$((fail + 1)); echo "FAIL  $*"; }

ssh-keygen -q -t ed25519 -N '' -C sjb-snmp-test -f "$WORK/root_key"
PW=$(LC_ALL=C tr -dc 'A-HJ-NP-Za-km-z2-9' </dev/urandom | head -c 16)
qemu-system-x86_64 -m 4096 -smp 2 -cpu max -display none -serial "file:$WORK/console.log" \
	-fw_cfg "name=opt/sjb/root_ssh_key,file=$WORK/root_key.pub" -fw_cfg "name=opt/sjb/root_password,string=$PW" \
	-device pvscsi,id=scsi0 -drive "file=$IMG,format=raw,if=none,id=d0,snapshot=on" -device scsi-hd,drive=d0,bus=scsi0.0 \
	-netdev "user,id=mgmt,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22,hostfwd=udp:127.0.0.1:$SNMP_PORT-:161" -device vmxnet3,netdev=mgmt,addr=0x10 \
	-netdev user,id=inside,restrict=on,net=10.99.0.0/24 -device vmxnet3,netdev=inside,addr=0x11 \
	-netdev user,id=outside,net=10.98.0.0/24 -device vmxnet3,netdev=outside,addr=0x12 &
QEMU=$!
trap 'kill $QEMU 2>/dev/null; rm -rf "$WORK"' EXIT
for _ in $(seq 600); do grep -q 'SJB-OS ready' "$WORK/console.log" 2>/dev/null && break; kill -0 $QEMU 2>/dev/null || { echo "qemu exited"; exit 1; }; sleep 1; done
SSHOPTS=(-q -p "$SSH_PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=30 -i "$WORK/root_key" -o IdentitiesOnly=yes -o BatchMode=yes)
r() { local rc; for _ in 1 2 3 4 5; do ssh "${SSHOPTS[@]}" root@127.0.0.1 "$@"; rc=$?; ((rc != 255)) && return $rc; sleep 3; done; return $rc; }
for _ in $(seq 40); do r true && break; sleep 3; done
for _ in $(seq 120); do [[ $(r 'systemctl is-active ngfwd') == active ]] && break; sleep 3; done
V=$(r cat /etc/ngfw-version)
echo "SJB-OS $V"

A=$(LC_ALL=C tr -dc 'a-zA-Z0-9' </dev/urandom | head -c 16) P=$(LC_ALL=C tr -dc 'a-zA-Z0-9' </dev/urandom | head -c 16)
out=$(r 'fwctl shell' <<<$'request snmp credential add st-nms v3 auth sha256 priv aes\n'"$A"$'\n'"$A"$'\n'"$P"$'\n'"$P"$'\nexit\n' 2>&1)
[[ $out == *"credential st-nms added"* ]] || bad "credential: ${out: -200}"
out=$(r 'fwctl shell' <<<$'configure\nset snmp enabled on\nset snmp v3-users st-nms\nset snmp managers 10.0.2.2\nset snmp-trap-receiver st-trapd address 10.0.2.2 port 16299 credential st-nms\ncommit -m "snmp-test"\nexit\nexit\n' 2>&1)
for _ in $(seq 30); do [[ $(r 'systemctl is-active snmpd') == active ]] && break; sleep 1; done
[[ $out == *"committed revision"* && $(r 'systemctl is-active snmpd') == active ]] && ok "SNMP on (v3 authPriv), snmpd running" || bad "snmp on: ${out: -300}"

V3=(-v3 -u st-nms -l authPriv -a SHA-256 -A "$A" -x AES -X "$P" -t 3 -r 1)
AG=127.0.0.1:$SNMP_PORT
for _ in $(seq 30); do got=$(snmpget "${V3[@]}" -Oqv "$AG" $BASE.1.1.0 2>/dev/null) && [[ $got == *"$V"* ]] && break; sleep 2; done
[[ $got == *"$V"* ]] && ok "sjbVersion at $BASE.1.1.0 is $got" || bad "sjbVersion at $BASE.1.1.0: '$got'"
w=$(snmpwalk "${V3[@]}" -On "$AG" $BASE 2>&1)
n=$(grep -c "^$BASE\." <<<"$w")
[[ $n -gt 20 && $w == *"$BASE.1.4.0 = INTEGER: 1"* ]] && ok "walking $BASE: $n objects, sjbNgfwdUp = 1" || bad "walk: $n objects: ${w:0:300}"
names=$(snmpwalk "${V3[@]}" -M "+$MIBDIR" -m +SJB-OS-MIB "$AG" SJB-OS-MIB::sjbSystem 2>&1)
[[ $names == *"SJB-OS-MIB::sjbVersion.0"* && $names == *"SJB-OS-MIB::sjbNgfwdUp.0"* ]] && ok "the shipped MIB names them (SJB-OS-MIB::sjbVersion.0, ...)" || bad "names: ${names:0:300}"
oldw=$(snmpwalk "${V3[@]}" -On "$AG" $OLD 2>&1)
[[ $oldw != *"$OLD."*"="* ]] && ok "the old prefix $OLD answers nothing" || bad "old prefix still answers: ${oldw:0:200}"
conf=$(r 'grep -E "pass_persist|^monitor" /etc/snmp/snmpd.conf')
[[ $conf == *"pass_persist $BASE "* && $conf != *8072.9999* && $(grep -c "$BASE" <<<"$conf") -ge 4 ]] && ok "snmpd.conf serves $BASE and its trap monitors use it" || bad "snmpd.conf: $conf"
m=$(r 'grep -c "enterprises 67878" /usr/share/sjb-os/mibs/SJB-OS-MIB.txt')
[[ $m -ge 1 ]] && ok "the appliance's MIB file is the new one" || bad "appliance MIB file: $m"

echo "snmp-test: $pass passed, $fail failed"
((fail == 0))
