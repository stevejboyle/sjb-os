# SJB-OS appliance guide

This reference covers SJB-OS 1.0.0-r00 for isolated labs. Do not rely on it
to protect production systems. See the [project overview](../../README.md)
for the experiment and the [test record](../../docs/effort-log.md#release-verification)
for release evidence.

SJB-OS (Stops Junk at the Border) is a
firewall packaged as a VMware OVA, and that is the only supported way to run
it. The VM is Debian 13 with ngfwd, nftables and open-vm-tools: 3 vmxnet3
NICs, 2 vCPU, 6 GB RAM, 20 GB disk (from 0.9.18; earlier OVAs had 2 GB
and 8 GB). It needs 4 GB of RAM to use the IPS, and 6 GB to run the IPS and
TLS decryption together (see [Memory](#memory)). A VM deployed from an
older OVA keeps its size until you change it in ESXi; see
[Disk](#disk) for growing its disk.

## Before you start

- The OVA from [Releases](https://github.com/stevejboyle/sjb-os/releases),
  checked against its `.sha256` file.
- vSphere 8.0 Update 1 or later (ESXi host, standalone or under vCenter). The
  OVA uses virtual hardware version 20 and the Debian 12 64-bit guest type.
- Three port groups (new or existing):

  | Network | Adapter | Purpose |
  | --- | --- | --- |
  | mgmt | Network adapter 1 | Web UI, SSH and the tag API. Never filtered by policy. |
  | inside | Network adapter 2 | Protected zone. Clients use the firewall as their gateway. |
  | outside | Network adapter 3 | Upstream / internet. Inside traffic is NATed to this address. |

- Inside should be an isolated port group: the firewall must be the only way
  out of it.
- To use VLAN subinterfaces (see [VRFs and VLANs](#vrfs-and-vlans)), set the
  inside and/or outside port group's VLAN ID to 4095 (VLAN trunking, "virtual
  guest tagging"), so tagged frames reach the VM.
- Inside clients need an address in the inside subnet, the firewall's inside
  IP as gateway (10.10.1.1 by default), and a DNS server: set them statically,
  or have the firewall hand them out (see [DHCP server](#dhcp-server)). The
  appliance doesn't run DNS.

## Deploy

1. **Deploy OVF Template** in vCenter or the ESXi Host Client and select the
   `.ova` file.
2. **Map the networks** as in the table above. Keep the adapter order: first
   boot names the NICs mgmt, inside, outside by it.
3. **Settings.** vCenter shows them in the deployment wizard. Standalone ESXi
   does not pass wizard settings to the VM; instead, before first power-on,
   add them under *Edit Settings → VM Options → Advanced → Configuration
   Parameters* as `guestinfo.ngfw.<key>`, e.g. `guestinfo.ngfw.mgmt_ip` =
   `192.168.10.20/24`. Anything you leave out takes the default.

   | Key | Default | Notes |
   | --- | --- | --- |
   | hostname | sjb-fw | Change it later with `set system hostname NAME` and commit: the prompt, web UI and console follow (0.9.9-r08 and later) |
   | admin_password | generated | `admin`'s one password (SSH, console, web UI), 10+ characters; shown on the VM console until you change it. A shorter one is replaced by a generated one |
   | admin_ssh_key | none | Public key for user `admin` |
   | root_ssh_key | none | Public key that may log in as root over SSH, for recovery. None: root has no SSH access. No key ships with SJB-OS |
   | root_password | none | Root's VMware console password, 10+ characters (never accepted over SSH). None: root's console login is locked |
   | mgmt_ip | DHCP | CIDR, e.g. 192.168.10.20/24 |
   | mgmt_gateway, mgmt_dns | none / from DHCP | Used for management traffic only |
   | inside_ip | 10.10.1.1/24 | The inside clients' gateway |
   | outside_ip | DHCP | CIDR |
   | outside_gateway, outside_dns | none / from DHCP | Default route for forwarded traffic |

   Settings apply once, at first boot. To change them later, redeploy.
4. **Power on** and open the console. Within a minute or two it shows a
   the SJB-OS mark, each NIC's MAC and address, the ruleset revision, the web UI
   address and "SJB-OS ready: standing guard at the border." Check the MACs against the
   adapters in vSphere.
5. **Open the web UI** at `https://<mgmt-ip>/` and log in as `admin` with the
   password from the console. The certificate is self-signed, so the browser
   warns once.

## What first boot sets up

- NICs renamed `mgmt`, `inside`, `outside` and pinned to their MACs.
- Management in its own routing table (VRF `vrf-mgmt`), so a mgmt gateway
  never carries forwarded traffic. The web UI, SSH and the tag API answer
  only on mgmt.
- User `admin`, the permanent superuser, whose login (SSH and console) is
  the SJB-OS CLI, not a Unix shell, and who has no sudo. SSH host keys, a
  self-signed TLS certificate (web UI and tag API; replace it with your own,
  see [Management certificate](#management-certificate)), a tag API key, and one
  password for `admin` that works for SSH, the console and the web UI. Add
  more users, each with a role, later (see [Users and roles](#users-and-roles)).
- Root: only what you set at deploy time, `root_ssh_key` and/or
  `root_password` (see [Root access](#root-access)). Nothing else can log
  in as root.
- A starter policy committed as revision 1 (`/etc/ngfw/initial.yaml`):
  - inside may reach outside, NATed to the outside address
  - hosts tagged `quarantine` are blocked
  - everything else between zones is denied
- Inside and outside can ping the firewall but reach no service on it.
- The firewall rules load before any interface comes up, on every boot.

## Web UI

![Security policy table showing ordered rules, zones, applications and actions](../../docs/security-policy.png)

*Security policy in a development build. The examples use sample data.*


`https://<mgmt-ip>/`, user `admin`. Everything `fwctl` does, with forms:

- **Dashboard:** running revision, rule and object counts, quarantined hosts,
  interfaces and addresses, and **Activity** charts for the last hour, day
  or week (the choice is remembered; they refresh every 30 seconds):
  - **Throughput:** traffic received on each data interface over time
    (outside's is your downloads, inside's your uploads); hover for in and
    out at any point.
  - **Top applications:** bytes and connections per application.
  - **Threats:** IPS matches over time by severity, blocked and alerted
    totals, and the top signatures (click one for its Threat log entries).
  - **Top hosts:** the busiest addresses by bytes, with connections and
    threats from each (click one for its Traffic log entries).

  ngfwd takes a sample every minute and keeps a week, so the charts fill in
  over the first minutes after an upgrade. Applications and hosts count all
  forwarded traffic (App Identification on), when connections end; threats count what
  the IPS logs. `show statistics [1h|24h|7d]` in the CLI shows the same.
The menu groups the pages: **Security** (Policy, NAT, Objects, Applications,
IPS, Tags), **Networking** (Interfaces, Routing, DHCP) and **System** (Logs,
Log forwarding, Revisions, Backup, Certificate, Administration).

- **Policy, NAT, Objects, Interfaces:** add, edit, delete and reorder security
  rules, NAT (port forwarding, static NAT, source NAT, with live connection
  counts), addresses, address groups (static or tag-based),
  services, zones, interfaces and static routes. Edits go to the candidate config and are
  validated as you save; a bar at the top shows there are uncommitted
  changes, with the diff, Discard and Commit.
- **Commit:** the auto-rollback timer is on by default (5 minutes). A bar
  counts down until you press Confirm; if you don't, the previous revision
  comes back on its own. The timer survives an ngfwd restart or a reboot:
  if the deadline passed meanwhile, the rollback happens as ngfwd starts.
  Upgrades wait until nothing is pending.
- **Tags:** register and unregister hosts, with expiry. Applies at once, no
  commit.
- **Revisions:** every commit with its author (`web:alice` from the UI,
  `cli:alice` from the CLI: the firewall records who was logged in, not what
  a client claims), view the config of any revision, roll back.
- **Logs:** the data-plane (traffic) and management (system) logs; see
  [Logs](#logs).
- **Log forwarding:** syslog servers (a SIEM) the logs go to, with their
  status and a test button; see
  [Forwarding logs to a SIEM](#forwarding-logs-to-a-siem).
- **Backup:** download a backup, restore one; see
  [Backing up and restoring the configuration](#backing-up-and-restoring-the-configuration).
- **Certificate:** the web UI and tag API certificate: import your own, or
  go back to self-signed; see [Management certificate](#management-certificate).
- **Administration:** upgrades (below).
- **Users** and **Roles** (superusers): see [Users and roles](#users-and-roles).
- **My account** (top right): your password, your SSH keys and what your
  role allows.

Each user has one password for the web UI, SSH and the console. Change
yours on My account or with `passwd` in the CLI; either changes all three.
Five wrong passwords in a row lock the account for 15 minutes; after five
wrong passwords from one address, logins from it are also refused for a
while (15 seconds, doubling up to 15 minutes). Sessions end after 8 hours
idle, when ngfwd restarts, and at once when the user is disabled, deleted
or has their password changed. Pages and buttons your role can't use are
hidden; the firewall refuses those calls anyway.

Saving from the UI rewrites the candidate YAML, so comments in it are not
kept.

## Management certificate

The web UI (port 443) and the tag API (port 8443) present one certificate.
First boot makes it self-signed, so browsers warn and API clients need
`curl -k`. To stop that, import a certificate your clients trust, for
example one your lab CA issues for the firewall's name or management
address:

- **Web UI:** System → **Certificate**: paste (or load from files) the
  certificate, then the intermediates that issued it in order (not the
  root), and its private key.
- **CLI:** `request management-certificate import`, then paste the same,
  as the prompts ask (finish the certificates with a line `end`).

The firewall checks that the certificate comes first and each intermediate
signed the one before it, that the key belongs to it and isn't encrypted,
that it is ECDSA or RSA of 2048 bits or more, that it is valid now, and
that it is for a server (not a CA; server authentication allowed). It
warns, but accepts it, when it names neither the hostname nor the
management address, when no chain was given for a certificate a CA issued,
or when it expires within 30 days.

New connections get the new certificate at once, with no restart. Open
ones, including the page you imported from, keep the old one until they
reconnect, so the import never cuts you off. If a client doesn't trust it,
a new tab shows the warning: `request management-certificate self-signed`
(or **Back to self-signed** on the page) makes a fresh self-signed
certificate naming the hostname and the management address.

`show management-certificate` (and the page) shows the subject, issuer,
names (SANs), validity, chain and SHA-256 fingerprint; `show
management-certificate pem` adds the certificate. The files live in
`/etc/ngfw` (`tls.crt`, `tls.key`, mode 0600), never in the config,
a backup or an upgrade bundle, and upgrades leave them alone. Importing
needs the `certificates` permission (superusers and the `admin` role).
There is no ACME (automatic renewal) yet: import a new certificate before
the old one expires.

## Sayings

SJB-OS stops junk at the border, and says so now and then:

- **Console and login screen:** the SJB-OS mark with the addresses, and the
  generated password until you change it.
- **SSH:** a pre-login banner ("authorised users only, everyone else is
  turned back at the border") and a message of the day with live status
  (running revision, rule count, quarantined hosts) and a saying from
  `/usr/share/sjb-os/sayings.txt`.
- **`sjb` in the CLI:** a word from the border guard, and the firewall's
  status.
- **Web UI:** each page opens with a one-line tagline; commits end with
  "New rules, same vigilance."
- **API:** every response carries `X-SJB-OS: Stops Junk at the Border`.
- **vSphere:** VMware Tools reports the guest as "SJB-OS (Stops Junk at the
  Border; Debian 13 underneath)".

Machine-readable output (JSON, the tag API's XML responses, exit codes, log
prefixes) is unchanged, so integrations and scripts never see a joke.

## The CLI

SJB-OS gives operators a CLI rather than a Unix shell. SSH to
the mgmt address as your user (or log in on the VMware console) and you get
the `<user>@<hostname>>` prompt. There is no bash, no sudo, no file transfer and
no port forwarding. `help` lists the commands your role can use (Tab and ?
show the same):

| Command | What it does |
| --- | --- |
| `show status`, `show version` | Running revision, pending confirm; SJB-OS version and upgrade history |
| `show system time` | The clock, whether NTP has synchronized it, and the servers (`set system ntp-servers`) |
| `show system updates`, `request system upgrade check\|install` | Online updates: the update server, the last check, a downloaded release; check now, install it (see [Online updates](#online-updates)) |
| `show running`, `show candidate`, `show diff` | The config as YAML, and what changed |
| `show ruleset`, `show revisions`, `show revision N` | Compiled nftables ruleset; commit history; an old config |
| `show tags [TAG]`, `show interfaces`, `show api-keys` | Registrations, addresses, tag API keys |
| `show arp [INTERFACE]` | ARP table: which neighbours answered, with their MACs |
| `show routes [vrf NAME]` | Static routes from the config (installed or not, and why), then the routing tables: default, each VRF, mgmt |
| `show nat` | NAT entries (port forwards, static NAT, source NAT) with the connections each has translated, and hairpinned |
| `show management-certificate [pem]`, `request management-certificate import\|self-signed` | The web UI and tag API certificate; import your own or go back to self-signed (see [Management certificate](#management-certificate)) |
| `show vrf` | VRFs with their table, interfaces and state |
| `show bgp`, `show ospf` | BGP neighbors (state, uptime, prefixes) and OSPF neighbors, every VRF |
| `show rib [vrf NAME]` | The routing table as FRR sees it, with the protocol of each route |
| `show app`, `show app catalog [TEXT]`, `show app categories` | Applications App Identification has seen (connections, bytes); every application it can identify; its categories |
| `show dhcp`, `show dhcp leases [INTERFACE]` | DHCP servers (range, gateway, DNS, active leases); the leases handed out |
| `load` | Paste a whole config (YAML), end with a line `end` |
| `revert` | Discard uncommitted changes |
| `commit [-m "MSG"] [-confirm 5m]`, `confirm`, `rollback N` | Apply, accept, go back |
| `tags register IP TAG... [-ttl 1h]`, `tags unregister IP TAG...` | Tag hosts |
| `show whoami`, `show ssh-keys` | Your user, role and what it allows; your SSH keys |
| `ssh-key add`, `ssh-key delete N` | Add (paste) or delete your own SSH keys |
| `show users`, `show user NAME`, `show roles`, `show role NAME` | Users and roles (superusers) |
| `request user ...`, `request role ...` | Add, change and delete users and custom roles (superusers; see [Users and roles](#users-and-roles)) |
| `request api-key add NAME scopes ...\|delete NAME`, `show metrics [TEXT]` | API keys for the tag API and Prometheus (superusers); the Prometheus metrics (see [Monitoring](#monitoring-prometheus-and-snmp)) |
| `show snmp`, `request snmp credential add\|change\|delete ...` | The SNMP agent; its v3 users and v2c communities (superusers) |
| `ping HOST [COUNT]`, `passwd`, `sjb`, `exit` | |
| `configure` | Configuration mode (below) |

**Tab** completes commands, object names and values; **?** lists what can
come next, with a line of help each. Up/down arrows recall earlier commands;
Ctrl-A/E, Ctrl-U/K/W and Ctrl-L work as in bash.

### Configuration mode

`configure` switches the prompt to `admin@<host>#` and gives you
`set`-style editing of the candidate config:

```
admin@sjb-fw> configure
[edit]
admin@sjb-fw# set address web-srv cidr 10.10.1.80
admin@sjb-fw# set service ssh protocol tcp ports 22
admin@sjb-fw# set rule allow-ssh from inside to outside source [ inside-net web-srv ] service ssh action allow
admin@sjb-fw# move rule allow-ssh top
admin@sjb-fw# show rule allow-ssh
admin@sjb-fw# show diff
admin@sjb-fw# commit -m "ssh out" -confirm 5m
admin@sjb-fw# exit
admin@sjb-fw> confirm
```

| Command | What it does |
| --- | --- |
| `set OBJECT NAME [ATTR VALUE]...` | Create an object or set attributes; several attributes on one line |
| `delete OBJECT NAME` | Delete it |
| `delete OBJECT NAME ATTR` | Clear an attribute (lists go back to any) |
| `delete OBJECT NAME ATTR VALUE` | Remove a list member; `[ a b ]` for several |
| `move rule\|nat NAME top\|bottom\|before X\|after X` | Reorder |
| `rename OBJECT OLD NEW` | Rename; every reference follows |
| `show [OBJECT [NAME]]` | The working config as YAML (`show diff`, `show status` and the other operational shows work too) |
| `commit`, `revert`, `run COMMAND`, `exit` | Commit; throw away changes; run an operational command; leave |

Objects are `system`, `zone`, `interface`, `address`, `address-group`,
`service`, `rule`, `nat` and `route`. For list attributes (`from`, `to`,
`source`, `destination`, `service`, `application`, `static`), `set` adds
members and `any` replaces the whole list.

Edits are saved to the candidate as soon as the config is valid. While it
isn't (a new rule with no action yet), the change stays in your session and
the CLI says why once; `commit` refuses, and `exit` warns before throwing it
away. Edits from the web UI and the CLI go to the same candidate, so if two
people edit at once, the last save wins.

One command at a time works over SSH too, which is handy for scripts and for
editing the config on your own machine:

```bash
ssh admin@<mgmt-ip> show running > fw.yaml
vi fw.yaml
ssh admin@<mgmt-ip> load < fw.yaml
ssh admin@<mgmt-ip> show diff
ssh admin@<mgmt-ip> 'commit -m "allow DNS only" -confirm 5m'
ssh admin@<mgmt-ip> confirm          # within 5 minutes, or it rolls back
```

The config format is the one `show running` prints; see
`examples/basic.yaml` in the repo for every object type.
[`examples/best-practice.yaml`](../../examples/best-practice.yaml) is a
starting point for a secure policy: default deny with an outbound
allow-list, the IPS on every allowed connection, risky applications
blocked, tag-based quarantine, and TLS decryption of users' web traffic
with sensible exclusions. It has no network settings of its own, and
`load` replaces the whole config, so merge it with yours rather than
loading it bare. Then [`tools/policy-test.sh`](../../tools/policy-test.sh),
run from a client in the inside zone, checks the policy is enforced:
allowed services work; other ports, resolvers and encrypted DNS don't get
out; the IPS blocks its test strings over HTTP and decrypted HTTPS; sites
are decrypted, exclusions aren't, bad certificates and QUIC are blocked.
Each "blocked" result is checked against a working control, so it means
the firewall stopped it. `-D` gives it your approved DNS resolvers.

### What a commit does

A commit validates the candidate, compiles it and checks the result with
`nft -c` and (when used) FRR and Kea, so a config they reject changes
nothing. Then, in this order:

1. The new revision, and for `-confirm` its rollback target and deadline,
   are written to disk. If that fails, nothing changes.
2. The firewall policy is applied in **one atomic nftables transaction**:
   either the whole new ruleset is in force or the old one still is.
3. The revision becomes the running one. If that can't be recorded, the
   previous ruleset is put back and the commit fails. If even that fails,
   `show status` (and a bar in the web UI) reports a **recovery** state:
   enforcement may not match the running revision until the next good
   commit or a restart of ngfwd.
4. If the policy changed, **every existing connection is re-evaluated**:
   ngfwd marks every connection for a recheck (it clears a conntrack label;
   nothing is deleted). On the client's next packet the connection meets
   the new rules as if new: if they still allow it, it carries on, with its
   NAT, its application and its IPS inspection; if they deny it, it stops in
   both directions, including a server that keeps sending (a stream, UDP).
   The server's packets pass until then, so a deny takes effect within one
   round trip of the client's next packet. A denied connection is checked
   again at the next commit too: the server's packets stay blocked, and if
   the rules now allow it, it carries on from the client's next packet, the
   same ports and all (an IPsec or WireGuard tunnel that never pauses, say).
   A connection the IPS blocked stays blocked until it ends, even after a
   commit that leaves no rule using the IPS or turns the IPS off (from
   0.9.20-r05; before, such a commit let it resume). (Before
   0.9.20-r02 the server's packets kept passing after the deny when no
   application rule was configured; in 0.9.20-r02 a denied connection
   stayed denied even after an allow.) Management (mgmt) is never
   filtered and isn't affected. A commit whose compiled firewall ruleset is
   unchanged leaves connections alone. (Before 0.9.19-r02 ngfwd cleared the
   connection-tracking table instead, which also cut allowed connections
   where the server was sending, decrypted ones too, and NATed ones.)

Only step 2 is atomic. Routing (FRR), DHCP (Kea), the IPS, interface
addresses and VLANs **converge afterwards**: the commit reports problems
there as warnings, and ngfwd keeps retrying (routes and interfaces every
10 seconds); they are not rolled back with the policy. A rollback (manual,
or automatic when a `-confirm` commit isn't confirmed) is a new commit of
the old revision and goes through the same steps; if an automatic rollback
fails, the unconfirmed revision stays in force, `show status` says so, and
ngfwd retries every minute (and at its next start).

**Tag hosts** from anything that can reach mgmt, with the key from
`show api-keys`:

```bash
curl -k -H "X-API-Key: $KEY" -d '{"ip":"10.10.1.50","tags":["quarantine"],"ttl":3600}' \
  https://<mgmt-ip>:8443/api/v1/tags/register
curl -k -H "X-API-Key: $KEY" -d '{"ip":"10.10.1.50","tags":["quarantine"]}' \
  https://<mgmt-ip>:8443/api/v1/tags/unregister
curl -k -H "X-API-Key: $KEY" https://<mgmt-ip>:8443/api/v1/tags
```

A tag takes effect immediately, with no commit, and cuts the host's existing
sessions. NAC, SOAR and EDR integrations that send XML user-ID messages can
point at `https://<mgmt-ip>:8443/api/`: `type=user-id` with a `uid-message`
register/unregister is supported, with the key as `key=` (or an `X-API-Key`
header).

## Interface addresses

First boot gives `inside` and `outside` their addresses from the deployment
settings (`inside_ip`; `outside_ip`, or DHCP when it's blank). To change one
later, set the interface's address in the config and commit. In configure
mode:

```
set interface outside address 192.168.1.20/24
commit
```

Or in YAML (`interfaces: - name: outside ... address: 192.168.1.20/24`), or
on the web UI's Networking → Interfaces page. The configured address replaces the deployment's
address or DHCP on that interface (its DNS servers from the deployment are
kept). Remove it and commit, and the deployment settings come back. Pair it
with a [default route](#static-routes) when outside moves off DHCP.
`show interfaces` lists each configured address and whether it's applied; the
Interfaces page shows the same, with the ARP table.

Before taking a configured address, the firewall checks that no other device
on the network is using it, then announces it (gratuitous ARP), so a router
that still remembers the address on another device switches to the firewall
straight away. If another device does have the address, it isn't applied:
`show interfaces` says so, and you should pick a free one. The firewall also
announces its addresses whenever an interface comes up.

`mgmt`'s address always comes from the deployment settings, so a commit can't
cut off management access; an address on it in the config is informational.

## VRFs and VLANs

A VRF is a separate routing table: interfaces in it only route among
themselves (and to what its routes point at). `default` (the main table) and
`mgmt` (the management VRF from first boot) are built in; add your own on
the web UI's Networking → Interfaces page, in YAML, or in configure mode.

VLAN subinterfaces give VRFs (and zones) something to hold. Name an
interface `parent.vlan`, such as `inside.20`, and ngfwd creates VLAN 20 on
inside, puts it in its VRF and gives it its address:

```yaml
vrfs:
  - name: lab-a          # table picked automatically from 1001 (or set table:)
  - name: lab-b
interfaces:
  - name: inside.20
    zone: labs
    vrf: lab-a
    address: 172.16.0.1/24
  - name: inside.30
    zone: labs
    vrf: lab-b
    address: 172.16.0.1/24   # the same subnet again: fine, it's another VRF
routes:
  - name: lab-a-out          # a VRF's own default route
    vrf: lab-a
    destination: 0.0.0.0/0
    gateway: 192.0.2.1
    interface: outside       # out through the default VRF's outside
  - name: lab-a-to-b         # route leaking: hand 172.17/16 to VRF lab-b
    vrf: lab-a
    destination: 172.17.0.0/16
    next_vrf: lab-b
```

In configure mode the same is `set vrf lab-a`, `set interface inside.20
zone labs vrf lab-a address 172.16.0.1/24`, `set route lab-a-to-b vrf lab-a
destination 172.17.0.0/16 next-vrf lab-b`.

- VLANs go on inside, outside or a [bond](#extra-nics-and-bonds) (not mgmt),
  IDs 1-4094; the port group must trunk VLANs (VLAN ID 4095 in vSphere).
- **Trunks (0.9.10-r02):** when inside or outside only carries VLANs, give
  it no zone and no address (`delete interface inside zone`, or
  `- name: inside` alone in YAML). It becomes a trunk: SJB-OS drops
  everything untagged on it, to the firewall and through it, whatever the
  rules say, and takes the deployment's address (`inside_ip`, or DHCP) off
  it; put it back in a zone and the deployment's settings return. A trunk
  needs at least one VLAN subinterface, can't be in a VRF or publish a NAT
  entry, and shows as "trunk" on the Interfaces page and in
  `show interfaces`.

  ```yaml
  interfaces:
    - name: inside          # the trunk: VLANs only
    - name: inside.150
      zone: inside
      address: 192.168.150.1/24
    - name: inside.151
      zone: dmz
      address: 192.168.151.1/24
  ```
- Only VLAN subinterfaces join VRFs in this release; the inside and outside
  NICs stay in the default VRF, where first boot configured them.
- Each VRF gets its own conntrack zone, so the same addresses in two VRFs
  are separate connections. Zones and rules work across VRFs as usual:
  a rule from zone labs to zone outside covers both lab VRFs.
- Like routes, ngfwd creates the devices at commit, puts them back if they
  disappear, and removes them when you delete them from the config. It
  never touches mgmt, inside, outside or vrf-mgmt.
- `show vrf` and `show routes vrf NAME` in the CLI, and the Interfaces page,
  show what's in place.
- **Interfaces you didn't create:** with TLS decryption set up, `show arp`
  and root's `ip link` also list `sjbd-c` and `sjbd-s`. They are the two
  ends of decryption's internal cleartext loop (see
  [How it works](#how-it-works)), with link-local addresses (169.254.77.x)
  that never leave the appliance. Nothing to configure; ngfwd creates and
  removes them with decryption.

## Extra NICs and bonds

From 0.9.20-r01, a NIC you add to the VM beyond mgmt, inside and outside
gets a name of its own: `nic3`, `nic4`, and so on, in the order of their
PCI slots. Add the vNICs in vSphere (vmxnet3); from 0.9.20-r04 ngfwd names
a NIC added while the appliance runs within about 10 seconds (before, at
the next start). A `.link` file keeps each name across reboots, matched by
the NIC's MAC address. `show interfaces` lists them.

An extra NIC is either an interface of its own or a bond member
(0.9.20-r04; before, bonds only). On its own, it's an interface like
inside: give it a zone and an address, or VLAN subinterfaces such as
`nic5.40` (a trunk). It stays in the default VRF; its VLANs can be in a
VRF.

```yaml
interfaces:
  - name: nic5
    zone: dmz
    address: 10.50.0.1/24
```

In configure mode: `set interface nic5 zone dmz address 10.50.0.1/24`,
then commit. A NIC the config doesn't use is kept down with no address,
and the firewall drops anything that arrives on one. A bond member carries
no address either: from 0.9.20-r06, one left from earlier use on its own
is removed when it joins the bond (before, its route took the bond's
traffic).

A **bond** joins two or more extra NICs into one interface. The mode is
active-backup: one member carries all the traffic, and when its link fails
another member takes over. The bond is then an interface like inside: give
it a zone and an address, or VLAN subinterfaces such as `lag1.30`.

```yaml
bonds:
  - name: lag1
    members: [nic3, nic4]
    primary: nic3          # optional: carries traffic whenever its link is up
                           # (remove it, and the bond stays on whichever
                           # member is active; 0.9.20-r02 clears it in the kernel)
interfaces:
  - name: lag1
    zone: servers
    address: 10.30.0.1/24
```

In configure mode: `set bond lag1 members [ nic3 nic4 ] primary nic3`, then
`set interface lag1 zone servers address 10.30.0.1/24`, then commit. The web
UI's Networking → Interfaces page has a Bonds list.

- `show interfaces` lists each bond with its members: which one is active,
  each member's link, and how many link failures each has had.
- A bond name has up to 15 letters, digits, `_` or `-`, and can't be a NIC's
  name. A NIC belongs to one bond at most, and a member is never listed
  under interfaces itself; VLANs go on the bond, not on a member.
- A member that doesn't exist (a vNIC removed, or not added yet) is
  reported, and the bond runs on the others.
- The bond uses the active member's own MAC address, so no vNIC's address
  ever changes, and the port group's "MAC address changes" setting can stay
  at Reject. A failover switches the bond to the new member's MAC and
  announces it (gratuitous ARP), so neighbours and switches follow at once.
- **On ESXi**, a port group already fails over between the host's uplinks
  by itself, so a bond of two vNICs on one port group adds little. Use one
  when the members sit on different port groups or virtual switches, each
  with its own uplink, or on PCI passthrough NICs.
- **LACP (802.3ad) isn't supported.** A vSwitch doesn't negotiate LACP with
  a VM.
- A rollback to a version before 0.9.20-r01 deletes the bonds and leaves
  the extra NICs down; older versions don't manage them.

## LLDP

LLDP (IEEE 802.1AB) announces the firewall to the switches it is plugged
into, and lists what they announce (0.9.20-r01 and later). The firewall
announces:
- its hostname, and "SJB-OS" with the version as its description;
- the interface's name as the port ID;
- the management interface's address, where the web UI and SSH are.

```yaml
lldp:
  enabled: "on"
  mode: rx-and-tx            # or rx-only (listen only), tx-only
  interfaces: [inside, lag1] # optional; a bond means its members
```

In configure mode: `set lldp enabled on`, optionally `set lldp mode rx-only`
and `set lldp interfaces [ inside lag1 ]`, then commit. With no interfaces
listed, LLDP runs on inside, outside and every bond member. mgmt only joins
when you list it. It never runs on VLAN subinterfaces: LLDP is untagged, on
the link itself.

- `show lldp` shows the state, the mode and the interfaces.
- `show lldp neighbors` lists what has been heard: the interface, the
  neighbour's name, its port, management address and chassis ID.
- The web UI's Networking → Interfaces page has the same, in its LLDP panel.
- The firewall sends every 30 seconds (lldpd's default), with a hold time
  of 120 seconds. A neighbour that stops sending disappears after its own
  hold time. ngfwd logs neighbours as they appear and go.
- With the SNMP agent on, the standard LLDP-MIB (`1.0.8802.1.1.2`) serves
  the same neighbours and the local system.
- **On ESXi**, the virtual switch must pass LLDP frames through to the VM;
  one that runs LLDP discovery itself may keep them. Tested on a
  distributed switch with 0.9.20-r01: the physical switch heard the
  firewall on both inside and outside, and the firewall heard the switch
  on inside.
- **Port groups with a VLAN ID only send.** Switches send LLDP untagged,
  and a port group set to one VLAN ID delivers only that VLAN's frames, so
  the firewall announces itself through it but hears nothing back. To see
  neighbours, use a trunk port group (VLAN trunking, as for VLAN
  subinterfaces) or one with no VLAN. The firewall's own frames go out
  either way.
- If `show lldp neighbors` stays empty, check the port group's VLAN
  setting and the virtual switch's discovery settings first, then that the
  physical switch sends LLDP on that port.
- LLDP runs in lldpd (Debian's package, shipped with the release), which
  runs only while LLDP is on. Upgrades install it in the background, so
  `show lldp` may say "isn't installed yet" for a minute after an upgrade.
- A rollback to a version before 0.9.20-r01 stops lldpd.

## Remote access VPN (WireGuard)

People reach inside networks from their laptops and phones over
WireGuard (0.9.21-r01 and later). There is one tunnel, `wg0`, on the
firewall; each device is a peer that belongs to an SJB-OS user. The
firewall makes each device's keys and gives you a ready config (and a QR
code for the WireGuard mobile apps) once; it keeps only the device's
public key.

**Setting it up** (web UI: Networking → Remote access VPN, or configure
mode):

1. A zone for VPN clients, and interface `wg0` in it with the tunnel's
   own address. The subnet is the clients' pool (a /24 holds 253
   devices):
   ```
   set zone vpn
   set interface wg0 zone vpn address 10.99.0.1/24
   ```
2. The tunnel. `endpoint` is the public name or address devices connect
   to (the outside address, or a name pointing at it; add `:port` if a
   router in front forwards another port):
   ```
   set wireguard enabled on
   set wireguard endpoint vpn.example.com
   set wireguard networks [ inside-net ]
   set wireguard dns [ 10.10.1.53 ]     # optional
   ```
   Clients connect on `outside`, UDP 51820, unless you set
   `listen-interface` or `port`; the firewall opens that port by itself.
3. Rules from zone vpn to what people may reach (nothing passes
   otherwise), then commit.

```yaml
interfaces:
  - {name: wg0, zone: vpn, address: 10.99.0.1/24}
wireguard:
  enabled: "on"
  endpoint: vpn.example.com
  networks: [inside-net]      # addresses, groups or prefixes
  dns: [10.10.1.53]
wireguard_peers:
  - {name: alice-laptop, user: alice, public_key: "…", address: 10.99.0.10}
```

**Adding a device:** Add device on the page, or

```
admin@sjb-fw> request vpn peer add alice-laptop user alice
```

It picks the next free tunnel address, makes the keys, adds the peer to
the candidate and shows the device's config (and QR code) **once**:
import it into the WireGuard app then, since the private key isn't kept
anywhere. Commit to let the device connect. If the device made its own
keys, give `public-key <key>`: the config then has a placeholder for the
private key. One device per peer: a config used on two devices at once
makes them knock each other off.

- **Split or full tunnel.** By default devices send only `networks` (and
  the tunnel's own address) through the tunnel. `set wireguard
  full-tunnel yes` sends everything; the firewall then needs a
  masquerade NAT entry from zone vpn to outside, or clients have no
  internet (the commit warns).
- **Rules by user.** While a device is connected (a handshake within 3
  minutes), its tunnel address carries the tags `vpn` and
  `vpn-user.<user>`. Address groups with `tag: vpn-user.alice` let rules
  follow the person, whatever address their device has. The tags drop
  3 minutes after the device goes quiet.
- **Disabling or deleting a user** cuts their devices off within 10
  seconds (their peers leave the tunnel), and re-enabling them brings
  them back. A user locked out by wrong passwords keeps their VPN: the
  lockout is about logins. `set wireguard-peer NAME disabled yes` turns
  off one device.
- **Rekeying.** `request vpn peer rekey NAME` issues a new config for a
  lost or replaced device (the old one stops at the next commit). `request
  vpn server rekey` replaces the firewall's own key: every device then
  needs a new config. It says whether the tunnel already uses the new
  key. If not (wireguard-tools failed, say), the key is saved and ngfwd
  keeps applying it every 10 s; until then `show vpn` and the web UI
  mark it NOT APPLIED YET with the key the tunnel still uses, and configs
  issued meanwhile say they won't connect yet.
- `show vpn` shows the tunnel, `show vpn peers` each device: state
  (connected, idle, disabled, left out and why), where it connects from,
  the last handshake and traffic. "VPN peer connected/disconnected" lines
  go to the system log (and log forwarding). Prometheus has
  `sjbos_vpn_peers_connected` and per-device traffic and handshake
  metrics; SNMP's IF-MIB lists wg0 like any interface.
- The server key lives in `/etc/ngfw/wireguard` (root only), never in the
  config. Encrypted backups (with accounts) carry it.
- **On ESXi** nothing special is needed: the outside port group must let
  UDP 51820 in from the internet (or a router in front must forward it).
- The tunnel uses Debian's kernel WireGuard and `wireguard-tools`, shipped
  with the release. Upgrades install the tools in the background, so the
  status may say "isn't installed yet" for a minute after an upgrade.
- A rollback to a version before 0.9.21-r01 removes wg0; the server key
  stays for a later upgrade.

## BGP and OSPF

SJB-OS runs BGP and OSPF with FRRouting, configured like everything else
(web UI **Routing** tab, configure mode, or YAML) and applied at commit, with
diff, commit-confirmed and rollback. FRR itself is installed by the upgrade:
the bundle carries it, and it installs in the background a minute or so after
the upgrade. Until then, routing settings commit with a warning and start
once FRR is in.

```yaml
routing:                        # one entry per VRF that runs a protocol
  - name: default               # the VRF
    router_id: 10.10.1.1
    bgp_asn: 65010              # turns BGP on
    bgp_networks: [10.10.0.0/16]
    bgp_redistribute: [ospf]    # connected, static, ospf
    ospf: true
    ospf_redistribute: [static, bgp]
bgp_neighbors:
  - name: upstream
    address: 192.0.2.1
    remote_as: 64500
    import: from-upstream       # prefix lists; none means everything
    export: to-upstream
  - name: core
    address: 10.10.1.2
    remote_as: 65010            # our own AS: iBGP
    next_hop_self: true
ospf_interfaces:
  - name: inside                # the interface
    area: 0
    cost: 10
  - name: outside
    area: 0
    passive: true               # announce the subnet, no adjacency
prefix_lists:
  - name: to-upstream
    entries: ["permit 10.10.0.0/16 le 24", "deny any"]
```

In configure mode: `set routing default router-id 10.10.1.1 bgp-asn 65010
ospf yes`, `set bgp-neighbor upstream address 192.0.2.1 remote-as 64500
import from-upstream`, `set ospf-interface inside area 0 cost 10`,
`set prefix-list to-upstream entry "permit 10.10.0.0/16 le 24"`.

- A BGP instance runs in any VRF with a routing entry; neighbors name their
  VRF. OSPF runs in the VRF of the interfaces you list.
- The firewall accepts BGP (TCP 179) only from configured neighbor addresses
  and OSPF only on OSPF interfaces; nothing else changes about what can
  reach it.
- Learned routes go into the kernel (`show routes` marks them `proto bgp` /
  `proto ospf`); policy still decides what traffic may use them.
- `static` in a redistribute list means SJB-OS's static routes.
- Not yet: BGP passwords, route-maps beyond prefix lists, BFD, IPv6.
- Rolling back to a version without BGP/OSPF won't start with a config that
  uses them: delete the routing settings and commit first.

## DHCP server

SJB-OS can hand out addresses on any data interface (inside, outside, VLAN
subinterfaces, in any VRF), with ISC's Kea DHCP server. Configure it in the
web UI **DHCP** tab, in configure mode, or in YAML; it applies at commit like
everything else. Kea is installed by the upgrade: the bundle carries it, and
it installs in the background a minute or so after the upgrade. Until then,
DHCP servers commit with a warning and start once Kea is in.

```yaml
interfaces:
  - name: inside
    zone: inside
    address: 192.168.150.1/24      # required: the served network
dhcp_servers:
  - name: inside                   # the interface
    range: 192.168.150.100-192.168.150.199
    gateway: 192.168.150.1         # optional; default: the interface's address
    dns: [9.9.9.9]                 # optional; default: the firewall's own DNS servers
    domain: home.example           # optional
    ntp: [192.168.150.1]           # optional
    lease_time: 86400              # seconds; default a day
    options:                       # any other option, CODE=VALUE
      - 66=tftp.home.example       # TFTP server (phones, PXE)
      - 150=0x0a0a0a0a             # 0x...: raw bytes, for options Kea doesn't know
dhcp_reservations:
  - name: printer
    interface: inside
    mac: 52:54:00:12:34:56
    address: 192.168.150.20        # in or out of the range
```

In configure mode: `set interface inside address 192.168.150.1/24`,
`set dhcp-server inside range 192.168.150.100-192.168.150.199 domain
home.example`, `set dhcp-server inside option "66=tftp.home.example"`,
`set dhcp-reservation printer interface inside mac 52:54:00:12:34:56 address
192.168.150.20`, then `commit`. Check with `show dhcp` and `show dhcp leases`.

- The interface needs its address in the config: that is the network served,
  and clients get it as their gateway unless you set `gateway`.
- Without `dns`, clients get the DNS servers the firewall itself uses (the
  deployment's, or what DHCP on outside learned). SJB-OS doesn't run a DNS
  service, so it never hands out its own address as DNS.
- The firewall accepts DHCP (UDP 67) on each served interface; nothing else
  changes about what can reach it.
- A commit with a config Kea rejects (an option code Kea doesn't know, given
  as text) fails before anything is applied. Use `0x...` for such options.
- Leases survive restarts and upgrades (Kea keeps them in
  `/var/lib/kea/kea-leases4.csv`); Kea's own messages, including each lease
  handed out, are in `show log system` under source `dhcp`.
- With no DHCP servers in the config, Kea is stopped.
- Not yet: DHCP relay, failover, IPv6 (DHCPv6), serving the same network on
  two interfaces (overlapping addresses in different VRFs), dynamic DNS.
- Rolling back to a version without DHCP won't start with a config that uses
  it: delete the DHCP servers and reservations and commit first.

## Static routes

Routes go in the config's `routes` section: on the web UI's Networking → Interfaces page,
in configure mode (`set route ...`), or in YAML. They cover networks behind
a router on the inside, management-only networks, and the default route:

```yaml
routes:
  - name: lab-net
    destination: 10.20.0.0/16
    gateway: 10.10.1.254       # a next hop on a directly connected network
  - name: monitoring
    destination: 192.0.2.0/24
    gateway: 192.168.10.1
    table: mgmt                # the management VRF, for the firewall's own traffic
  - name: internet
    destination: 0.0.0.0/0     # overrides the deployment's outside_gateway
    gateway: 203.0.113.1
    interface: outside
```

**Default routes.** At deployment the forwarding default route comes from
`outside_gateway` (or DHCP), and the management one from `mgmt_gateway`. A
`0.0.0.0/0` route in the default VRF takes over from the deployment's: it
wins over a DHCP default and replaces a static one. Delete it and commit, and
the deployment's default comes back. The management default route can't be
set in the config, so a bad commit can't cut off management access; VRFs you
create have no deployment default and can have their own.

Routes are part of the commit: they show in the diff, are installed when you
commit, roll back with commit-confirmed, and are removed when you delete
them. ngfwd owns only the routes it installed, and puts them back within
about 10 seconds if anything removes them (for example an interface going
down and up). A route that can't be installed yet, usually because its
gateway isn't on a connected network, doesn't fail the commit: you get a
warning, `show routes` says why, and ngfwd keeps trying.

A route only lets traffic reach a network. The firewall still decides what
may pass: the network behind an inside router is part of the inside zone,
but rules that name `inside-net` as their source don't cover it until you
add an address for it and include it.

## Publishing servers (port forwarding and static NAT)

Inside traffic going out is NATed to the outside address (source NAT,
`type: masquerade`). To let the internet reach a server behind SJB-OS, add a
port forward or a static NAT entry to the same `nat` list: on the web UI's
Security → NAT page (sections **Port forwarding**, **Static NAT** and
**Source NAT**), in configure mode, or in YAML.

- **Port forward:** a public port (or range) on the arrival interface goes
  to a port on one inside server. Without a public address it uses the
  interface's own address, whatever it is (DHCP included).
- **Static NAT (1:1):** every port of a public address goes to one inside
  server. It is **bidirectional** unless you turn that off: the server's own
  outbound connections leave from its public address instead of the shared
  outside address.

```yaml
addresses:
  - name: web-server
    cidr: 172.16.40.10        # the server's inside address
  - name: mail-server
    cidr: 172.16.40.25
  - name: mail-public
    cidr: 198.51.100.25       # an extra public address from your provider
nat:
  - name: web
    type: port-forward
    interface: outside
    protocol: tcp
    public_port: "443"        # or a range, e.g. 8000-8010 (same range on the server)
    server: web-server
    server_port: "8443"       # optional; default: the public port
  - name: mail
    type: static
    interface: outside
    public_address: mail-public
    server: mail-server
    # bidirectional: "off"    # inbound only
rules:
  - name: web-in
    from: [outside]
    to: [dmz]
    destination: [web-server] # the inside address, not the public one
    service: [web-alt]        # tcp 8443: the server's port
    action: allow
    log: true
    ips_profile: default
```

In configure mode:

```
set address web-server cidr 172.16.40.10
set nat web type port-forward interface outside protocol tcp public-port 443 server web-server server-port 8443
set nat mail type static interface outside public-address mail-public server mail-server
```

**NAT only translates; a security rule still has to allow the traffic.**
SJB-OS translates published traffic as soon as it arrives, so everything
after that sees the server's real address and port: the security rules, App
Identification, the IPS, TLS decryption and the logs. Write the allow rule
with the server's **inside** address and the zone it sits in, and its port on
the server (8443 above, not 443). A commit warns about a published server
that no allow rule lets in. Give published servers an IPS profile and
logging, as `examples/best-practice.yaml` shows.

Public addresses and the server must be address objects naming one host.
SJB-OS answers for an extra public address on the arrival interface (it adds
it there when you commit, removes it when you delete the entry, and puts it
back within about 10 seconds if it goes missing); nothing on the firewall
itself listens on it. Pings to it reach the firewall and other ports are
dropped, unless a static NAT entry sends everything to the server. A port
forward on the interface's own address doesn't catch the extra addresses.
The management address can't be published.

`show nat` (or the NAT page) lists every entry with the connections it has
translated, and says if an extra public address isn't on its interface yet.
To check from outside, run `tools/policy-test.sh -I <public-address>:<port>`
on a machine on the internet side: the published port should answer and the
others shouldn't.

Things to know:

- **Same VRF.** The server must be in the VRF of the interface the traffic
  arrives on; the commit refuses one in another VRF.
- **Decryption.** A decryption rule that matches published traffic
  decrypts it, as it would outbound traffic, and visitors then see the
  SJB-OS decryption CA's certificate, which their devices don't trust. Only
  useful in a lab; write decryption rules for outbound traffic.
- **Hairpin NAT** is on for every entry unless it says `hairpin: "off"`;
  see below.
- Order matters only among entries of the same kind: `move nat NAME ...`
  (or the arrows on the NAT page) reorders them.

### Hairpin NAT

Clients on SJB-OS's other interfaces (inside, a DMZ, VLANs) can also reach
a published server by its **public** address, so the same name works inside
and out. Each port forward and static NAT entry is published this way too,
unless you turn it off:

```yaml
nat:
  - name: game
    type: port-forward
    interface: outside
    public_address: game-public
    protocol: udp
    public_port: 27015-27020
    server: game-server
    hairpin: "off"            # outside only; inside clients use the inside address
```

`set nat game hairpin off` in configure mode, or untick **Hairpin** on the
NAT page.

- **The rules still decide**, as for any inside traffic. A hairpinned
  connection is judged from the client's zone to the server's zone, with the
  server's inside address and port. In `examples/nat.yaml`, rule
  `inside-to-web` (from inside to dmz, destination `web-server`, service
  `web-alt`) lets inside clients use the web server's public address. Without
  such a rule they are dropped like any other inside-to-DMZ traffic.
- **The server sees the real client address**, except for clients on the
  server's own network. Their replies would go straight back without passing
  the firewall, so SJB-OS gives those connections its own address on that
  network (masquerade).
- Which interfaces: every zoned interface in the published interface's VRF
  (the server's) except the published interface itself. Never mgmt.
- A port forward on the interface's own address follows that address. For
  one from DHCP or the deployment settings, SJB-OS keeps the current address
  in the ruleset (set `ifaddr_<interface>`), updated within about 10 seconds
  of a change.
- `show nat` and the NAT page count hairpinned connections separately
  (**Hairpin** column).
- Hairpinned HTTPS is decrypted if a decryption rule matches it (from the
  client's zone to the server's), like any other connection.

## Users and roles

Every person who manages the firewall gets their own user. A user has one
password for the web UI, SSH and the VMware console, optional SSH keys, and
one role. Their SSH and console logins land in the CLI, never a shell, like
`admin`'s. The firewall works out who is calling itself (the logged-in Unix
user behind each CLI command, the web session's user) and checks every
command and click against that user's role as it is now: changing a role,
disabling a user or deleting one takes effect at once.

**Built-in roles:**

| Role | May |
| --- | --- |
| `superuser` | Everything: users and roles, upgrades, the decryption CA, tag API keys, and all the below |
| `admin` | See everything except secrets; change and commit the config (log forwarding included), roll back, confirm, tags, IPS signature updates, the management certificate, config-only backups and restores |
| `read-only` | See everything except secrets (tag API keys); change nothing |

`admin` (the user) is a permanent superuser: it can't be deleted, disabled
or given another role. Nobody can disable, delete or change the role of
their own account.

**Custom roles** pick, per area, none, view or change:

| Area | Covers |
| --- | --- |
| `policy` | Rules, addresses, address groups, services, application groups, zones, NAT, App Identification on/off |
| `network` | Interfaces, static routes, VRFs, BGP/OSPF, prefix lists, the hostname |
| `dhcp` | DHCP servers, reservations and leases |
| `ips` | IPS profiles and exceptions, on/off, disabled signatures; signature updates |
| `decryption` | Decryption rules, profiles and exclusions; the learned list |
| `decryption-ca` | The decryption CA: generate or import |
| `certificates` | The management certificate (web UI and tag API): import, or back to self-signed |
| `logging` | Log forwarding: the syslog servers (a SIEM) the logs go to |
| `vpn` | Remote access VPN: its settings and devices, issuing and rekeying device configs, the server key |
| `tags` | Tag registrations |
| `monitoring` | Logs, statistics, applications, ARP, routing status, ping (view only) |
| `revisions` | Commit history; change: confirm a commit, roll back |
| `upgrades` | SJB-OS upgrades and upgrade rollback; online update checks and installs, and the `update-check` and `update-server` settings |

Users and roles themselves are for superusers only; no custom role can be
given them. A role with view on any config area sees the whole config (it
holds no secrets). Config changes are checked by area: an edit, `load`,
`revert`, commit or rollback that touches an area the role can't change is
refused, naming the area. The candidate is shared, so a commit carries
everyone's pending edits: if someone else's change touches an area you
can't change, your commit is refused until a user who can commits or
discards it.

**In the web UI:** System → Users (add, edit role, disable, set a
password, unlock, SSH keys, delete) and System → Roles (built-in roles to
view; custom roles as an area-by-access grid).

**In the CLI** (superusers):

```
admin@sjb-fw> request user add alice role admin
New password for alice (10+ characters):
Again:
admin@sjb-fw> request role add policy-editor description "rules and objects"
admin@sjb-fw> request role set policy-editor policy change
admin@sjb-fw> request role set policy-editor revisions view
admin@sjb-fw> request user set bob role policy-editor
admin@sjb-fw> request user set carol disabled yes
admin@sjb-fw> request user password alice
admin@sjb-fw> request user unlock alice
admin@sjb-fw> request user ssh-key add alice      (then paste the key)
admin@sjb-fw> request user delete carol
admin@sjb-fw> show users
admin@sjb-fw> show role policy-editor
```

Everyone can see their own role (`show whoami`), change their password
(`passwd`) and manage their own SSH keys (`ssh-key add`, `ssh-key delete N`,
`show ssh-keys`, or My account in the web UI). Keys work for SSH straight
away; `admin_ssh_key` from the deploy settings becomes admin's first key.

**Lockout:** five wrong passwords in a row lock an account for 15
minutes. The web UI and SSH/console count separately (so up to five of
each). A superuser can unlock early (`request user unlock NAME`, or Unlock
on the Users page). Root is never locked, and `admin` is never locked on the
VMware console, so there is always a way in. There is no password expiry.

**Audit:** commits and rollbacks record the user (`cli:alice`,
`web:alice`, `root`); logins, failed logins, lockouts, tag changes, CA
changes, upgrades and every user and role change are in the system log
(`show log system`, Logs → System) with who did it.

**Upgrading and rolling back:** the first start after the upgrade turns
the old single user into `admin` the superuser, with the same password and
key; nothing changes for you until you add users. A rollback to an older
version (which knows only `admin`) locks every other user's login first, so
nobody gets more rights than their role allowed; upgrading again brings
them back as they were. Users and roles are kept apart from the config, so
a config rollback never brings back a deleted user or an old password.

Users are local to the appliance for now; signing in through a directory
(LDAP, RADIUS, SAML or OIDC) is planned for a later phase.

## Root access

Root is for recovery, not operations, and only you decide who has it: no
root key or password ships with SJB-OS, and the vendor has no way in.

- **SSH:** key only, with the key you set as `root_ssh_key` at deploy time
  (`ssh root@<mgmt-ip>`). It lives in `/etc/ngfw/root_authorized_keys`,
  which upgrades never touch; edit it there as root to add or change keys.
  Passwords are always refused for root over SSH.
- **VMware console:** root can log in with the `root_password` you set at
  deploy time (change it later with `passwd` as root).
- **Neither set:** root can't log in. To recover, from the VMware console:
  1. Restart the VM and interrupt the boot at the GRUB menu (hold Shift or
     press Esc). Press `e`, add `init=/bin/bash` to the end of the line
     starting with `linux`, and press Ctrl-X to boot. You get a root shell.
  2. The disk starts read-only: make it writable with
     `mount -o remount,rw /`.
  3. Fix what you need: reset `admin` with `fwctl web-passwd`, and consider
     adding a key to `/etc/ngfw/root_authorized_keys` so next time you can
     use SSH instead.
  4. Run `sync`, then restart the VM from vSphere (Reset). This shell
     can't shut down cleanly on its own.

  Anyone with that much access to vSphere could do the same.
- **Appliances from before 0.9.9** carried a development key. Upgrading
  moves that appliance's key to `/etc/ngfw/root_authorized_keys`, so its
  owner keeps access; new deployments never get it.

Root-only tasks for now: resetting a forgotten
password (`fwctl web-passwd -user NAME`, `admin` by default, which sets SSH,
console and web UI together, clears any lockout and takes effect at once, no
restart needed; superusers can do the same from the CLI or web UI). Debian
updates come with SJB-OS upgrades (see Upgrades); `apt update && apt upgrade`
as root still works between releases. The full
journal (`journalctl`) is there too, beyond what the Logs views show.

## Applications (App Identification)

SJB-OS identifies the application in each connection: YouTube, Netflix,
Teams, BitTorrent, SSH, DNS and about 490 more (`show app catalog`, or the
web UI's Security → **Applications** page). It looks at the first packets of each TCP/UDP
connection with nDPI, the open-source deep packet inspection library, which
recognises apps by protocol behaviour, TLS server names, HTTP hosts and
fingerprints, then lets the rest of the connection pass at kernel speed.

### Application policy

Rules can name applications: allow only some, or block some, by what the
traffic is rather than its port.

- **Web UI:** on the Policy page, a rule's **Applications** picker searches
  the catalog by name or category (e.g. "video", "vpn"); click to add or
  remove. None chosen means any application.
- **CLI:** `set rule no-streaming application [ youtube netflix twitch ]`;
  Tab and `?` list the names. **YAML:** `application: [youtube, netflix]`
  (any case).
- `unknown` matches connections App Identification couldn't identify.
- **Categories:** `category:video`, `category:socialnetwork`, `category:vpn`
  and the other nDPI categories match every application in them
  (`show app categories` lists them with their sizes).
- **Application groups** name a set of applications and categories, for
  rules to use: on the web UI's **Objects** page, or
  `set application-group streaming member [ youtube netflix category:video ]`,
  or YAML:

  ```yaml
  application_groups:
    - name: streaming
      members: [youtube, netflix, category:video]
  ```

  The picker on the Policy page offers applications, categories and groups;
  its **Show** menu narrows it to one kind. Groups can't contain groups.

```yaml
rules:
  - name: no-streaming          # first: the first matching rule wins
    from: [inside]
    to: [outside]
    application: [youtube, netflix, twitch]
    action: deny
    log: true
  - name: inside-out
    from: [inside]
    to: [outside]
    action: allow
```

How it behaves: App Identification needs a connection's first packets to
name it (for TLS, the client hello with the server name). Until then, an
allowed connection's packets pass and the rules look at it again; once the
application is known:

- a **deny/reset** rule for it drops (or resets) the connection then, and
  every later packet of it; with logging on it logs once;
- an **allow** rule for it lets it continue, and from then on it takes the
  fast path;
- a rule that allows *only* certain applications cuts off anything else as
  soon as it's identified (it falls through to the rules below, often the
  default deny).

Put application rules above broader rules: a rule below one that matches
everything it would never matches, and a commit warns about it ("never
matches: rule ... above it matches everything it would").

Policies without application rules behave exactly as before. With App Identification
off (`set system app-identification off`), rules that name applications are skipped
with a warning.

- **Applications page / `show app`:** every application seen since App Identification started,
  with connections and bytes, counted when connections end.
- **Traffic log:** rules with logging on now also write an **end** entry
  when an allowed connection closes, with its application, category, bytes,
  packets and duration (`type`, `app`, `category`, `bytes`, `packets`,
  `duration` columns). Start entries still come first, before the app is
  known, and are the only entries for denied connections.
- On by default. `set system app-identification off` (and commit) stops classification;
  `delete system app-identification` turns it back on.
- **Before identification**, a rule that names applications lets a
  connection through for at most **40 packets** (both directions together)
  while its application isn't known. App Identification settles every
  connection within its first 32 packets, so normally the rule's
  application match decides well before the limit. Those packets carry the
  rule's IPS profile: the IPS inspects them, so a signature in the first
  request is caught. Past the limit, an unidentified connection is treated
  like any other unidentified traffic: the rules below decide (often the
  default deny).
- **If App Identification isn't working** (`appidd` stopped, starting, or
  overloaded), traffic isn't classified: the ruleset hands packets to it
  with bypass, so they go straight on. Rules that don't name applications
  are unaffected. A rule that does still allows an unidentified connection
  only for its first 40 packets, so an application-restricted allow never
  becomes an unrestricted one; short connections (a small web request) can
  complete within that window. `show app` and the Applications page say
  **classifying**, **unavailable** or **off**.
- It ships in the upgrade bundle: `appidd` plus nDPI 6.0 (built for
  SJB-OS; Debian's is from 2021) and libnetfilter-queue, installed in the
  background a minute or so after the upgrade.
- Not yet: nDPI's risk scores in rules, zones on end entries, IPv6.

## Intrusion prevention (IPS)

SJB-OS inspects the traffic of chosen allow rules with Suricata and the
free Emerging Threats Open signatures (about 53,000: exploits, malware and
command-and-control traffic, scans, policy violations), and blocks or logs
what matches.

**Give the VM 4 GB of RAM** before using it: Suricata with the full set uses
about 1 GB. A commit warns on less. With TLS decryption and routing as well,
give it 6 GB (see [Memory](#memory)). Suricata also needs a CPU with SSE4.2
(every x86-64 CPU since about 2008; only an old EVC baseline would hide it):
without it the package doesn't install, and `show ips` keeps reporting
Suricata as not installed.

- **Turn it on for a rule:** pick an **IPS profile** on an allow rule
  (Policy page), or `set rule inside-out ips-profile default`, or YAML
  `ips_profile: default`. Only that rule's traffic is inspected; traffic no
  rule allows never reaches the IPS.
- **Profiles** say what each signature severity gets: **block** (drop the
  packet and the rest of the connection, and log it), **alert** (let it
  through, log it) or **ignore**. The built-in **default** blocks critical
  and major, alerts on minor and ignores informational. Make your own on
  the **Objects** page, or:

  ```
  set ips-profile strict critical block major block minor block informational alert
  set rule web-in ips-profile strict
  ```

  ```yaml
  ips_profiles:
    - name: strict
      critical: block
      major: block
      minor: block
      informational: alert    # unset severities take the default's action
  rules:
    - name: web-in
      action: allow
      ips_profile: strict
  ```

- **Threat log:** every match a profile blocks or alerts on, in the web
  UI's **Logs → Threats** or `show log threat`: rule, profile, action,
  severity, signature and its ID, application, addresses and ports. Columns
  and queries work as for traffic (`show log threat where severity =
  critical and action = block`).
- **Signatures** download when a rule first uses a profile, then daily, and
  on demand: `request ips update` or **Update signatures now** on the
  **IPS** page. `show ips` (or the IPS page) shows the engine, the signature
  version and counts by severity, the last update and which rules are
  inspected. The firewall needs to reach rules.emergingthreats.net over the
  outside link.
- **False positives:** leave a signature out everywhere by its ID (from the
  threat log), `set system ips-disabled-signatures [ 2013504 ]`, or only
  where it misfires, with an exception (below).
- **Exceptions** stop one signature from blocking for part of the
  inspected traffic only: the traffic of some rules, from some clients
  (source) and/or to some servers (destination, by inside address as rules
  name them). Everything you give must match, and you must give at least
  one. **alert** (the default) still logs each match, with the exception's
  name in the threat log's Exception column, and **ignore** logs nothing.
  Add them on the **IPS** page (**Exceptions**) or:

  ```
  set ips-exception scanner-to-web sid 2019876 rule web-in source vuln-scanner destination web-server
  set ips-exception build-downloads sid 2027758 source build-hosts action ignore
  ```

  ```yaml
  ips_exceptions:
    - name: scanner-to-web
      sid: "2019876"
      rules: [web-in]           # rules with an IPS profile
      source: [vuln-scanner]    # the connection's client
      destination: [web-server] # its server's inside address
    - name: build-downloads
      sid: "2027758"
      source: [build-hosts]
      action: ignore
  ```

  `show ips` and the IPS page list them, with the packets each has let
  through. Up to 35 different signatures can have exceptions. The firewall
  decides them, not Suricata: it rebuilds the signatures when you add or
  remove one, and until Suricata has loaded them (a minute or so) the
  signature keeps blocking. When another signature matches the same packet,
  the profile decides as usual: an exception never hides a different match.
  Each signature with exceptions gets one of 35 internal codes, and a code
  that an earlier signature set gave another signature stays out of use
  until SJB-OS has had Suricata reload and seen it finish, so an old match
  can never pass as a new exception. If you swap many exceptions to other
  signatures in quick succession (or Suricata isn't answering), a new
  exception can find no code free: the commit warns, `show ips` and the IPS
  page mark it **inactive**, and its signature keeps blocking. Commit again
  once `show ips` reports the signatures loaded.
- **Test it** from a client behind the firewall: any traffic containing
  `SJB-IPS-TEST-CRITICAL` (or `-MAJOR`, `-MINOR`, `-INFO`) matches SJB-OS's
  own test signatures at that severity, e.g.
  `curl http://example.com/SJB-IPS-TEST-CRITICAL` is blocked under the
  default profile. [`tools/ips-test.sh`](../../tools/ips-test.sh) tries all
  four. For a fuller workout from a Linux test VM,
  [`tools/fw-traffic-test.sh`](../../tools/fw-traffic-test.sh) makes about 50
  kinds of application traffic for App Identification and 15 harmless IPS triggers
  (the four test strings plus real ET Open signatures at every severity:
  DNS lookups of sinkholed WannaCry kill-switch domains, scanner user
  agents and the like), and prints what the default profile should do with
  each. It also checks TLS decryption (see below). `-l` lists everything
  without sending anything.
- **Off:** `set system ips off` skips every rule's profile (with a warning)
  and stops the engine; so does removing the last profile from the rules.
- **Inspection state:** `show ips` and the IPS page say what the IPS is
  doing to traffic right now, from the kernel's queue table rather than
  from whether a process runs: **inspecting**, **loading** (inspecting with
  the signatures loaded so far), **starting** or **unavailable** (traffic of
  rules with a profile passes uninspected), or **off**.
- **Suricata only marks; the firewall decides.** Suricata never drops a
  packet itself: it marks each with the severity of what matched, and the
  rule's profile decides. (Before 0.9.18-r02 its stream engine dropped
  packets it judged out of place in a session, which under load included
  new connections reusing a recent connection's ports; with TLS decryption
  that showed as allowed connections reset after 5 s.)
- **Fail-open, deliberately:** when the engine isn't receiving traffic
  (starting, stopped, not installed), packets of rules with a profile pass
  uninspected: the ruleset hands them to it with bypass. When its queue is
  full, they also pass uninspected (Suricata's fail-open); the state then
  reports how many. Loading the full set takes a minute or so after boot or
  an update. A lab appliance that must block rather than pass uninspected
  traffic would need fail-closed queues; SJB-OS doesn't offer that.
- It ships in the upgrade bundle: Debian 13's Suricata 7.0.10 (kept patched
  by later bundles), installed in the background after the upgrade, run as
  `sjb-ips.service`.
- Not yet: reset instead of drop, file and URL filtering, IPv6.

## Geo-blocking (rules by country)

Security rules can match IPv4 addresses by country: `country:US`,
`country:CN` and so on, with ISO 3166 two-letter codes, wherever a rule
takes an address. A static address group can hold countries too, for a
reusable list.

```
admin@sjb-fw# set rule no-cn-ru from outside source [ country:CN country:RU ] action deny
admin@sjb-fw# set rule dmz-in from outside to dmz destination web-server source country:US action allow
admin@sjb-fw# set address-group embargo static [ country:KP country:IR ]
```

**Negation.** `source-negate yes` (or `destination-negate`) makes a rule
match everything *except* what it lists: countries, addresses, groups and
tag groups alike. "Deny everything from outside except the US and Canada"
is one rule:

```
admin@sjb-fw# set rule only-na from outside source [ country:US country:CA ] source-negate yes action deny
admin@sjb-fw# move rule only-na top
```

In the web UI, a rule's Source and Destination each have a country picker
(search by code or name) and a **Negate** box; the rules table shows
"not" in front of a negated list.

**The data.** The countries come from DB-IP's free "IP to Country Lite"
database, licensed CC BY 4.0: IP Geolocation by
[DB-IP](https://db-ip.com). A copy ships with SJB-OS (in the OVA and every
upgrade bundle), so country rules work at once, even without internet
access. The logs use the same data, together with DB-IP's AS database
(see [Country and AS in the logs](#country-and-as-in-the-logs)), so the
appliance checks DB-IP daily for a new month of both over the outside link,
whether or not rules name countries (`set system geoip-auto-update off` to
stop), and `request geoip update` checks now. A new month is applied to the running
rules in place: no new revision, and no gap in enforcement (the ranges go
in with the rules, in one atomic nftables transaction).

```
admin@sjb-fw> show geoip
country database: DB-IP country lite 2026-11 (shipped 2026-11-27, 0 days ago), 362998 IPv4 ranges in 246 countries
AS database:      DB-IP ASN lite 2026-11 (shipped 2026-11-27, 0 days ago), 409312 IPv4 ranges for 79954 ASes
auto-update:      on; both checked daily with DB-IP over the outside link
countries in use:
  CN  China                                5314 ranges
  RU  Russia                               9950 ranges
IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0
admin@sjb-fw> show geoip lookup 8.8.8.8
8.8.8.8: US (United States), country:US in rules; AS15169 Google LLC
```

The IPS page in the web UI shows the same, with **Check for an update** and
a lookup box. Prometheus has `sjbos_geoip_age_seconds`,
`sjbos_geoip_last_update_success`, `sjbos_geoip_countries_in_use` and
`sjbos_geoip_policy_degraded` (countries enforced fail closed, 0 when
healthy), and `sjbos_asn_age_seconds` for the AS database.

**Without internet access**, download the month's
`dbip-country-lite-YYYY-MM.csv.gz` and `dbip-asn-lite-YYYY-MM.csv.gz` from
db-ip.com elsewhere, copy them over as root, and import each:
`fwctl geoip import dbip-country-lite-2026-12.csv.gz` (the columns tell the
two apart). An import may also be a partial list in the same format
(`start,end,country` or `start,end,asn,"organisation"`), for testing.

Good to know:

- Countries match IPv4 only, like every rule term. SJB-OS never forwards
  IPv6 (forwarding is pinned off), so an IPv6 path can't bypass a country
  rule.
- **Unknown and reserved addresses.** Private, reserved and unlisted
  addresses (DB-IP's `ZZ`) are in no country. So `country:XX` never
  matches them, and a negated list *does*: "everything except
  `country:US`" includes 10.0.0.0/8 and any unlisted address. List your
  own networks explicitly if a negated rule shouldn't cover them.
- Geolocation is approximate: addresses move between countries, and cloud,
  VPN and CDN ranges are listed where they are registered or measured, not
  where a user sits. Treat country rules as noise reduction, not identity.
- A country the full database lists with no addresses (a tiny
  territory) is simply empty: a rule naming it matches no address, with a
  commit warning.
- A refreshed database applies to new connections; existing ones keep
  their verdict until they end.
- Countries can only be used in security rules: NAT, decryption rules and
  IPS exceptions refuse them (and groups that hold them).

**When the country data can't be resolved (fails closed).** From
0.9.17-r02, a rule never silently depends on country data that isn't
there. A country is *unresolved* when there is no usable database (the
local copy and the shipped copy are both missing or damaged), or when the
database in use is a partial import that doesn't list it. Then:

| Rule | Country in a list | Country in a negated list |
| --- | --- | --- |
| allow | that entry matches no address (the list's other entries still match) | the rule matches nothing |
| deny, reset | the whole side matches any address | the whole side matches any address |

So an unresolved country never lets more through an allow rule, and never
lets anything past a deny rule that would have stopped it; a deny rule may
stop more than intended until the data is back. The rest of the policy,
and the mgmt interface, work as usual.

- **Commits** naming an unresolved country are refused, with the reason;
  install a database first (`request geoip update`, or `fwctl geoip import`
  as root). The automatic rollback of an unconfirmed commit still runs.
- **At start**, ngfwd always applies the running revision, fail closed
  where needed, and reports it: `show status` lists `geo_degraded`,
  `show geoip` says **DEGRADED**, the web UI shows a banner, the system log
  has a warning, and Prometheus `sjbos_geoip_policy_degraded` counts the
  countries. A database that resolves them restores the rules at once.
- **A damaged copy** is detected (each saved database carries a checksum)
  and the other copy is used: the last known good.
- **Database refreshes are transactional:** a new month is compiled and
  applied with the running rules first, then saved, and only then used for
  `show geoip` and the logs. If applying fails, nothing changes; if saving
  fails, the previous ranges are put back (or `show status` says what needs
  attention). A crash at any point leaves the old database or the new one,
  and the next start applies whichever is saved. Updates and imports run
  one at a time; an older month never replaces a newer one.

## TLS decryption

**Read this first.** TLS decryption puts the firewall in the middle of
encrypted connections. It is a powerful and intrusive feature:

- **Legal:** decrypting other people's traffic can be unlawful without
  their knowledge or consent. Wiretap, employee-monitoring and data
  protection laws differ by country and state. Decrypt only devices you own
  or run, for users who have been told. This is not legal advice.
- **Privacy:** while it passes them on, the firewall sees passwords,
  messages, health and financial details in the clear (in memory; nothing
  of the content is stored or logged). Exclusions reduce this; the built-in
  list is not complete.
- **Security:** anyone who has the decryption CA's private key can
  impersonate any website to every client that trusts the CA. The key sits
  unencrypted on the VM's disk (readable only by tlsd's account): VM
  snapshots, backups, clones and exported OVAs carry it, so protect them.
  The firewall becomes the judge of every decrypted site's certificate: it
  checks names, dates and chains against Debian's trusted roots, but does
  no revocation checking. tlsd is new, AI-written security code in an
  experimental lab appliance.

**Try it in observe mode first:** `set system decryption observe` reads
each connection's TLS hello, decides what it would do, logs that (`show log
decryption`) and passes every connection through unchanged, so you can see
what your rules and exclusions cover before anything is decrypted.
(0.9.9-r04 always observed; decryption itself arrived in 0.9.9-r05.)

### How it works

Decryption rules pick connections (by zone, address and TCP service; port
443 when no service is given). The firewall hands each new connection they
cover to **tlsd**, which reads the client's TLS hello (the server name) and
decides:

- **Excluded** (never decrypted): server names on SJB-OS's built-in list
  (banking, payment, health and government sites:
  `/usr/share/sjb-os/decryption-exclusions.txt`) and on your exclusion
  lists. A name covers itself and everything under it; `*.name` only what's
  under it.
- **Can't be decrypted**: not TLS, TLS older than 1.2, no server name,
  encrypted client hello (the real name is hidden), servers that won't do
  TLS 1.2 or later with the firewall. The rule's profile passes these
  through (default) or blocks them.
- **Decrypted**: tlsd connects to the real server and checks its
  certificate (offering HTTP/1.1 when the client offers it, which App
  Identification and the IPS read best; HTTP/2-only clients keep HTTP/2), then completes the client's connection with a certificate it
  issues for that server name, signed by the decryption CA (valid at most a
  week, made in memory). When the server's own certificate fails the
  checks (expired, self-signed, wrong name), tlsd issues one from a
  separate **untrusted** CA instead, so the browser shows its usual warning
  and the user decides, as without the firewall (or the profile blocks it).
- **Pinned apps**: an app that only accepts its server's own certificate
  rejects the firewall's. tlsd then remembers that client and server for 24
  hours and passes that client's connections to it through from then on
  (`show decryption learned`); the first connection fails. Other clients'
  connections to the server are still decrypted. A client that sends a
  certificate alert is learned at once; one that just hangs up or resets
  mid-handshake (which a client that timed out does too) only on the third
  time within 10 minutes. The profile can block instead. (Before 0.9.20-r04
  one abandoned handshake stopped decryption of the server for every
  client; entries from then are dropped on upgrade.)

Whatever tlsd decides, the connection's bytes (decrypted, or as they came)
cross the firewall's normal rules again on an internal hop, so the
**security rules still decide what is allowed**, App Identification names
the application, and an allow rule's **IPS profile inspects the decrypted
content**; threat log entries for matches inside decrypted traffic say so
(`decrypted` column). QUIC (HTTP/3 over UDP 443) can't be decrypted: for
decrypted traffic it is blocked, so browsers fall back to TLS (a profile
can allow it).

The internal hop is a loop of two virtual interfaces, **`sjbd-c`** (the
client side: decrypted bytes enter the firewall here as if from the
client) and **`sjbd-s`** (the server side: they leave the forward rules
here for tlsd to re-encrypt towards the real server). Each has its far end
in a private network namespace of the same name and a link-local address
(169.254.77.x), and the loop has its own connection-tracking zone, so its
traffic is never confused with the real connection. They show up in `show
arp` and root's `ip link`; they take no configuration.

Nothing decrypted is logged. The decryption log has, per connection, the
rule, the decision and its reason, the server name, addresses and ports.

### Setting it up

1. **Make a CA.** `request decryption ca generate` (or **Generate CA** on
   Security → **Decryption**) makes a CA on the firewall; its key never
   leaves it. It is named "SJB-OS Decryption CA (*hostname*)" after the
   hostname in the running config (`sjb-fw` if none is set), and clients
   and browsers show that name, so set the hostname you want first
   (`set system hostname NAME`, commit); changing it later means
   generating the CA again and reinstalling it on the clients. To use your own PKI instead, import a CA certificate and its
   unencrypted key (a subordinate CA is best; paste its intermediates after
   it, in order, and SJB-OS sends them with every certificate it issues):
   `request decryption ca import` or **Import a CA**.
2. **Install the CA certificate on the clients** you will decrypt, as a
   trusted root: download it from the Decryption page, or copy it from
   `show decryption ca`, and check the SHA-256 fingerprint on each client.
   - Windows: Trusted Root Certification Authorities (Group Policy for many).
   - macOS: Keychain Access, System keychain, then set it to Always Trust.
   - iOS/iPadOS: install the profile, then turn on full trust under
     Settings → General → About → Certificate Trust Settings.
   - Linux: `/usr/local/share/ca-certificates/` and `update-ca-certificates`.
   - Firefox keeps its own store: import it there, or turn on
     `security.enterprise_roots.enabled`.
   - Android: most apps ignore user-installed CAs and will be learned as
     pinned.
3. **Add decryption rules** (Policy → **Decryption rules**, first match
   wins; anything unmatched isn't decrypted):

   ```
   set decryption-rule users-out from inside to outside action decrypt
   set decryption-exclusion our-bank domain [ *.bank.example pay.example ]
   commit
   ```

   ```yaml
   decryption_rules:
     - name: skip-printer          # no-decrypt exempts from the rules below
       source: [printer]
       action: no-decrypt
     - name: users-out
       from: [inside]
       to: [outside]
       action: decrypt             # service: [https] by default (TCP 443)
       profile: default
   decryption_exclusions:
     - name: our-bank
       domains: ["*.bank.example", pay.example]
   ```

4. **Profiles** (Objects → **Decryption profiles**) choose, per rule:
   `bad-certificate warn|block`, `unsupported pass|block`, `pinned
   exclude|block` and `allow-quic yes|no`. The built-in **default** warns,
   passes, excludes and blocks QUIC.

Check it: `show decryption` (or the Decryption page) shows the state, the
CA and its fingerprint, counts by decision, and learned servers;
`show log decryption` (Logs → **Decryption**) shows each connection, e.g.
`show log decryption where decision = learned`.

From a Linux client behind the firewall,
[`tools/fw-traffic-test.sh -t`](../../tools/fw-traffic-test.sh) checks
decryption end to end by looking at which CA signed each site's
certificate: that sites are decrypted and this client trusts the CA,
that excluded banking, payment, government and health sites are not
(add your own with `-x name`), that badssl.com's broken certificates get
the untrusted CA or are blocked, that a connection without a server name
passes through, that the IPS catches its test strings inside HTTPS, and
what happens to QUIC. For an imported CA, pass its certificate with `-C`.

- **States:** **decrypting**; **observing** (`set system decryption
  observe`: log only, pass everything through); **busy** (tlsd holds its
  limit of 4096 connections: new ones pass through undecrypted until it has
  room); **no-ca** (no CA yet: everything passes through); **unavailable**
  (tlsd not running); **off**.
- **Fail-open:** if tlsd stops, new connections take the normal path,
  undecrypted, and are still filtered by the security rules (App
  Identification by server name, IPS on the encrypted traffic); connections
  tlsd held at that moment are cut. The bypass is immediate: the hand-over
  finds no listening tlsd, so the kernel passes the connection on (measured
  under load in the lab: 0.04 to 0.25 s, no connection lost). ngfwd's check every
  2 seconds then stops handing connections over and reports it: `show
  decryption` UNAVAILABLE and a log line within about 2 s, the
  `sjbos_decryption_state` metric within about 5 s (monitoring reads a
  snapshot up to 5 s old). When tlsd answers again (systemd restarts it),
  connections are decrypted again within about 2 s. `lab/gate-decrypt.sh`
  measures all of this under concurrent load.
- **Deny rules with tlsd in the path:** a connection a `deny` or `reset`
  rule blocks never reaches the server. With decryption (or observe) on,
  tlsd accepts the client's connection first and learns that the rules
  refuse it from its own leg through the firewall. A `reset` rule's reset
  for that leg goes back to tlsd, which resets the client at once (before
  0.9.19-r02 it took about 5 s). From 0.9.20-r04 a `deny` rule (and the
  default deny) does the same for decrypted traffic: tlsd's leg is reset,
  and tlsd closes the client's connection at once (before, after a 5 s
  wait). A silent drop isn't possible once tlsd has accepted the
  connection.
- **Off:** `set system decryption off` stops tlsd and removes it from the
  path. `set system decryption-builtin-exclusions off` stops using the
  built-in list (not recommended).
- **Replacing the CA** (generating again, or importing) means every client
  needs the new certificate.
- **Sizing:** each decrypted byte is decrypted, encrypted again and
  inspected. Give the VM **4 vCPU** (a commit warns on fewer) and 4 GB of
  RAM. tlsd itself is light: in the development lab (a container on an
  Apple-silicon Mac, IPS off) it decrypted single HTTPS downloads at over
  10 Gbit/s and peaked at about 15 MB of memory with 8 downloads at once.
  That says little about a VMware VM with the IPS inspecting; on a VM the
  IPS and the vCPU count set the pace.
  [`tools/decrypt-perf.sh`](../../tools/decrypt-perf.sh) measures straight
  through, observe and decrypted on any Linux machine.
- **Not yet:** decryption in VRFs other than the default, inbound (server)
  decryption, client certificates (passed through), revocation checking,
  IPv6. Without a NAT rule, servers see the firewall's address, not the
  client's.

## Logs

![Threat log entries showing rule, action, severity and signature](../../docs/threat-log.png)

*Threat log from a development build with sample data.*


Four logs, under System → **Logs** in the web UI and in the CLI:

- **Data plane (traffic):** one entry per new connection that matches a
  rule with logging on (`log: yes`, the Log box on the Policy page, or
  `set rule NAME log yes`): time, rule, action, zones and interfaces in and
  out, source and destination address and port, protocol, packet length,
  TTL, TCP flags, ICMP type, and the application (App Identification, phase 2: empty
  until then). Rules without logging, and traffic dropped by the final
  default deny, aren't logged.
- **Threats (IPS):** signature matches on rules with an IPS profile (see
  [Intrusion prevention](#intrusion-prevention-ips)).
- **Decryption (TLS):** what TLS decryption did with each connection its
  rules cover: decrypted, excluded, passed through, learned, blocked, and
  why (see [TLS decryption](#tls-decryption)). Never what was inside.
- **Management (system):** what ngfwd did and who asked (commits with author
  and message, rollbacks, confirmations, web logins and failed logins, tag
  changes, static-route problems, upgrades), plus SSH logins and first boot.

In the web UI, search narrows either log, choose how many of the newest
entries to show, and turn on refresh every 5 seconds to watch it live.
**Columns** chooses what the traffic log shows; the browser remembers the
choice. In the CLI:

```
show log traffic [N] [TEXT] [columns LIST] [where QUERY]
show log traffic columns rule,src,sport,dst,dport,app
show log traffic 200 where zone = inside and dst = 4.2.2.2
show log system [N] [TEXT] [where QUERY]     # e.g. show log system where source = sshd
```

### Searching the logs

A search is plain words (matched anywhere in the entry, as before) or
conditions, `field op value`, joined with `and`, `or`, `not` and
parentheses:

```
zone = inside and dst = 4.2.2.2
app ~ tube or category = media
action != allow and (dport = 22 or dport = 3389)
type = end and bytes > 1000000
src = 10.10.1.0/24 and not proto = udp
```

- Operators: `=` (or `eq`), `!=`, `~` (contains), `!~`, `>`, `<`, `>=`,
  `<=`. Text compares without case; quote values with spaces
  (`app = "Apple iCloud"`).
- Addresses take an IP or a CIDR; numbers also a range (`dport = 1000-2000`).
- Traffic fields: `rule action type from to zone in out interface src dst
  addr sport dport port proto app category bytes packets duration len ttl
  flags icmp`, plus the country and AS fields below. `zone`, `interface`, `addr` and `port` match either side;
  `!=` on them means neither side.
- System fields: `source level message fields`.
- In the web UI, clicking a value in the traffic table adds it as a
  condition (`and dst = 4.2.2.2`); **Query help** lists every field. In the
  CLI, everything after `where` is the query, and Tab completes field names.
- A malformed query says what's wrong and which fields exist.

Traffic log columns: `time rule action from to in out src sport src_country
src_asn dst dport dst_country dst_asn proto app len ttl flags icmp`
(`from`/`to` are zones, `in`/`out` interfaces). Without `columns`, the CLI
shows time, rule, action, zones, addresses with their countries, ports and
protocol.

### Country and AS in the logs

Every traffic, threat and decryption entry shows where its addresses are:
the country of the source and destination (`src_country`, `dst_country`)
and their autonomous system, the network that announces the address
(`src_asn`, `dst_asn`, shown as `AS15169 Google LLC`). The countries are on
by default; add the AS columns with **Columns** or `columns`:

```
show log traffic columns time,rule,src,src_country,src_asn,dst,dst_asn,dport
show log traffic where src_country = CN or src_country = RU
show log threat where asn = 4134
show log traffic where dst_org ~ cloudflare
```

- Search fields (all three logs): `src_country`, `dst_country`, `country`
  (either side); `src_asn`, `dst_asn`, `asn` (AS numbers); `src_org`,
  `dst_org`, `org` (AS organisation, e.g. `org ~ amazon`). Clicking a
  country or AS in the web UI adds it to the search.
- Private and reserved addresses (your own networks, for example) have
  neither, so the columns stay blank for them.
- The data is DB-IP's free country and ASN databases (CC BY 4.0), the same
  copies [geo-blocking](#geo-blocking-rules-by-country) uses: shipped with
  SJB-OS and refreshed monthly (see above).
- **When they were looked up.** ngfwd looks addresses up when an entry is
  read or forwarded, not when the connection happened, with the databases
  in use then: an old entry read after a monthly refresh shows the new
  month's answer. Each entry says which data answered and when:
  `geo_db` (`dbip-country-lite 2026-11`), `asn_db` and `geo_enriched`
  (the lookup time, UTC). A database that isn't there is `none`, so "no
  data" is never mistaken for "no country". Both addresses and the names
  come from the same snapshot of the databases.
- Forwarded logs carry them too: JSON gains `src_country`, `src_asn`,
  `src_as_org`, `dst_country`, `dst_asn`, `dst_as_org` (left out when
  unknown), `geo_db`, `asn_db` and `geo_enriched`; CEF uses the keys below.
  Existing fields are unchanged; the new ones are additions.

Both come from the systemd journal on the appliance, which keeps them across
reboots until it reaches its size limit (oldest first out).

### Forwarding logs to a SIEM

SJB-OS can send all four logs to one or more syslog servers as they are
written: a SIEM, a log collector, or a plain syslog host. Each message is
RFC 5424 syslog (APP-NAME `sjb-os`, MSGID `TRAFFIC`, `THREAT`, `DECRYPT` or
`SYSTEM`, the appliance's hostname) with a JSON or CEF body. Up to eight
servers, each with its own choices:

| Setting | Values | Default |
| --- | --- | --- |
| `address` | The server's IPv4 address | (required) |
| `transport` | `tls`, `tcp` (both octet-counted, RFC 5425 / 6587) or `udp` (RFC 5426) | `tls` |
| `port` | 1-65535 | 6514 for TLS, 514 for TCP and UDP |
| `format` | `json` (the entry as the Logs page has it, plus `"log": "traffic"` and so on) or `cef` (`CEF:0\|SJB Consulting\|SJB-OS\|<version>\|...`) | `json` |
| `types` | Any of `traffic`, `threat`, `decryption`, `system` | all four |
| `vrf` | `mgmt` (the management network) or `default` (a server behind inside or outside) | `mgmt` |
| `facility` | `local0`-`local7`, `user`, `daemon`, `auth`, `authpriv`, `syslog` | `local0` |
| `server_name` | TLS: the name the server's certificate must carry | the address |
| `ca` | TLS: a CA certificate (PEM) the server's certificate must chain to | Debian's trusted roots |

Severity follows the entry: traffic `info` (allowed) or `notice` (denied),
threats by signature severity (critical `crit`, major `err`, minor
`warning`, informational `info`), decryption `warning` when blocked or
failed, system entries by their level. In CEF, the rule is `cs1`, zones
`cs2`/`cs3` (traffic), the IPS profile `cs2` and the signature ID the
event class (threats), and the server name `dhost` (decryption). Countries
and ASes use SJB-OS's own extension keys (CEF has none for them):
`sjbSrcCountry`, `sjbSrcAsn`, `sjbSrcAsOrg`, `sjbDstCountry`, `sjbDstAsn`
and `sjbDstAsOrg`, with `sjbGeoDb`, `sjbAsnDb` and `sjbGeoAt` naming the
data that classified the entry (see below).

In the web UI, **System → Log forwarding**: add, edit and delete servers
(the changes go to the candidate; commit as usual), and see each server's
state, messages sent, queued and dropped, and its last error. **Send test**
sends one system message. In the CLI:

```
admin@sjb-fw> configure
admin@sjb-fw# set log-server siem address 192.168.1.50 server-name siem.example.net
admin@sjb-fw# set log-server siem ca "-----BEGIN CERTIFICATE----- MIIB... -----END CERTIFICATE-----"
admin@sjb-fw# set log-server soc address 192.168.1.51 port 1514 transport tcp format cef type threat
admin@sjb-fw# commit -m "send logs to the SIEM"
admin@sjb-fw# exit
admin@sjb-fw> show log-forwarding
Log forwarding: following the journal
SERVER  ADDRESS            TRANSPORT  FORMAT  VRF   LOGS                              STATE              SENT  QUEUED  DROPPED
siem    192.168.1.50:6514  tls        json    mgmt  traffic,threat,decryption,system  connected for 2m  412   0       0
soc     192.168.1.51:1514  tcp        cef     mgmt  threat                            connected for 2m  3     0       0
admin@sjb-fw> request log-forwarding test siem
```

The CA can be pasted on one line (spaces for line breaks) in configure mode;
`examples/logfwd.yaml` in the repository shows the YAML form.

How it behaves:

- Forwarding starts when the first server is committed, from that moment
  on (older entries aren't sent). ngfwd keeps its place in the journal
  (`/var/lib/ngfw/logfwd.cursor`), so after a restart, an upgrade or a
  reboot it sends what was written in between, and nothing twice.
- Each server has its own queue of 10,000 messages. While a server is
  down, ngfwd retries (every second at first, then up to every 30 seconds)
  and the queue fills; when it is full, the oldest messages are dropped and
  counted (`DROPPED`). UDP gives no delivery guarantee at all; use TLS or
  TCP where losing entries matters.
- A TLS server must present a certificate for `server_name` (or the
  address) that chains to `ca` (or a public CA). A wrong certificate shows
  as the server's last error, and nothing is sent to it.
- Servers on the management network are reached through the management
  VRF, like SSH. A server behind inside or outside needs `vrf: default`;
  traffic from the firewall itself isn't filtered by the rules.
- Logging a lot of traffic (every rule with `log: yes`) sends a lot of
  messages: one or two per connection.

## Monitoring (Prometheus and SNMP)

External monitoring systems can poll SJB-OS (0.9.13-r01 and later) two
ways, both from the management network only. Zoned interfaces never reach
them.

### Prometheus

`https://<management address>:8443/metrics` (the tag API's port and
certificate) serves Prometheus metrics, all named `sjbos_*`:

- **Interfaces:** bytes, packets, errors and drops in and out, and up/down.
- **Bonds:** each member's link (`sjbos_bond_member_up`), the member carrying
  traffic (`sjbos_bond_member_active`), and link failures
  (`sjbos_bond_failovers_total`).
- **LLDP:** neighbours heard per interface (`sjbos_lldp_neighbors`).
- **Sessions:** connections tracked, and the limit.
- **Security rules:** packets and bytes each rule matched, plus the default
  deny.
- **NAT:** translations per entry, and hairpinned connections.
- **IPS:** its state, signatures loaded and their age, matches by severity
  and action, and exceptions active or inactive.
- **App Identification:** bytes and connections of the top 50 applications.
- **TLS decryption:** its state, active connections and outcomes.
- **Log forwarding:** sent, dropped and queued messages per server.
- **Tags:** addresses per tag.
- **Services:** up or down, and whether the config needs them.
- **System health:** CPU, load, memory, disk and uptime.
- **Updates:** OS packages and a pending reboot; a downloaded SJB-OS release
  waiting to be installed, and the last update check.
- **Config:** the running revision, uncommitted changes, and whether the
  last commit succeeded.

A scrape needs an API key with the `metrics:read` scope. Superusers manage
keys in the CLI or on **System → Monitoring**:

```
admin@sjb-fw> request api-key add prometheus scopes metrics:read
API key prometheus (metrics:read), in use now:

  Yk3...

admin@sjb-fw> request api-key delete prometheus
```

Keys work, and stop working, at once; there's no restart. `show api-keys`
lists them, and `show metrics` prints what a scrape gets (`show metrics
ips` shows only the lines containing "ips"). Prometheus's scrape config:

```yaml
scrape_configs:
  - job_name: sjb-os
    scheme: https
    tls_config: {ca_file: lab-ca.crt}   # or insecure_skip_verify: true with the self-signed certificate
    authorization: {type: Bearer, credentials: Yk3...}
    static_configs:
      - targets: ["192.168.1.1:8443"]
```

Counters start again from zero when what they count restarts:
- **Rule counters** reset when the ruleset is reloaded.
- **IPS matches and log forwarding counts** reset when ngfwd restarts.
- **Application totals** reset when appidd restarts.

Prometheus's `rate()` handles these resets. A counter that couldn't be
read is never reported as zero: its last values are kept and marked stale
(below), or left out if it was never read. A chain that doesn't exist
because nothing of that kind is configured is not a failure. A counter
that reads zero is a real zero.

**How fresh the numbers are.** Prometheus and SNMP share one collection,
taken at most every 5 seconds however many clients ask; a client waits at
most 4 seconds for it, then gets the newest numbers there are. Each part
(`config`, `ips`, `decryption`, `nat`, `rules`, `appid`, `system`) has its
own state, in `sjbos_collection_state{section,state}` and
`sjbos_collection_timestamp_seconds{section}` (SNMP: `sjbCollectionTable`):

- **current:** read by the latest collection.
- **stale:** the last known values, with their read time. The latest read
  failed or didn't finish in time; a long commit (rebuilding the IPS
  signatures can take minutes) holds the parts ngfwd reads under its lock.
- **never:** not read since ngfwd started; those values are left out, not
  reported as zero.
- **failed:** every read failed; no values.

A service whose state comes from a stale read is reported neither up nor
down (`sjbos_service_up` is absent for it), and SNMP raises no fault from
stale or missing readings. Every command monitoring runs (`nft`,
`systemctl`) has a time limit, and a hung one holds up only the one
collection under way.

### SNMP

A read-only SNMP agent (net-snmp's snmpd, in the management VRF) answers:
- **v3 users:** SHA-256 or SHA-512 authentication, AES or AES-256
  encryption.
- **v2c communities:** only from the addresses listed in `managers`, since
  v2c sends the community in clear text.

It serves the standard MIBs (IF-MIB for interfaces, bonds and their members
included, HOST-RESOURCES-MIB, UCD-SNMP-MIB, and LLDP-MIB while
[LLDP](#lldp) is on) and SJB-OS's own, SJB-OS-MIB. That MIB covers the version,
config, sessions, IPS, decryption and App Identification, and has tables of
services, security rules, NAT entries, log servers and IPS matches by
severity. Its file is `/usr/share/sjb-os/mibs/SJB-OS-MIB.txt` on the
appliance (also in the repository). Its subtree is
`1.3.6.1.4.1.67878.1`, under SJB Consulting's IANA Private Enterprise
Number (67878). The values are at most 15 seconds old.

**From 0.9.19-r01 the subtree moved.** Before, it was
`1.3.6.1.4.1.8072.9999.9999.7`, under net-snmp's experimental arc. The
objects under it, their numbers and the traps are the same; only the
prefix changed. When upgrading, point pollers, saved OIDs and trap
filters at `1.3.6.1.4.1.67878.1`, and load the new MIB file. The old
prefix answers nothing after the upgrade (and again after a rollback to
an older version, the new one doesn't).

From 0.9.19-r02 the tables' index columns (`sjbServiceIndex` and the like)
are not served: they are not-accessible, as SMIv2 wants, and each row's
number is in its OIDs. The other columns keep their numbers.

Secrets never go in the config, which is kept in revisions, diffs and
backups of the config alone. v3 users and v2c communities are
*credentials*:
- **Who manages them:** superusers, with the commands below.
- **Where they live:** `/etc/ngfw/snmp-credentials`, readable by root only.
- **Backups:** backups with accounts carry them, encrypted.

The config names the credentials that may poll, and the ones traps use:

```
admin@sjb-fw> request snmp credential add nms v3 auth sha256 priv aes
Authentication passphrase for nms (8+ characters):
Again:
Privacy (encryption) passphrase, a different one:
Again:
admin@sjb-fw> configure
admin@sjb-fw# set snmp enabled on
admin@sjb-fw# set snmp location "Lab rack 1"
admin@sjb-fw# set snmp v3-users nms
admin@sjb-fw# set snmp-trap-receiver nms-server address 192.168.1.62 credential nms inform on
admin@sjb-fw# commit -m "SNMP"
admin@sjb-fw# exit
admin@sjb-fw> show snmp
```

Here is the same config in YAML:

```yaml
snmp:
  enabled: "on"
  location: Lab rack 1
  contact: lab admin
  v3_users: [nms]
  v2c_communities: [lab-ro]     # only with managers
  managers: [192.168.1.0/24]    # where v2c polls may come from
snmp_trap_receivers:
  - {name: nms-server, address: 192.168.1.62, credential: nms, inform: "on"}
```

Poll it from a manager on the management network, for example:

```
snmpwalk -v3 -u nms -l authPriv -a SHA-256 -A '<auth>' -x AES -X '<priv>' 192.168.1.1 1.3.6.1.4.1.67878.1
```

**Traps** go to every trap receiver: v2c traps, v3 traps, or v3 informs,
which are acknowledged and retried. They are sent on:
- **Link up/down:** IF-MIB `linkUp` and `linkDown`, within a minute (net-snmp
  checks link state every 60 seconds).
- **`sjbServiceDown`:** a service the config needs isn't running. It names
  the service, for example `suricata`, or `ngfwd` when its values are older
  than 60 seconds.
- **`sjbIpsEngineDown`:** rules use the IPS and Suricata isn't running.
- **`sjbCommitFailed`:** a commit failed to apply, or an unconfirmed
  commit was rolled back. It gives the reason. A config refused as invalid
  changes nothing and doesn't count.

The last three are DISMAN-EVENT-MIB `mteTriggerFired` notifications
carrying the trigger's name, checked every 30 seconds.

`request snmp credential change NAME ...` gives a credential new secrets,
in use at once. That's how to rotate them; the old ones stop working. A
credential the running or candidate config names can't be deleted. With
`enabled: off` (the default) snmpd is stopped and its config file removed.


**Credential guarantees.** Adding, changing, deleting and restoring
credentials are serialised with commits and candidate edits. A credential
the running or candidate config names can't be deleted or change kind, and
the running config can never name a missing credential. A backup's
credentials are merged, never removing any, and checked against the config
before anything is written. The credentials file is checked as a whole
whenever it is read or written: unique names, the reserved internal name,
valid secrets and the internal passphrase. A damaged file is reported
(`show snmp`) and never written over. Errors never quote a secret.

**When snmpd doesn't start.** A restart request isn't taken as proof:
`show snmp` reports the agent as starting until snmpd is seen running, and
then as running. If it isn't running 20 seconds after a request, or it
stops later, ngfwd starts it again, waiting 10 seconds and then twice as
long each time, up to 5 minutes. After 6 starts it stops trying. It tries
again after the next commit, or when the SNMP config or a credential
changes. The security policy is never rolled back because of snmpd; the
problem shows in `show snmp`, the Monitoring page and a commit's warnings.

**Isolation.** snmpd listens on UDP 161 in the management VRF. The
firewall's input chain drops it on every zoned interface, VLANs and other
VRFs included, whatever the `managers` list says. v2c is answered only from
`managers`, and v3 only at authPriv. While snmpd's package installs during
an upgrade, it briefly runs with Debian's own config, which listens on
loopback only, until ngfwd stops it (within 10 seconds) or applies its own.
The boot test checks all of this, across a reboot.
## Backing up and restoring the configuration

A backup is one text file holding the running config, and optionally the
users, roles, API keys, SNMP credentials and the VPN server key. It is plain text so it can travel through
the CLI's copy and paste as well as the web UI:

```
SJB-OS backup of sjb-fw, 2026-11-21T10:00:00Z, by web:admin: config and accounts, encrypted
-----BEGIN SJB-OS BACKUP-----
eyJoZWFkZXIiOnsiZm9ybWF0Ijoic2piLW9zLWJhY2t1cCIs...
-----END SJB-OS BACKUP-----
```

- **Config only:** anyone whose role can view every config area. Not
  encrypted unless you give a passphrase; a checksum catches a damaged
  file (but not a deliberate edit).
- **With users, roles and API keys:** superusers only, and always
  encrypted (AES-256-GCM, with a key made from your passphrase by
  PBKDF2-SHA256): the file then holds the API keys, the SNMP credentials,
  the VPN server key
  and both password
  hashes of every user (the web UI's and the login's), so keep it like a
  password. Without the passphrase it can't be restored.

**Back up:** System → **Backup** → Download backup (tick the accounts box
for users, roles and keys, and give a passphrase), or in the CLI:

```
admin@sjb-fw> request backup export            # config only
admin@sjb-fw> request backup export accounts   # asks for a passphrase twice
```

The CLI prints the backup; copy everything from the first line to the END
line into a file.

**Restore:** System → **Backup** → choose the file (or paste it) → Check
backup shows where it came from; pick what to restore and Restore. In the
CLI, `request backup restore` (config), `request backup restore accounts`,
or `request backup restore config accounts`, then paste the backup and
give the passphrase if it has one.

- **The config never goes straight onto the firewall.** It becomes the
  candidate, with the same checks as any edit: it must be valid on this
  version, and your role must be able to change every area it changes.
  You see the diff against the running config, then commit it as usual;
  the web UI offers a commit with a 10-minute confirm timer, and in the
  CLI use `commit -m "restore" -confirm 10m`, so a backup from another
  firewall (other interfaces, other addresses) rolls back on its own if
  you lose access. `revert` discards it.
- **Users, roles, API keys, SNMP credentials and the VPN server key** (superusers) take effect at once: they are
  not part of the config's revisions, so a config rollback never undoes
  them. The backup's custom roles are added or replace those of the same
  name; its users are added or updated with their role, enabled or
  disabled state, SSH keys and passwords (the same passwords work on SSH,
  the console and the web UI); users the backup doesn't have are kept,
  and `admin` and the user restoring are left as they are. The tag API key
  file is replaced and the new keys work at once. Restored users' sessions
  end. With the VPN server key restored, devices issued on the old
  firewall connect to the new one (once its endpoint points there). A
  config-only backup has no key: a new appliance makes its own, and
  every device needs a new config (`request vpn peer rekey`).
- A backup from a newer SJB-OS whose format or config this version can't
  read is refused; upgrade first.

## Memory

| What runs | RAM |
| --- | --- |
| Rules, NAT, routing, App Identification | 2 GB |
| The IPS (Suricata, the full ET Open set) | 4 GB |
| The IPS and TLS decryption together | 6 GB |

Suricata alone uses about 1 GB, and more for a short time when it loads new
signatures. tlsd may use up to 1 GB (its limit) with many connections
being decrypted.

**Swap (from 0.9.17-r03):** the appliance keeps a 1 GB swap file,
`/var/swap`, used only under memory pressure (`vm.swappiness` 10). Without
swap, an appliance that runs short of memory doesn't fail cleanly: the
kernel evicts programs' code and keeps reading it back, and the box stops
responding until it is rebooted. With swap it slows down instead. The file
is made once, when ngfwd first starts, and only if the disk has 4 GB free;
otherwise the system log says why there is none (an 8 GB disk from an older
OVA usually hasn't: [grow it](#disk)). Prometheus reports
`sjbos_swap_total_bytes` and `sjbos_swap_free_bytes` beside the memory
figures.

## Disk

The OVA's disk is 20 GB (8 GB before 0.9.18). To give an appliance more:

1. In vSphere, **delete the VM's snapshots** (a disk with snapshots can't
   be extended), then Edit Settings → Hard disk 1 → the new size. The VM
   can stay running.
2. The appliance grows its root partition and filesystem into the new
   space by itself, at the next boot, upgrade or ngfwd restart, and then
   makes the swap file if it has none. To do it now, without a restart:

```
admin@sjb-fw> request system disk grow
Grow the root filesystem into the rest of the disk (and add the swap file if there's room)? Traffic keeps flowing. [yes/no] yes
root filesystem grown to 20GB
1 GB swap file created (/var/swap)
disk:     20.0 GB (sda), root partition 19.9 GB
root:     19.6 GB, 15.2 GB free
swap:     1.0 GB, 1.0 GB free
```

or **Grow disk** on System → Administration, which also shows the disk,
free space and swap. `show system disk` reports the same, and says when the
disk has space the root filesystem doesn't use yet (also
`sjbos_disk_unallocated_bytes` in Prometheus). Growing needs the same
permission as a reboot (change upgrades), and waits while an upgrade runs.

Only the root partition grows, and only into space after it; nothing
shrinks. Growing keeps traffic flowing: ext4 grows while mounted.

Growing is two steps: the partition (`growpart`), then the filesystem
(`resize2fs`). If the second fails, the system log says so with the tool's
own message, for example

```
sjb-migrate: resize2fs /dev/sda1 failed after the partition grew (exit 1): resize2fs: Device or resource busy while trying to open /dev/sda1; the partition is ready, retry with `request system disk grow`
```

and `request system disk grow` (or **Grow disk**) reports the failure
instead of claiming success. Retrying finishes the job: the partition
already fills the disk, and the filesystem is grown into it (from
0.9.18-r02; 0.9.18-r01 skipped the filesystem on a retry). At start and
during upgrades a failure is only logged; the appliance carries on.

## Upgrading

From 0.3.0 on, SJB-OS upgrades in place. Each release has a signed
`sjb-os-<version>.upgrade` bundle next to the OVA. It replaces the SJB-OS
programs and appliance files (ngfwd, fwctl, units, scripts) and nothing else:
config, revisions, tags, keys, certificates, passwords and network settings
stay as they are.

**Online (from 0.9.17):** the appliance checks its update server once a day,
downloads a newer release and verifies it, then waits for you to install it;
see [Online updates](#online-updates) below.

**From the web UI:** System → Administration → Upgrade, choose the `.upgrade` file, *Upload
and check* (the signature is verified before anything is installed), then
*Install*. The page reconnects when ngfwd is back; log in again.

**As root** (the operator CLI has no file transfer): copy the file over with
your root key (`root_ssh_key`) and run

```bash
fwctl upgrade verify sjb-os-0.4.1.upgrade   # optional: check it first
fwctl upgrade apply sjb-os-0.4.1.upgrade
fwctl upgrade status                           # version and history
```

`show version` in the CLI shows the version and history.

During an upgrade ngfwd restarts. The kernel keeps enforcing the running
ruleset meanwhile, so traffic is not interrupted. If ngfwd does not come back
answering with the same running revision within 30 seconds, the previous
files are put back automatically and the upgrade is reported as failed.
`fwctl upgrade rollback` as root (or the button on System → Administration) returns
to the version before the last upgrade.

**TLS decryption during an upgrade (from 0.9.18-r03).** tlsd and the
cleartext loop it uses run as their own services, so an ngfwd restart leaves
them on the old code. When an upgrade (or a rollback) changes tlsd or the
loop and decryption is running, it restarts them itself once ngfwd is back:
the loop first when it changed, then tlsd. It then checks that a new tlsd
process runs the installed binary and answers, and says so:

```
TLS decryption: tlsd restarted on the installed version (process 4211); connections it was carrying were cut
```

- **Connections through tlsd are cut** when it restarts, as when tlsd stops
  for any reason. New connections bypass it, undecrypted and still filtered
  by the rules, until it answers again (fail-open), usually within a few
  seconds. A seamless handover isn't supported.
- **An upgrade that doesn't change tlsd or the loop leaves them running.**
  With decryption off in the config nothing is started; tlsd starts on the
  new version when decryption is turned on.
- **Whether decryption should run comes from the config**, not from tlsd's
  state (from 0.9.18-r04): with decryption on, a tlsd that has failed or
  stopped is restarted on the installed version and must come up like any
  other, or the upgrade fails as below. (0.9.18-r03 took a failed tlsd for
  decryption off and reported success.)
- **If the new tlsd doesn't come up** within 30 seconds, the upgrade fails:
  the previous files are put back, the previous tlsd is activated again, and
  the history says why (with tlsd's last log lines). If the previous one
  doesn't come back either, `show version` says RECOVERY REQUIRED.
- **Recovery** (an install or rollback cut short) that puts TLS files back
  restarts tlsd once ngfwd is up, without waiting for it.
- **tlsd resets its loop connections when it stops** (from 0.9.18-r03), so
  the restarted tlsd finds the clients' addresses free. When 0.9.18-r02's
  tlsd is the one stopped (installing 0.9.18-r03 over it), its closing
  connections hold a few clients' addresses for up to about a minute, and
  those clients' next connections from the same port are reset.
- **A rollback stops tlsd** before the older files go back, and the
  restored version starts it again. **The IPS keeps running** (from
  0.9.19-r02, into 0.9.12-r02 or later): the restored version has Suricata
  reload its rules live, so inspection carries on. A rollback to an older
  version stops the IPS too, and traffic its rules cover passes uninspected
  until Suricata has loaded its signatures again (`show ips` says
  INSPECTING).

Also, whenever ngfwd starts with decryption on, it checks the running
tlsd's binary against the installed one and restarts a tlsd an upgrade
replaced (the log says "tlsd runs an older binary than the installed one").
That covers installs by older versions' installers, which restart only
ngfwd.

Before 0.9.18-r03 an upgrade left a running tlsd on the old code until a
reboot or decryption was turned off and on. The installed version's code
runs an install, so installing 0.9.18-r03 over an earlier version restarts
only ngfwd; the new ngfwd then restarts tlsd on the new binary, but the
older installer doesn't check that it came up: look at `show decryption`
afterwards. A change to the loop alone isn't picked up that way; 0.9.18-r03
doesn't change the loop.

The older version may not understand settings added since (DHCP servers,
application rules and groups). So if the config changed after the upgrade,
the rollback commits the config that was running at the upgrade again, as a
new revision, before the older version starts. Nothing is lost: the later
revisions stay in the history (`show revisions`, `show revision N`), and
`fwctl upgrade rollback` says which ones they are. An unchanged config is
left alone. Upgrades made with 0.7.0 or later save that config with the
backup; for older ones the rollback takes the last revision committed before
the upgrade.

Only bundles signed with the SJB-OS release key are accepted, and only
newer versions (`-reinstall` re-applies the installed one). Versions are
MAJOR.MINOR.PATCH with an optional suffix: `-rNN` is a revision build after
that release (0.6.1 counts as 0.6.1-r00, then r01, r02, ... compared as
numbers), and any other suffix, such as `-rc1`, comes before the release.

### Online updates

From 0.9.17 the appliance looks for new releases itself. Once a day, over
the outside link, it asks its update server for the newest release. When
that release is newer than the one installed, it downloads it, checks it
and keeps it, ready to install. **It never installs anything on its own:**
an admin installs it when it suits them.

```
admin@sjb-fw> show system updates
update server: https://updates.os.sjbconsulting.ai
daily check:   on; checked daily over the outside link
installed:     SJB-OS 0.9.17-r01
last check:    2026-12-04 09:12, downloaded SJB-OS 0.9.18-r01 (signed by sjb-os-release); ready to install
latest:        SJB-OS 0.9.18-r01  (https://github.com/stevejboyle/sjb-os/releases/tag/v0.9.18-r01)
downloaded:    SJB-OS 0.9.18-r01 (167 MB, 2026-12-04 09:12), ready: request system upgrade install
admin@sjb-fw> request system upgrade install
Install SJB-OS 0.9.18-r01 over 0.9.17-r01 now? ngfwd restarts (traffic keeps flowing); the session reconnects when it is back. [yes/no] yes
```

- **Check now:** `request system upgrade check` (or *Check now* on System →
  Administration). A download can take a few minutes; `show system
  updates` shows when it's done.
- **Install:** `request system upgrade install`, or the *Install* button on
  the same page. It is the same upgrade as an uploaded bundle: the
  automatic restore if ngfwd doesn't come back healthy, and the rollback
  afterwards. It is refused while a commit waits for confirmation. `show
  version` and the web UI's header say when a release is waiting.
- **What is checked:**
  - The server publishes a small release index signed with the SJB-OS
    release key. From 0.9.17-r02 appliances read `v2/stable.json`, which
    carries a sequence number and an expiry (90 days after it was
    published). The appliance checks the signature and refuses an expired
    index, one published more than a day ahead of its clock, a lower
    sequence number than one it has accepted, and a different index under
    a sequence it has accepted. The same index again is fine. It remembers
    the last accepted sequence per server and signing key, in its own file;
    a failed check never moves it. (0.9.17-r01 reads `v1/stable.json`,
    which the server keeps publishing.)
  - Expiry limits how long an old index can be replayed. It can't make an
    appliance find a newer release if something blocks its connection to
    the server: watch `sjbos_update_check_age_seconds` and
    `sjbos_update_last_check_success`.
  - Freshness needs a correct clock: checks wait until NTP has synchronized
    it (`show system time`; servers with `set system ntp-servers [ ... ]`,
    Debian's pool by default) and say so instead of guessing.
  - Every download is HTTPS, redirects included (a redirect to plain http,
    or one carrying a user name or password, is refused), with the
    server's certificate checked.
  - The bundle the index names is downloaded to a file named by its
    SHA-256, and its size and SHA-256 must match the index. A new download
    never overwrites a bundle already downloaded, and needs room for itself
    plus 64 MB, not counting anything it would later replace.
  - Then the bundle's own signature is verified, just as for an upload.
  - Only newer versions are downloaded, and only when there is room on the
    disk.
  - A failed check leaves a downloaded release in place and is reported in
    `show system updates`, the system log, and the
    `sjbos_update_last_check_success` metric.
- **What the server sees:** plain HTTPS GETs from the appliance's outside
  address, with the User-Agent `SJB-OS/<version>`. Nothing else is sent.
- **Settings** (permission area `upgrades`):
  - `set system update-check off` stops the daily check.
    `request system upgrade check` still works.
  - `set system update-server https://HOST[/PATH]` uses another server, such
    as your own mirror of `v2/stable.json`, `v2/stable.json.sig` and the
    bundles. `delete system update-server` goes back to the default. A
    server change starts a separate replay record; the old server's is kept.
  - If the replay record is ever damaged, checks stop with a message
    saying so; as root, `fwctl upgrade reset-trust` clears it.
- **No internet access:** turn the check off and upload bundles by hand as
  before.
- **Monitoring:** Prometheus has `sjbos_update_available` (1 when a release
  is downloaded and waiting), `sjbos_update_last_check_success` and
  `sjbos_update_check_age_seconds`. The status API has `GET /v1/updates`.

### One operation at a time

An install (online or uploaded) or a rollback reserves itself before it
starts. For an install, the reservation names the exact bundle the admin
chose, by SHA-256 and version, and the installer installs only that file,
checking its hash, version and signature again on the bytes it installs.
While one is reserved or running:

- commits and `rollback N` are refused (an upgrade restarts ngfwd and may
  restore the config); the automatic rollback of an unconfirmed commit
  still runs;
- other installs, rollbacks, uploads and update checks are refused;
- the refusal says what is running, by whom and since when (HTTP 409 in
  the API).

Installs and rollbacks are refused while a commit waits for confirmation.
A reservation nothing acts on (ngfwd restarted before the install began)
is cleared when ngfwd starts; one older than 15 minutes with nothing
running stops counting; root can clear one with `fwctl upgrade release`.

### Interrupted upgrades and recovery

Every install and rollback records its progress in a journal, synced at
each step: backup made and checked, files installed, ngfwd healthy, OS
packages, done (and for a rollback: packages restored, files restored,
done). Before ngfwd starts, `fwctl upgrade recover` reads it:

- an upgrade cut short before ngfwd came back gets the previous version's
  files back from the backup;
- a rollback cut short is finished (packages, files, config);
- an upgrade whose files are in but whose OS packages didn't finish
  resumes them (they retry at every ngfwd start).

Each step can safely run again. `show version` and the web UI say when the
last operation was interrupted and recovered.

An upgrade counts as complete only once its OS packages are installed:
until then `show version` says the packages are still installing. If they
fail, it says **RECOVERY REQUIRED** with dpkg's error. Then:

1. Look at the error (`show version`, `fwctl packages status` as root).
   They retry when ngfwd next starts (`systemctl restart ngfwd` as root).
2. If they keep failing, `fwctl upgrade rollback` returns to the previous
   version: its packages first, then its files and config.
3. If a rollback itself stops with RECOVERY REQUIRED, run it again once
   the cause is fixed (it picks up where it stopped). If dpkg's database is
   damaged, `dpkg --configure -a` as root, then the rollback. If the
   software is mixed beyond that, redeploy the OVA and restore a backup.

A failed upgrade is undone in dependency order: OS packages first, while
the new files are still in place, then the files, then ngfwd is started
and checked.

**What can't be undone.** Debian package operations aren't transactional.
A package rollback reinstalls the saved earlier versions and removes what
the upgrade added, but a maintainer script that ran can't be unrun, and a
failure part way through can leave some packages restored and some not:
status says so, never "complete". A restored kernel or library takes
effect only after a reboot (`show version` says "reboot required").
Kernel cleanup never removes the kernel the rollback target ran.

### Memory during an install

An install restarts ngfwd and the services around it. From 0.9.17-r03 it
reads the bundle from disk as it goes (a few MB of memory, whatever the
bundle's size), and it refuses to start when less than 256 MB is free
(available memory plus free swap):

```
not enough free memory to install safely (180 MiB available, 256 MiB needed):
reboot the appliance, or stop what is using memory, then try again
```

The CLI, the web UI and the online install all say this. As root at the
console, `fwctl upgrade apply -force-memory FILE` installs anyway; stop the
IPS first (`systemctl stop sjb-ips`) if you do. Rollbacks aren't checked:
they read no bundle.

**Before 0.9.17-r03 the installer held the whole bundle in memory**, about
600 MB for a 175 MB bundle, and the online update's check about as much
again. On a 4 GB appliance running the IPS and TLS decryption that was
enough to freeze it (with no swap, nothing gets killed; the system just
stops responding) until it was rebooted. The installed version's code runs
an install, so **when upgrading from 0.9.17-r02 or earlier, reboot the
appliance just before installing**.

### Upgrading from 0.9.17

To bring an appliance deployed from an earlier OVA to the 0.9.18 defaults,
in vSphere give it **6 GB of RAM** (that needs a power-off) and a **20 GB
disk** (snapshots deleted first), then install 0.9.18. The upgrade grows
the root filesystem into the disk and makes the swap file; nothing else is
needed. From 0.9.17-r02 or earlier, reboot just before installing (see
[Memory during an install](#memory-during-an-install)).

### Upgrading from 0.9.17-r02

- Reboot just before installing (see above): 0.9.17-r02's installer still
  reads the bundle into memory.
- The appliance gets a 1 GB swap file (see [Memory](#memory)) when ngfwd
  first starts on 0.9.17-r03. A rollback to r02 turns it off and removes
  it.

### Upgrading from 0.9.17-r01

- 0.9.17-r01 reads the v1 index and stays on it until upgraded; from
  0.9.17-r02 the appliance reads v2. Install 0.9.17-r02 by upload or online
  (r01's online update finds it through v1).
- systemd-timesyncd installs in the background with the bundle's
  packages; until it has synchronized the clock, online update checks say
  "clock not synchronized".
- A bundle 0.9.17-r01 downloaded (`incoming/auto.upgrade`) is kept and
  still installable; new downloads are named by their hash.
- Country databases saved by r02 keep the legacy file names too, so a
  rollback to r01 still reads them.
- New on rollback to r01: the protections above go away with r02's code
  (r01 has none of them).

### Debian security updates and the kernel

From 0.9.14 each bundle also carries Debian's updates for the packages the
appliance runs: security fixes, point-release updates and a new kernel when
there is one, as signed files inside the bundle (no internet access needed).
They install in the background after the upgrade (`sjb-packages`), only
where the bundled version is newer, never as a downgrade:

```
admin@sjb-fw> show version
installed: SJB-OS 0.9.14-r01
rollback:  `fwctl upgrade rollback` returns to 0.9.13-r03
OS packages: N updated (M security) at 2026-11-27 14:02
kernel:      6.12.117+deb13-amd64
REBOOT REQUIRED: kernel 6.12.118
```

- **Reboot:** a new kernel takes effect only after a reboot, which SJB-OS
  never does on its own. `show version`, System → Administration, the
  `sjbos_reboot_required` metric and `sjbRebootRequired` (SNMP) say when one
  is needed. Reboot at a time that suits you: `request system reboot` in the
  CLI, or **Reboot now** in the web UI (users who may change upgrades).
  Traffic stops for about a minute. The previous kernel stays installed as a
  fallback; older ones are removed once the newest is running. A reboot is
  *recommended* (not required) after updates to libc6, systemd or OpenSSL,
  so long-running services pick them up.
- **Rollback:** before replacing a package, the install saves the installed
  version (rebuilt from dpkg's own records, changed config files included)
  beside the upgrade's other backups. `fwctl upgrade rollback` puts those
  versions back first, then removes the packages the upgrade added, the new
  kernel included. If the appliance was already running that kernel, it is
  removed anyway and a reboot is required: until then, kernel modules that
  aren't loaded yet can't be loaded. A package something else still needs
  is kept, and the rollback says which. Upgrades made before 0.9.14 saved
  nothing, so their rollback leaves the packages as they are.
- **Status:** `fwctl upgrade status` (and `show version`) gives the result
  of the last install, or why it failed; `fwctl packages status` lists every
  package changed. A failed install is retried the next time ngfwd starts.
- **Disk space:** an install needs room for the new packages plus the saved
  copies, with 200 MB to spare, and stops before changing anything if there
  isn't.
- Between releases, `apt update && apt upgrade` as root still works (the
  appliance reaches the Debian mirrors over the outside link); a rollback
  then puts back only what the bundle's install changed.

### Appliances older than 0.8.0

Bundles install on 0.8.0 or newer. An older appliance can't be upgraded in
place: deploy a new OVA (vSphere 8.0 U1 or later) and move the policy and
tag registrations over:

1. On the old appliance, save the policy (`show running`) and, as root, the
   tag registrations (`/var/lib/ngfw/tags.json`).
2. Deploy the new OVA with the same networks and settings.
3. Restore the policy through the new appliance's CLI, and the tags as root:
   ```bash
   ssh admin@<new-mgmt-ip> load < running.yaml
   ssh admin@<new-mgmt-ip> 'commit -m restore -confirm 5m'
   ssh admin@<new-mgmt-ip> confirm
   scp tags.json root@<new-mgmt-ip>:/var/lib/ngfw/ && ssh root@<new-mgmt-ip> systemctl restart ngfwd
   ```

Interface names are the same on every appliance, so configs move between them
unchanged. The full history lives in `/var/lib/ngfw/revisions/`.

## Troubleshooting

- **Console MACs don't match the vSphere adapters.** The NICs were mapped in a
  different order. Redeploy with adapter 1/2/3 on mgmt/inside/outside.
- **Can't reach mgmt.** Check the console for the mgmt address. Policy never
  filters mgmt, so this is addressing or port-group, not the firewall.
- **A commit broke something.** If it was committed with `-confirm`, wait for
  the rollback. Otherwise `show revisions` and `rollback N` in the CLI.
- **Inside clients can't get out.** Check their gateway and DNS, that outside
  has an address (`show interfaces`) and a default route (`show routes`),
  and `show ruleset`.
- **Outside has an address and route but nothing gets through.** `show arp
  outside`: the gateway should be `REACHABLE` with a MAC. `INCOMPLETE` or
  `FAILED` means the router isn't answering at Layer 2 (check the outside
  port group: connected, right VLAN, not 4095 unless you use VLANs).
- **A route says its gateway "isn't on a connected network".** No interface
  in that VRF has an address on the gateway's network: usually outside has
  no address (DHCP got no lease). Set one; see
  [Interface addresses](#interface-addresses).
- **Locked out of the CLI.** If another superuser can log in, they can
  unlock you or set your password. Otherwise `admin` can always log in on the
  VMware console, or log in as root with your root key (or on the console)
  and reset a password with `fwctl web-passwd -user NAME`. With no
  root access set up, see the recovery steps in [Root access](#root-access).

## Limits

- Runs in real use on ESXi; every release is also tested in QEMU with
  VMware's device models.
- IPv4 only. The management default route comes only from the deployment
  settings.
- A published server must be in the same VRF as the interface its traffic
  arrives on; hairpin NAT reaches it from that VRF only.
- App Identification rules can't use nDPI's risk scores yet. The IPS blocks by
  dropping (no reset); at most 35 signatures can have exceptions, and an
  exception that finds no free code stays inactive until a later commit.
- TLS decryption is meant for outbound connections in the default VRF (it
  decrypts published servers' traffic only if a rule says so, and visitors
  then get certificate warnings), with no revocation checking; decrypted web traffic uses HTTP/1.1 where the client
  allows it.
- The web UI and tag API certificate is self-signed (`curl -k`) until you
  import your own; there is no ACME (automatic certificates) yet.
- Users are local to the appliance: no LDAP, RADIUS, SAML or OIDC yet. The
  web UI and SSH/console count failed logins separately.
- Debian updates and the kernel arrive only with SJB-OS releases (or `apt`
  as root between them). A kernel update needs a reboot, which you start;
  there is no live patching.
- Users can log in over SSH with a password. For anything beyond a lab, give
  each user an SSH key and a strong password.
- No root key or password ships with SJB-OS; root has only what you set at
  deploy time.
- Some admin tasks (logs, Debian updates) still need root; they move into
  the CLI over time.
- Log forwarding sends what is written from the first commit of a server
  on, with a per-server queue of 10,000 messages (dropped oldest first,
  and counted); no store-and-forward to disk, no RELP. Servers are IPv4
  addresses, not names.
- Monitoring numbers can be up to 5 seconds old, by design (one shared
  collection); during a long commit, parts are stale and marked so.
- SNMP is read-only (no sets) and has no SNMPv1. Traps are the four kinds
  above, with no custom thresholds. An inform to an unreachable receiver
  holds up the agent's answers for a few seconds, so prefer traps for a
  receiver that is often down.
- Bonds are active-backup only (no LACP), and extra NICs are only bond
  members. LLDP has no LLDP-MED and no per-interface transmit settings.
- The remote access VPN has one tunnel (wg0) and is for people's devices
  only: no site-to-site tunnels, no IPv6 inside the tunnel, and no
  sign-in beyond the device's key (no second factor). Tested in the lab,
  the QEMU boot test and with real devices over the internet.
- After the IPS blocks a connection, the firewall keeps treating it as
  blocked for about 5 minutes after its last packet. A new connection from
  the same client address and source port to the same server and port in
  that time is dropped silently and times out. Clients normally pick a new
  source port for each connection, so this shows only with clients that
  reuse ports quickly.
- Restoring users and roles merges (it never deletes a user or role) and
  applies at once; only the config restore goes through commit and
  rollback.

## Building the OVA

For maintainers. From the repo root:

```bash
nix develop                               # or any shell with Go 1.26.10 or newer
NO_BUNDLE=1 VERSION=1.0.0-r00 deploy/appliance/build.sh  # local OVA without a signing key
```

The build produces `build/appliance/sjb-os-<version>.ova` and a `.raw` disk
for boot tests. With a signing key, omit `NO_BUNDLE=1` to build the signed
`sjb-os-<version>.upgrade` bundle as well.

The bundle is signed with the release key at
`~/.config/sjb-os/upgrade-signing.key` (override with `SIGNING_KEY=`); its
public half is `rootfs/usr/share/sjb-os/upgrade-keys/sjb-os-release.pub`,
baked into every image. Without the private key the build stops unless you set
`NO_BUNDLE=1` to build just the OVA.
Keep the key backed up (for example in 1Password): appliances only accept
bundles it signed, so losing it means the next release needs a redeploy. To
rotate it, ship a bundle signed with the old key that adds the new `.pub`.

Release images carry no root key. For your own lab images,
`ROOT_KEY_FILE=~/.ssh/id_ed25519.pub` bakes that key into
`/etc/ngfw/root_authorized_keys` (the build warns, and such an image must
never be published); without it the build checks that the image has no root
key at all. Needs Docker with linux/amd64 support (OrbStack or Docker Desktop
on Apple Silicon). The first build downloads Debian's generic cloud image
(about 400 MB) and checks its SHA-512.

Before handing out a build, boot-test it:

```bash
deploy/appliance/boot-test.sh build/appliance/sjb-os-<version>.raw
```

This boots the disk in QEMU with VMware's pvscsi disk controller and vmxnet3
NICs and runs 80 checks: first boot, the tag API, the captive CLI and root access
(including configuration mode: set, move, commit, rename, delete)
(shell and sudo refused, no file transfer, root key only), one password
(changed in the web UI, then with the CLI's `passwd`), static routes
(installed in both tables, put back after deletion, removed), VRFs and VLAN
subinterfaces (overlapping addresses, conntrack zones, VRF and leak routes,
self-healing, removal, a VRF client blocked from the firewall), BGP and OSPF against a peer router in a network
namespace (FRR installed from the bundle, sessions up, routes both ways,
firewall openings, UI and CLI views), both logs in
the web UI and the CLI, a pending
commit surviving an ngfwd restart and then rolling back, the web UI (login,
adding a rule, commit-confirm), upgrades (a good bundle from the UI, a
tampered one, a broken one that must roll itself back, `fwctl upgrade
rollback`) and apt. Needs qemu, curl, python3, Go, net-snmp's client
tools (with SHA-256; macOS's own snmpget lacks it) and the signing key; on a
Mac, run it as `nix develop -c nix shell nixpkgs#qemu nixpkgs#net-snmp -c
deploy/appliance/boot-test.sh ...`, and keep the Mac awake (lid open): a
sleeping host freezes the VM and fails checks. Password logins go through
ssh's own askpass hook, so no sshpass is needed. The test gives the VM a throwaway root key
and console password for each run, through QEMU's firmware config, as an
operator would at deploy time (base images from before 0.9.9 use their
built-in key instead, from the SSH agent).

`boot-test.sh OLD.raw NEW.upgrade` upgrades the image to the bundle right
after first boot, then runs every check against the new version: the test
for bundle-only builds (`BUNDLE_ONLY=1 VERSION=x.y.z deploy/appliance/build.sh`),
which skip the OVA.

Given an older image and a bundle, `boot-test.sh OLD.raw NEW.upgrade`
upgrades it first and tests the new version, rolls back to the image's
version after a commit (the config running at the upgrade comes back) and
upgrades again.

What goes into the image: `rootfs/` is copied over the root filesystem
(systemd units, first-boot and console scripts, sysctl and sshd settings,
the upgrade signing key); the same overlay plus the binaries is what an
upgrade bundle carries;
`build-image.sh` installs packages, removes cloud-init, masks
`nftables.service` (it would flush ngfwd's ruleset) and adds the VMware
storage drivers to the initramfs; `sjb-os.ovf.in` is the OVF template.
