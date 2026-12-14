# SJB-OS: an experiment in building systems software with AI

**The goal of this project is to find out how far one person can get
building a real, complex piece of systems software (here, a firewall
appliance) by directing an AI coding assistant instead of writing code, and
to record the evidence honestly: what got built, how it was tested, and how
much human time it took.** It is not an attempt to build a firewall anyone
should rely on.

> **An experimental demonstration of AI-generated software for isolated lab
> use. Not a commercial, supported, or production-ready security product. Do
> not rely on it to protect production systems. Working code does not
> establish security effectiveness, resilience, or operational readiness.**

## Documentation

- [1.0.0 release summary](docs/SJB-OS-release-summary.pdf) — Two pages covering what Steve built, what the tests verified and where to download the OVA.
- [Product brief](docs/SJB-OS-product-brief.pdf) — A two-page comparison of AI-assisted development and conventional engineering estimates.
- [Administrator guide](docs/SJB-OS-administrator-guide.pdf) — How to deploy, configure and run SJB-OS.

## How it was built

Steve Boyle used Claude Code to generate the project-specific implementation,
tests, and documentation under his direction. He also used ChatGPT to review
the code and help optimize and finalize the solution, including identifying
correctness gaps and defining release-readiness fixes. Steve supplied the
architecture, requirements and decisions, and tested the results on his own
lab appliances.

> I intentionally did not write, or even look at, a single line of code
> during this whole process. That isn't a good idea, and it isn't how a real
> software design process should ever work. It's simply an example of where
> we are today.
>
> Steve Boyle, SJB Consulting

That statement is about Steve's own work: the code was still reviewed, by
AI (ChatGPT) and by the automated tests and boot tests described below.

## The evidence

- **Time:** 36 days of calendar time (2026-11-08 to 2026-12-13, 69
  releases through 1.0.0-r00) and about 48.1 hours of Steve's active
  time. The first milestone took nine days (to 0.9.9-r08, 38 releases)
  and 27.3 hours, of which 22.9 took it to its first full release
  (0.9.9-r03) and 0.6 went on TLS decryption (0.9.9-r04 to r06). The
  rest went on multiple users, inbound NAT, trunks, the DMZ lab, review
  follow-ups, log forwarding and backups, and the management
  certificate, hairpin NAT, IPS exceptions, and monitoring (Prometheus
  and SNMP) and its hardening, and Debian security updates and the
  kernel through the signed bundles. The hours are estimates of active time derived from the session
  transcripts, not stopwatch measurements: a gap between Steve's messages
  counts in full up to 30 minutes and as 5 minutes beyond that, and twenty-four
  figures (three of 0.5 hours: his ChatGPT reviews and the 2026-11-21
  follow-ups; 1.3 hours for 0.9.13-r01; 0.3 for 0.9.13-r02; 0.8 for
  0.9.13-r03; 1.0 for 0.9.14-r01; 1.3 for 0.9.15-r01; 1.3 for 0.9.16-r01; 1.5 for 0.9.17-r01; 2.0 for 0.9.17-r02; 0.5 for 0.9.17-r03; 0.5 for 0.9.18-r01; 0.25 for 0.9.18-r02; 0.25 for 0.9.18-r03; 0.25 for 0.9.18-r04; 0.25 for 0.9.19-r01; 0.25 for 0.9.19-r02; 0.5 for 0.9.20-r01; 0.25 for 0.9.20-r05; 0.5 for 0.9.20-r06; 1.25 for 0.9.21-r01; 0.25 for 0.9.21-r02; 1.5 for the final review and soak) are his own
  estimates. Row by row:
  [docs/effort-log.md](docs/effort-log.md).
- **AI cost:** a $20/month Claude Pro plan. The 2.4 billion tokens it
  used through 2026-11-25 (nearly all cached context, counted from the
  session transcripts) would cost about $760 at Claude API list prices.
  ChatGPT's review isn't included.
- **Size:** on 2026-11-25, about 43,300 lines of Go, C, JavaScript, shell
  and Python, not counting comments and blank lines: 29,400 product,
  13,900 tests and test tools (the lab gates and client harnesses), with
  280 Go test functions. (Counted with a simpler script than the 28,500
  published for 2026-11-17; it gives 27,700 for that date.)
- **Testing:** unit tests, network-namespace gates in CI (including
  established sessions across policy changes), and a QEMU boot test with
  VMware's device models: about 190 end-to-end checks of first boot,
  policy, application identification, intrusion prevention, TLS
  decryption, routing, DHCP, upgrades and rollback (every release through
  0.9.9-r08; since then, version bumps, while revisions run the tests that
  cover what changed). From a client VM behind the firewall,
  [`tools/fw-traffic-test.sh`](tools/fw-traffic-test.sh) exercises App
  Identification, the IPS and TLS decryption, and
  [`tools/policy-test.sh`](tools/policy-test.sh) checks the
  [best-practice policy](examples/best-practice.yaml): 47 checks passed,
  none failed, on Steve's appliance on 2026-11-17. That run predates a
  2026-11-21 harness fix: its risky-application checks could count a
  local curl failure, such as an untrusted certificate, as a block. They
  now count only a refused, dropped or reset connection, and
  `make harness-test` checks the harnesses' verdicts offline.
  `deploy/appliance/soak-test.sh` runs the appliance under continuous
  traffic, monitoring, commits and failures for a set time (20 minutes by
  default, 24 hours for the long run), recording resource use.
- **Releases:** 69 through 2026-12-13 (1.0.0-r00); the 38 in the first
  nine days (through 0.9.9-r08) were each gated by the boot test. Since r08,
  version bumps and the r10 fix get the boot test, and other revisions
  run the tests that cover their change. The public history starts at
  0.9.9-r01; the earlier releases are kept privately.
- **Design:** [docs/architecture.md](docs/architecture.md).

### Compared with building it the usual way

| | Built the usual way (estimate) | Built with AI (from the record) |
| --- | --- | --- |
| Time to build | About 16 months | 36 days, Nov 8 to Dec 13, 2026 (to 1.0.0-r00) |
| People | One specialist, or about eight engineers | One person directing AI |
| Human hours | 3,100 to 19,100 engineering hours | About 48.1 hours over those 36 days (27.3 in the first nine), estimated from the session transcripts |
| Cost | $460,000 to $1.8 million in salary and benefits | A $20/month Claude Pro plan ($760 of tokens at API list prices) |

The left column is a model-based estimate; the right comes from the
effort log and the release history:

- **Low end:** a component-by-component estimate for one senior specialist
  who already knows this stack: 65 weeks of work plus 20% for integration
  and testing, about 78 weeks or 3,100 hours. The 65 weeks are the
  original 49 (6 of them for TLS decryption) plus 16 for what was added
  after the first milestone: multiple users and roles (3), inbound NAT
  (2), trunks (1), log forwarding (2), backups (1), the management
  certificate (1), hairpin NAT (1), IPS exceptions (2), the client
  test harnesses (1) and monitoring with Prometheus and SNMP (2). Priced at the 90th-percentile US wage for software
  developers ($214,670 a year), about $147 an hour with benefits: about
  $460,000. (For the first milestone it was 59 weeks, 2,350 hours and
  $350,000.)
- **High end:** the basic COCOMO model (organic mode) applied to the 43,300
  lines (2026-11-25): 126 person-months, about eight people for about 16
  months, or 19,100 hours. Priced at the median wage ($64.44 an hour),
  about $92 an hour with benefits: about $1.8 million. (For the
  first milestone's 28,500 lines it gave 81 person-months, 12,300 hours
  and $1.1 million.)
- **Benefits:** wages are about 70% of what employers pay in total (BLS
  Employer Costs for Employee Compensation), so wages are divided by 0.7.
- **Caveats:** COCOMO dates from 1981 and tends to run high for modern
  code; the low end assumes an expert. Most of the hard work is done by
  existing open-source engines (nftables, nDPI, Suricata, FRR, Kea), and
  the line count covers only the new code. Neither estimate prices
  Steve's own design judgment, and the speed says nothing about whether
  the result is secure (see below).

Sources: [BLS Occupational Outlook Handbook, software
developers](https://www.bls.gov/ooh/computer-and-information-technology/software-developers.htm)
(May 2025 wages); [BLS Employer Costs for Employee
Compensation](https://www.bls.gov/news.release/ecec.nr0.htm); Claude API
list prices for the token figure.

What this does *not* show: that the result is secure, robust under real
traffic, fast, or maintainable over years. Everything that makes a security
product trustworthy beyond working code (independent testing, threat
research, performance engineering, support, certification, long-term
maintenance) is out of scope.

## What got built

SJB-OS ("Stops Junk at the Border") is a firewall appliance for VMware:
zone-based policy compiled to nftables, application identification with
nDPI, inline intrusion prevention with Suricata, outbound TLS decryption,
host tagging through an API, routing and DHCP, remote access over WireGuard, managed with a commit/rollback configuration model
from a web UI and a CLI. See [Status](#status) for exactly what is
implemented and tested.

The heavy lifting happens in established open-source software that SJB-OS
configures and ties together: the Linux kernel's netfilter (nftables,
conntrack, NFQUEUE) and WireGuard, nDPI, Suricata with the Emerging Threats Open
signatures, FRRouting, ISC Kea, OpenSSH and Debian. Their authors deserve
the credit for what they do; see [Built on](#built-on).

## Deploying

If you want to try it in a lab, the OVA is the way to run it. Deploy it on
vSphere 8.0 U1 or later with three networks: **mgmt**, **inside** and **outside**.

1. Download the OVA from [Releases](https://github.com/stevejboyle/sjb-os/releases)
   (or build it, below) and check its `.sha256`.
2. In vSphere, **Deploy OVF Template** and map Network adapter 1 → mgmt,
   2 → inside, 3 → outside.
3. Fill in the deployment settings (vCenter), or set `guestinfo.ngfw.*`
   advanced settings (standalone ESXi), or accept the defaults.
4. Power on. The console shows the SJB-OS mark, the addresses and "SJB-OS ready: standing guard at the border."
5. Open the web UI at `https://<mgmt-ip>/` and log in as `admin` with the
   password from the console, or `ssh admin@<mgmt-ip>` for the CLI.

Operators get a CLI, never a Unix shell: `admin` has no bash and no sudo.
`admin` is the permanent superuser; add a user for each person, with a
built-in role (superuser, admin, read-only) or a custom one, on System →
Users or with `request user add` in the CLI. Root logs in only with the SSH key or console password you set at
deploy time, for recovery; no root key or password ships with SJB-OS.

Later releases install in place: upload the signed `.upgrade` file on the web
UI (System → Administration).

The full guide, with settings, first-boot behaviour and day-to-day use, is
[deploy/appliance/README.md](deploy/appliance/README.md); the same ground,
laid out for reading or printing, is in the
[administrator guide](docs/SJB-OS-administrator-guide.pdf) (PDF).

Once it's up, quarantine a host from anything that can reach mgmt, including
NAC, SOAR and EDR integrations that send XML user-ID messages:

```bash
curl -k -H "X-API-Key: $KEY" -d '{"ip":"10.10.1.50","tags":["quarantine"],"ttl":3600}' \
  https://<mgmt-ip>:8443/api/v1/tags/register
```

## Status

**Implemented and tested** (unit tests, the namespace-lab gates in CI, a
QEMU boot test of every version bump with VMware's device models, and the
checks that cover what changed for each revision; it also runs on Steve's
own ESXi lab):

- Commit, rollback and commit-confirmed; zones and rules compiled to
  nftables; source NAT, port forwarding and 1:1 static NAT (0.9.10-r01) for
  publishing servers, with hairpin NAT (0.9.12-r01); a policy change
  re-evaluates existing connections.
- Host tags through a REST API (and XML user-ID messages for existing
  integrations), applied in about 20 ms, no commit needed.
- App Identification (nDPI) with application, category and group rules.
- Geo-blocking (0.9.15-r01): rules by country (`country:US`), with
  source and destination negation ("everything except the US"), from
  DB-IP's country data (CC BY 4.0), shipped and refreshed monthly.
- Country and AS in the logs (0.9.16-r01): every traffic, threat and
  decryption entry shows the source's and destination's country and
  autonomous system, searchable and forwarded in JSON and CEF, from DB-IP's
  country and ASN data.
- Online updates (0.9.17-r01): the appliance checks its update server
  (`updates.os.sjbconsulting.ai` by default, configurable) daily, downloads
  and verifies a newer signed release, and waits for an admin to install
  it from the CLI or web UI.
- Stabilization (0.9.17-r02), from an independent architecture and
  security review: country rules fail closed when the data can't be
  resolved; database refreshes apply, then save, then publish; installs
  consume exactly the bundle an admin authorised, and commits wait for
  upgrades; signed release indexes expire and carry sequence numbers (with
  NTP for the clock); downloads are HTTPS end to end; a recovery journal
  finishes or undoes interrupted upgrades; log entries name the data that
  classified them.
- Installs that fit in memory (0.9.17-r03): bundles are verified and
  installed straight from disk (a few MB instead of about 600 MB, which
  froze a 4 GB appliance running the IPS during an install), an install
  refuses when memory is short, and a 1 GB swap file keeps the appliance
  responsive under memory pressure.
- A bigger default appliance (0.9.18-r01): the OVA is 6 GB of RAM and a
  20 GB disk, and an appliance whose disk is enlarged in ESXi grows its
  root filesystem by itself (at the next boot, upgrade or restart, or
  `request system disk grow`), then adds the swap file.
- Stabilization (0.9.18-r02): a disk grow that fails partway finishes on the
  retry, and a grow request reports a failure; the TLS decryption outage
  behaviour (immediate fail-open, connections cut, deny rules held,
  recovery) is measured under concurrent load in the lab gate, and a
  baseline harness compares direct, observe and decrypt modes with the IPS
  on (`deploy/appliance/tls-baseline.sh`).
- TLS components activated on upgrade (0.9.18-r03): an upgrade, rollback
  or recovery that changes tlsd or its loop restarts them (connections
  through tlsd are cut; new ones fail open meanwhile) and checks the
  replacement is running; the baseline harness rejects incomplete HTTP
  responses and holds every soak chunk to the same verdict. 0.9.18-r04: a
  failed tlsd is no longer taken for decryption off, and an HTTP error no
  longer counts as an IPS block.
- Policy commits keep connections (0.9.19-r02): a commit that changes the
  policy marks every connection for a recheck instead of clearing
  connection tracking, so connections the new rules still allow carry on
  (with their NAT, decrypted ones too) and denied ones stop on the client's
  next packet. Also: a reset rule resets decrypted traffic at once, the IPS
  keeps inspecting through a rollback, and smaller fixes.
- Bonds and LLDP (0.9.20-r01): extra NICs are named `nic3`, `nic4`, ...
  and join active-backup bonds that fail over to another member when a
  link drops; LLDP (lldpd) announces the firewall to its switches and lists
  their neighbours in the CLI, the web UI, the metrics and the LLDP-MIB.
  No LACP.
- Two fixes from ChatGPT's review (0.9.20-r02): a connection a recheck
  denies stops in both directions, server packets included; a bond primary
  removed from the config is cleared in the kernel. Also a tlsd connection
  leak in ngfwd's health check.
- Stabilization (0.9.20-r04): tlsd no longer stops decrypting a server
  for everyone after one aborted handshake (learned per client, a bare
  disconnect only after repeats); denies on decrypted traffic close at
  once; extra NICs can be interfaces of their own and are named as soon as
  they're added; shorter LLDP ages; soak checks show their verdict.
- Tests with the IPS running (0.9.20-r05): a connection the IPS blocked
  stays blocked after the last rule stops using the IPS (it resumed
  before).
- Follow-ups (0.9.20-r03): a later commit that allows a denied connection
  lets it carry on (fixed-port UDP flows were trapped), the IPS's blocks
  stay for good, and ngfwd's HTTP servers close idle connections.
- IPS (Suricata, Emerging Threats Open) on chosen allow rules, with
  per-rule profiles, a threat log, and exceptions for one signature by
  rule, client or server (0.9.12-r01).
- Outbound TLS decryption (0.9.9-r04 to r06) with a CA on the appliance:
  the rules, App Identification and the IPS see inside HTTPS; banking,
  payment, health and government sites excluded; pinned apps passed
  through; fail-open. See the guide's caveats first.
- Static routes, VRFs and VLAN subinterfaces, BGP and OSPF (FRR); a DHCP
  server (Kea).
- Extra NICs and active-backup bonds of them, and LLDP with neighbours in
  the CLI, the web UI and LLDP-MIB (0.9.20-r01).
- Remote access VPN over WireGuard (0.9.21-r01): one tunnel, devices that
  belong to SJB-OS users, configs and QR codes made on the appliance, and
  rules by user through tags while a device is connected.
- A web UI and a captive configure-and-commit CLI; traffic, threat,
  decryption and system logs with queries; dashboard statistics.
- Log forwarding to syslog servers or a SIEM (0.9.11-r01): RFC 5424 over
  TLS, TCP or UDP, JSON or CEF, per-server log types.
- Monitoring (0.9.13-r01): Prometheus metrics (interfaces, sessions,
  per-rule hits, NAT, the IPS, decryption, log forwarding, system health)
  behind an API key, and a read-only SNMP agent (v3, v2c from listed
  managers) with SJB-OS's own MIB and traps for link, service, IPS engine
  and commit failures. From 0.9.19-r01 the MIB sits under SJB Consulting's
  IANA Private Enterprise Number, 67878 (1.3.6.1.4.1.67878.1).
- Config backup and restore (0.9.11-r01), optionally with users, roles and
  tag API keys (then always encrypted); restores go through the candidate
  and a normal commit.
- Multiple local users with role-based access: built-in superuser, admin
  and read-only roles, custom roles by area (view or change), config
  changes checked against the areas they touch, per-user SSH keys, account
  lockout, and every change recorded under the user the firewall verified.
  Directory sign-in (LDAP, RADIUS, SAML, OIDC) is not built yet.
- Signed in-place upgrades with automatic restore and rollback, carrying
  Debian's security updates and the kernel too (0.9.14-r01): rollback puts
  the earlier package versions back, and a reboot onto a new kernel is
  flagged, never automatic.
- An operator's own certificate (e.g. from a lab CA) for the web UI and
  tag API (0.9.12-r01), applied without a restart.

**Not implemented** (from the original plan, and not claimed): high
availability, a packet-capture test suite, performance testing or tuning,
log storage and search beyond the appliance's own journal (logs can be
forwarded to a SIEM, which stores them), IPv6, inbound (server) TLS decryption. Nothing has
been independently security-tested.

**Toward 1.0.** The plan, in order:

1. **Soaks:** 24 hours of 0.9.20-r04 in QEMU, done 2026-12-06: 143 of 144
   chunks passed, 1.86 million requests with none failed, memory and open
   files flat (the one failing chunk: an IPS test probe that timed out under
   full CPU). 24 hours of 0.9.20-r05 on a vSphere test VM (ESXi, 2 vCPU,
   6 GB), done 2026-12-08: 144 of 144 chunks passed, 9.31 million requests
   with none failed, every IPS test probe blocked, memory and open files
   flat.
2. **0.9.20-r05, the remaining tests:** done 2026-12-06.
   - The IPS's blocks with Suricata running found one bug, fixed in r05: a
     blocked connection resumed once no rule used the IPS.
   - TLS baselines and an install under load passed, except one direct-mode
     request of 8,038 that timed out. It is traced to a packet-queueing race
     under full CPU and isn't changed yet.
   - A vNIC added while running is named and works (QEMU).
   - Bonds and standalone extra NICs on real ESXi: done 2026-12-07. A
     bond failed over with no ping lost one way and one the other.
   - **0.9.20-r06** (2026-12-07) ships the two fixes these tests found,
     kept apart from WireGuard: a NIC moved into a bond kept its old
     address (found on ESXi), and a rollback below 0.9.13 could leave
     snmpd running (found by the boot test).
3. **0.9.21-r01:** WireGuard VPN for remote access, done 2026-12-10.
   ChatGPT's review found one problem (a server rekey could report success
   before the tunnel used the new key), fixed before release, as was an
   AppArmor restriction GitHub's CI found (it doesn't affect the appliance
   today). Boot tests passed: 288 checks upgrading the 0.9.20-r04 image and
   272 on the fresh OVA. Steve has since used it with real devices over
   the internet. **0.9.21-r02** (2026-12-11) fixes a gap found on ESXi: the
   web UI couldn't set up the tunnel (the CLI could).
4. **Final review and soak:** done 2026-12-13. ChatGPT's review of 0.9.21-r02
   found no release-blocking defect, so no r03 was needed. A 24-hour soak
   of the published r02 bundle (installed on the r01 image, in QEMU) passed:
   1,440 rounds of traffic, IPS blocks, port forwards, Prometheus and SNMP
   checks, 288 commits and 205 forced snmpd restarts, with no failure and
   no restart of the firewall's own services. Memory held at 108 to 122 MB
   apart from a brief rise during the daily IPS signature update. Earlier
   attempts didn't count: two were spoiled by the Mac sleeping, and one was
   stopped when the soak's own test server ran out of file handles (fixed
   in the test tool, not the product).
5. **1.0.0-r00:** released 2026-12-13: that reviewed, soaked build,
   renumbered, with no code changes, only the version and the docs. Boot
   tests: 284 checks upgrading the 0.9.21-r01 image and 272 on the fresh
   OVA, all passed.

**Boot tests:** each version bump (0.9.21, 1.0.0) gets the full boot tests:
the last release's image upgraded, and the new OVA booted fresh.

**After 1.0:** directory sign-in (LDAP first, then RADIUS, and SAML/OIDC
for the web UI); WireGuard site-to-site; ACME; DNS security; high
availability.

**What 1.0 means:** feature-complete for this experiment, and fully tested.
The disclaimer above still applies: SJB-OS is not a commercial, supported
or production-ready product.

The original build plan, for reference:

| Phase | Weeks | Gate | State |
| --- | --- | --- | --- |
| 0 · Lab, skeleton | 1–2 | One command builds and tests the lab | done |
| 1 · Stateful core | 3–6 | Tag API blocks a host in under 1 s; rollback restores | done |
| 2 · Features | 7–11 | PCAP suite passes: apps denied by name, test signatures drop | features built; the PCAP suite isn't |
| 3 · Polish and HA | 12–16 | Failover keeps sessions; 1 Gbps with IPS on | web UI and upgrades only; no HA, no performance work |

## Building the OVA

```bash
nix develop                               # or any shell with Go 1.26+
VERSION=0.4.0 deploy/appliance/build.sh   # -> sjb-os-0.4.0.ova and .upgrade
```

Needs Docker with linux/amd64 support (OrbStack or Docker Desktop on Apple
Silicon). Details in [deploy/appliance/README.md](deploy/appliance/README.md#building-the-ova).

## Developing

Unit tests and the end-to-end gates run on every push in CI. The gates use a
network-namespace lab, which is a test harness only, not a way to deploy.

```bash
make test            # vet and unit tests
make validate        # check example configs
```

See [CLAUDE.md](CLAUDE.md) for layout, conventions and how to run the gates
from a Mac.

## Built on

SJB-OS's own code (Go, one small C program, shell and a plain JavaScript web
UI) configures and connects these projects, which do the real work:

- **Linux** netfilter: nftables (the firewall), conntrack (connection
  tracking), NFQUEUE (handing packets to inspection)
- **[nDPI](https://github.com/ntop/nDPI)** (ntop): application identification
- **[Suricata](https://suricata.io)** (OISF) with the
  **[Emerging Threats Open](https://rules.emergingthreats.net/)** signatures
  (Proofpoint): intrusion prevention
- **[FRRouting](https://frrouting.org)**: BGP and OSPF
- **[ISC Kea](https://www.isc.org/kea/)**: DHCP
- **[WireGuard](https://www.wireguard.com)**: the kernel's implementation
  and wireguard-tools, for remote access (libqrencode draws the QR codes)
- **[Debian](https://www.debian.org)** 13, OpenSSH, OpenSSL, open-vm-tools
- **[Go](https://go.dev)** and gopkg.in/yaml.v3

Licenses and source locations: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Contributing and security

Issues are welcome, especially bugs and ideas. As a demonstration with one
maintainer, pull requests may not be merged. To report a security problem,
see [SECURITY.md](SECURITY.md); please don't open a public issue for it.

## License

Apache License 2.0: see [LICENSE](LICENSE) and [NOTICE](NOTICE). The
appliance image and upgrade bundles also contain third-party software under
its own licenses, listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

SJB-OS is an experimental demonstration, not a supported product, and comes
with no warranty (see the license). SJB-OS is not affiliated with or endorsed
by any security vendor.
