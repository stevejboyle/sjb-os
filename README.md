# SJB-OS

Steve Boyle built a next-generation firewall for VMware by directing AI for
36 calendar days, from November 8 through December 13, 2026. He designed the
system, made the engineering decisions and tested it in his lab. Claude Code
generated the project-specific implementation and tests. ChatGPT reviewed
the code and helped document and verify the release.

**1.0.0-r00 completes the proof of concept.** Use it only in an isolated lab.
SJB-OS has no independent security assessment or production support.
Do not rely on it to protect production systems.

## Documentation

- [Release summary (2-page PDF)](docs/SJB-OS-product-brief.pdf) covers the build, test results, limitations and direct OVA download.
- [Administrator guide (PDF)](docs/SJB-OS-administrator-guide.pdf) covers deployment and operation. The [online reference](deploy/appliance/README.md) includes build instructions and command examples.
- [Effort log](docs/effort-log.md) records Steve’s estimated 48.1 active hours across 69 releases to 1.0.0-r00 (49.6 with his live test of it on ESXi) and explains the historical engineering estimates.
- [Architecture](docs/architecture.md) traces how the appliance applies policy. The [DMZ lab diagram](docs/lab-dmz-bgp-topology.html) illustrates the [BGP example](examples/lab-dmz-bgp.yaml).

## What got built

| Area | What the appliance does |
| --- | --- |
| Policy | Compiles zone rules to nftables, re-evaluates existing sessions and supports source NAT, port forwarding, static NAT and hairpin NAT. REST and XML user-ID integrations update host tags without a commit. |
| Inspection | Identifies applications, filters by country, applies inline IPS profiles and decrypts selected outbound TLS sessions. Inspection can fail open. Read the [operating limits](deploy/appliance/README.md#limits) before testing. |
| Networking | Provides VLANs, VRFs, active-backup interface bonds, LLDP, static routes, BGP, OSPF, DHCP and WireGuard remote access. |
| Operations | Offers a web UI and CLI with local roles, commit confirmation, rollback, backups and signed upgrades. Operators can forward logs and monitor the VM with Prometheus and SNMP. |

## Status

The [1.0.0 release](https://github.com/stevejboyle/sjb-os/releases/tag/v1.0.0-r00)
passed 272 fresh-image checks and 284 upgrade and rollback checks. Its product
code matches the [0.9.21-r02 candidate](https://github.com/stevejboyle/sjb-os/compare/v0.9.21-r02...v1.0.0-r00)
that completed the 24-hour QEMU soak. The [test record](docs/effort-log.md#release-verification)
separates that run from earlier TLS tests and lists exceptions.

The appliance is IPv4-only. The original plan’s packet-capture suite, session
failover and 1 Gbps IPS target remain unverified or unimplemented.
[Future work](docs/architecture.md#roadmap) includes high availability.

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

Once it's up, quarantine a host from anything that can reach mgmt, including
NAC, SOAR and EDR integrations that send XML user-ID messages:

```bash
curl -k -H "X-API-Key: $KEY" -d '{"ip":"10.10.1.50","tags":["quarantine"],"ttl":3600}' \
  https://<mgmt-ip>:8443/api/v1/tags/register
```

## Building the OVA

Follow the [build instructions](deploy/appliance/README.md#building-the-ova)
for prerequisites, signing and output files.

## Developing

Unit tests and the end-to-end gates run on pushes to main and on pull requests in CI. The gates use a
network-namespace lab, which is a test harness only, not a way to deploy.

```bash
make test            # vet and unit tests
make validate        # check example configs
make harness-test    # check test verdicts offline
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
