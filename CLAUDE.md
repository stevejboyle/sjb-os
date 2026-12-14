# CLAUDE.md

Context for Claude Code sessions in this repo. Read docs/architecture.md for
the full design.

## What this is

An experimental firewall appliance on Debian + nftables, built without manual
coding (Claude Code under Steve's direction, reviewed with ChatGPT's help) to
demonstrate how far AI-assisted development goes. For isolated lab use; not a
commercial, supported or production-ready security product, and docs must
never imply otherwise or compare it to commercial products.
Single owner, public repo (Apache-2.0), not a supported product. History
before 0.9.9 lives in a private archive repo; don't reference old commits.

## Deployment model

The VMware OVA (deploy/appliance) is the only way anyone runs this. Assume
every user deploys the OVA on ESXi/vCenter with three networks (mgmt, inside,
outside) and manages it through the web UI, SSH and the tag API on mgmt.

- User-facing docs describe the appliance only: no instructions for running
  ngfwd on a hand-built host, a laptop or a container.
- Interface names on the appliance are `mgmt`, `inside`, `outside`, plus
  (0.9.20-r01) extra NICs `nic3`, `nic4`, ... (internal/nicnames, named
  at ngfwd start and on its 10 s resync (0.9.20-r04) by PCI order,
  `10-nicN.link` by MAC), each a bond member or (0.9.20-r04) an interface
  of its own (netdev Want.NICs: up, address, default VRF), and bonds of them;
  paths are `/etc/ngfw` (keys, TLS, initial config) and `/var/lib/ngfw`
  (revisions, tags). Features must work within that layout.
- Anything a feature needs at runtime (packages, units, sysctls, files) goes
  into the image via deploy/appliance, and the boot test checks it (it runs
  for version bumps; see below).
- The namespace lab and the container gate exist only to test the code in CI
  and during development. They are not a deployment path.
- The operator guide is deploy/appliance/README.md. Update it with any
  user-visible change. Keep the printable administrator guide aligned at release.
  The two-page release summary is the public overview. Record test evidence
  and estimates in docs/effort-log.md and link to them from the README.
- New config fields need an entry in `internal/cliconf/schema.go` so
  configure mode can set them and Tab can complete them.
- Anything the CLI can do, the web UI should be able to do, and the other
  way round. UI JSON calls go through the same `Daemon` methods as fwctl.
- Upgrade bundles may only write the paths in `internal/upgrade`'s allow
  list (binaries, units, scripts, /usr/share/sjb-os, the version file).
  Never config, state, secrets or first-boot network settings. Any new file
  the image installs from this repo must sit under an allowed path, or
  upgrades can't deliver it.
- Operators never get a Unix shell. Every SJB-OS user's SSH and console
  logins land in the captive CLI (`fwctl shell`, entered through `sjb-cli`);
  new operator features need a CLI command (and a web UI page). No sudo for
  anyone; users reach ngfwd through the management socket, shared with group
  `sjbadm`, and ngfwd names the caller by SO_PEERCRED (root = superuser).
  CLI commands never pass input to a shell and run only fixed tools with
  checked arguments.
- Users and roles (`internal/accounts`, `/etc/ngfw/users.json` and
  `roles.json`, never in the config): every management route (mgmt socket
  and `/ui/api/`) declares an `accounts.Need`; a zero Need panics. New
  config fields need an area in `internal/accounts/configareas.go` (a test
  fails otherwise). Never trust a client's "author": use the verified
  caller (`Caller.Author()`). `admin` is the permanent superuser. Each
  user is a Unix login ngfwd creates (comment "SJB-OS user"); sjb-migrate
  undo locks those before a rollback to a version before 0.9.9-r09
  (`RBAC_VERSION` there: change it if this ships under another version;
  likewise `SNMP_VERSION`, 0.9.13-r01, below which undo stops snmpd and
  removes its config, `SWAP_VERSION`, 0.9.17-r03, the swap file, and
  `LLDP_BOND_VERSION`, 0.9.20-r01, below which undo stops lldpd, removes
  its file and deletes bonds, and `WIREGUARD_VERSION`, 0.9.21-r01, below
  which undo deletes wg0 and /etc/wireguard/sjb-os-wg0.conf (where wg may read keys under AppArmor); ngfwd's 10 s resync leaves bonds, LLDP and
  snmpd alone while a rollback holds the upgrade lock, and undo removes
  each config before stopping its daemon, so the units' start conditions
  refuse a restart that lands in between).
- Root: only what the operator sets at deploy time: `root_ssh_key` (SSH,
  key only, written by first boot to `/etc/ngfw/root_authorized_keys`,
  which upgrades never touch) and `root_password` (VMware console only).
  No root key or password ships in any image or bundle; build-image.sh
  fails a release image that has one. Steve's lab images may carry his key
  via `ROOT_KEY_FILE` (never published). Appliances from before 0.9.9 had
  the key in `usr/share/sjb-os/root-keys`; sjb-migrate moves it to /etc/ngfw
  and puts it back on rollback. The signing key (`upgrade-keys/*.pub`) is
  unrelated and stays: it lets appliances verify bundles, nothing more.
  boot-test.sh passes a throwaway root key and password through QEMU
  `-fw_cfg opt/sjb/<key>` (first boot reads it like guestinfo).
- Each user has one password for SSH, the console and the web UI. Every
  change path (web UI, CLI `passwd` and `request user password`, root's
  `fwctl web-passwd`) goes through `accounts.Store` with `Sys` set, which
  runs chpasswd before writing the hash (and keeps admin's hash in the old
  `/etc/ngfw/web-users` for rollbacks). Keep it that way.
- Debian packages ship inside bundles as files under
  /usr/share/sjb-os/packages: what the base image lacks (PACKAGES) plus
  Debian's updates to what it has (fetch-packages.sh resolves a
  dist-upgrade against BASE_RAW's dpkg status, from trixie, trixie-updates
  and trixie-security, and writes os-updates.txt). sjb-packages runs
  `fwctl packages install` (internal/ospkg) in the background: missing or
  older only, never downgrading; before replacing a package it repacks the
  installed version (in Go, from dpkg's status and info files, no
  dpkg-repack) into releases/<previous>/packages for rollback, once per
  upgrade. Rollback (Installer.RestorePackages) reinstalls those with
  --force-downgrade and removes what the upgrade added, kernels included.
  Reboots are never automatic: ospkg.Report computes "reboot required"
  from the live kernel list. To add a package, add it to PACKAGES.
- VRF interfaces: netfilter's forward and input hooks see the VRF device as
  iif. The compiler matches interfaces in a VRF with `meta sdifname`, and in
  NAT postrouting (no sdif there) by a per-interface mark set in the raw
  prerouting chain. Keep both forms whenever interfaces are matched.
- Accounts, groups and shells can't ship as bundle files, so
  `sjb-migrate` (run by ngfwd.service after each start) sets them up
  idempotently, and `sjb-migrate undo` runs before any rollback. Put
  future one-time system changes there, with an undo.
- Version order (internal/upgrade/version.go): `X.Y.Z-rNN` revisions come
  after `X.Y.Z` (= r00) and compare numerically; other suffixes are
  pre-releases before it. Version checks run in the installed version's
  code, so changes to the ordering only take effect from the build after the
  one that ships them.
- The release signing key lives at `~/.config/sjb-os/upgrade-signing.key`
  on Steve's machine, never in the repo. The image trusts
  `rootfs/usr/share/sjb-os/upgrade-keys/*.pub`.
- Target vSphere 8.0 U1+: OVF virtual hardware `vmx-20`, guest type
  `debian12_64Guest`. The build validates the OVF against the DMTF OVF 1.1
  schema; keep it passing.

## SJB-OS branding

The appliance is SJB-OS, "Stops Junk at the Border", an SJB Consulting
product: login user `admin`, default hostname `sjb-fw`, the SJB logo
(navy #15212F, copper #C2884A; `internal/webui/static/favicon.svg`) in the web
UI, an ASCII mark on the console, an `X-SJB-OS` response header, and light
border-guard humour (sayings.txt, `fwctl sjb`, page taglines). Keep humour in
human-facing text only (banners, MOTD, CLI prose, log messages); never
change machine-readable output for it (JSON fields, the tag API's XML responses,
exit codes, nft comments, log prefixes). No third-party characters,
catchphrases or trademarks. Never name another firewall vendor, its products or its
feature trademarks anywhere: code, comments, tests, UI, docs, release notes,
commit messages. Application identification is "App Identification" in human
text, and its CLI keyword is `app-identification` (the YAML key `app_id` and
internal names such as `appidd` stay);
the XML tag endpoint is "XML user-ID messages". The repo is Apache-2.0: LICENSE, NOTICE and
THIRD_PARTY_NOTICES.md ship in /usr/share/sjb-os/licenses; list any new
third-party component there. Internal names (`ngfwd`, `fwctl`, `/etc/ngfw`,
`guestinfo.ngfw.*`) stay as they are.

Bundles install on 0.8.0 or newer (MIN_FROM); support for upgrading
appliances from before 0.8.0 was removed in 0.9.9-r03. Upgrade keys load
from files in today's format only; other lines in the key directory are
skipped.

## Architecture in one paragraph

`ngfwd` holds candidate/running config, validates, compiles it into one
nftables ruleset, and applies it atomically (`nft -f`) with rollback and
commit-confirmed. Only the nftables step is atomic: a commit records the
revision (and any confirmation deadline) first, applies, then sets running,
undoing earlier steps on failure (recovery state in Status if it can't);
FRR, Kea, the IPS and interfaces converge afterwards with warnings. Its tag registry
maps tags to IPs by writing nftables set elements with timeouts; tag and EDL
changes never touch the ruleset, so they need no commit. One mutex in
`internal/daemon` serialises every kernel change. `appidd` (C, nDPI,
NFQUEUE) classifies flows into the conntrack mark that rules match on;
Suricata runs inline on NFQUEUE; `tlsd` handles outbound TLS decryption.
Logs stay in the local journal and can be forwarded to a SIEM
(internal/logfwd); there is no logd or ClickHouse.

Phase 1 deliberately simplified the design doc: configd and tagd are one
process (`ngfwd`), revisions are files not SQLite, the management API is
HTTP/JSON on a root-only Unix socket rather than gRPC, and nftables is driven
through the `nft` binary rather than netlink. Revisit only if one of these
becomes a real limit.

## Layout

```
cmd/ngfwd/          daemon: commit pipeline, tag registry, APIs
cmd/fwctl/          CLI (offline validate/compile; everything else via ngfwd)
internal/config/    config schema types, loading, validation
internal/compiler/  config -> nftables ruleset; golden files in testdata/
internal/daemon/    commit/rollback/confirm, tag ops, mgmt + tag API handlers
internal/store/     candidate and numbered revisions on disk
internal/tags/      tag -> IP registry with TTL, persisted to JSON
internal/nft/       nft -f runner (and a fake for tests)
internal/conntrack/ rechecks (clears the checked ct label) so policy changes hit existing flows
internal/diff/      line diff for `fwctl diff`
internal/geoip/     country and AS databases: DB-IP country lite CSV -> merged
                    IPv4 ranges per country (countries-v4.txt.gz + meta.json),
                    DB-IP ASN lite -> ranges by AS plus names (asn-v4.txt.gz,
                    asn-names.txt.gz, asn-meta.json); shipped in
                    usr/share/sjb-os/geoip, newer months in /var/lib/sjb-os/geoip
                    (newer month wins, per database), monthly download (falls
                    back a month only on a 404), ISO codes; the compiler's
                    country sets and the logs' country/AS come from it
internal/netfetch/  the one HTTP client for downloads: https only, every redirect
                    checked, no credentials in URLs (update, DB-IP, IPS)
internal/timesync/  system.ntp_servers -> a systemd-timesyncd drop-in; clock sync
                    state (show system time; update checks need it)
internal/ospkg/     OS package install/repack/restore for upgrades, reboot state
internal/netdev/    VRF devices (vrf-<name>), bonds (all kind bond: active-backup,
                    fail_over_mac active, made after VRFs, before VLANs) and VLAN
                    subinterfaces (parent.id): created at commit, re-synced
                    every 10 s (a primary dropped from the config is cleared
                    in sysfs, which ip can't do); owns only those (never mgmt/inside/outside/
                    vrf-mgmt); a standalone extra NIC (Want.NICs) gets its
                    address and comes up; every nicN the config doesn't use
                    is kept down and unenslaved; the compiler drops input on
                    an unzoned iifname "nic*"
internal/wireguard/ remote access VPN: keys (X25519, crypto/ecdh), server key in
                    /etc/ngfw/wireguard, client and server configs, wg dump
                    parsing, QR codes (qrencode); netdev owns wg0 (kind
                    wireguard, `wg syncconf`); the compiler opens the listen
                    port (input, comment wireguard:wg0); daemon/wireguard.go
                    polls connected peers into tags vpn and vpn-user.<user>
internal/nicnames/  names extra NICs nic3, nic4, ... (ngfwd -nic-link-dir)
internal/lldp/      LLDP: config -> /etc/lldpd.d/sjb-os.conf, neighbours from
                    lldpcli json0; lldpd's unit drop-in makes that file a
                    start condition (it never runs otherwise) and runs -x, so
                    snmpd (master agentx while LLDP is on) serves LLDP-MIB
internal/frr/       BGP/OSPF: config -> frr.conf (goldens in testdata/, CI runs
                    vtysh -C on them), apply with reload, status readers
internal/dhcp/      DHCP server: config -> Kea kea-dhcp4.conf (golden in testdata/,
                    CI runs kea-dhcp4 -t on the *-check.conf), apply via systemd,
                    leases over Kea's control socket
appidd/             App Identification daemon (C, nDPI 6.0 built by deploy/appliance/build-appidd.sh):
                    NFQUEUE first packets -> app ID in the ct mark (bits 0-10,
                    done 12; rules put their position+1 in bits 16-31, bit 11 =
                    log the session end), conntrack DESTROY -> /run/appidd/stats.json
                    and "ngfw-session" journal lines
internal/appid/     reads appidd's catalog and stats for show app / the Applications page
cmd/tlsd/           TLS decryption daemon: tproxied connections, client hello,
                    exclusions, decrypt (CA-signed leaf) or pass through, all
                    via the cleartext loop (netns sjbd-c/sjbd-s) so the forward
                    chain sees the bytes; status socket for ngfwd
internal/decrypt/   decryption CA (generate/import/forge), hello parser,
                    server-name matching, tlsd's policy file, learned list
internal/ips/       IPS: ET Open download (md5-checked) and processing (every rule
                    alert + nfq_set_mark by severity, test sigs 9900001-4), status,
                    EVE alert socket; Suricata itself runs as sjb-ips.service
internal/natips/    published public addresses on their interfaces (label <dev>:nat);
                    interface addresses for hairpin NAT's ifaddr_<iface> sets
internal/mgmtcert/  the management certificate (web UI, tag API): import (checks
                    shared with decrypt.ParseKeyPair), self-signed, hot swap
internal/routes/    static routes: sync the config's routes into the kernel
                    (`ip route ... proto 222`; ngfwd owns only proto 222)
internal/sysname/   system.hostname -> the live hostname, /etc/hostname and /etc/hosts
                    (ngfwd -hostname-dir /etc on the appliance), at commit and start
cmd/fwctl/shell.go  the captive CLI (`fwctl shell`): operational and configure mode
internal/cliconf/   configure mode: schema of objects/attributes, set/delete/
                    move/rename on a working copy, Tab/? completion data
internal/lineedit/  the CLI's line editor (raw mode via stty, Tab, ?, history)
internal/logs/      traffic (kernel "ngfw <rule> <action>" lines) and system
                    (ngfwd/sshd/upgrade) logs, read from the journal
internal/logfwd/    log forwarding: journal follower (cursor in /var/lib/ngfw),
                    RFC 5424 over UDP/TCP/TLS, JSON or CEF, a queue per server
internal/backup/    backup files: armoured text, AES-256-GCM when they hold
                    accounts; restores go through the candidate
internal/metrics/   the monitoring snapshot (Prometheus text for GET /metrics
                    on the tag API, JSON in /run/sjb-os for SNMP)
internal/snmp/      SNMP agent: config + credentials -> snmpd.conf (goldens in
                    testdata/), apply via systemd, SJB-OS-MIB pass_persist
                    helper (fwctl snmp-pass)
internal/upgrade/   signed upgrade bundles: build, verify, apply, auto-restore,
                    rollback (run by `fwctl upgrade`; a rollback re-commits
                    the config running at the upgrade if it changed since);
                    the signed release index (index.go) and StartFwctl
internal/accounts/  users, roles, permission areas, lockout, SSH keys, Unix logins
internal/webui/     web UI: session auth, JSON API under /ui/api/, embedded
                    static pages (plain JS/CSS in static/, no build step)
cmd/sjbpkg/       build machine tool: signing key, build and verify bundles
examples/           sample configs; every example must validate
lab/                network-namespace lab, smoke test, phase gates
deploy/appliance/   VMware OVA: build scripts, rootfs overlay (systemd units,
                    first-boot setup), OVF template, QEMU boot test
docs/               architecture, effort log
```

The appliance build (`deploy/appliance/build.sh`) needs Docker with
linux/amd64; `boot-test.sh` boots the result in QEMU with VMware device
models (pvscsi, vmxnet3) and checks first boot. When to run it depends on
the release (Steve's rule):

- **Revision builds** (`X.Y.Z-rNN` to `rNN+1`, e.g. 0.9.9-r08 to r09): no
  full boot test. Run `make test` (vet, race) plus the lab gates, golden
  files and other checks that cover what changed. The release notes say
  which tests ran and that the boot test didn't.
- **Version bumps** (X.Y.Z changes, e.g. 0.9.9 to 0.9.10 or 1.0.0): the full
  boot test, the base image upgraded to the new bundle.

Build any release from a clean commit: a build with uncommitted changes
records `+local-changes` in its source manifest.

## Geo-blocking

- Rules and static groups name countries as `country:XX` (config.CountryCode;
  geoip.Known validates). Only security rules may use them: NAT, decryption
  rules and IPS exceptions refuse countries and groups holding them
  (validator.noGeo).
- The compiler declares one interval set per country the rules use
  (`geo_xx`), and puts the ranges in Result.GeoElements (add element, 2,000
  per statement); Result.Script() is what ngfwd applies, so ranges go in the
  same atomic transaction as the ruleset. Result.Ruleset stays readable
  (preview), and policyOf leaves the elements out, so a database refresh is
  not a policy change (no recheck, no revision).
- Negated sides (SourceNegate/DestinationNegate) compile to one rule that
  excludes every term (`ip saddr != {..} ip saddr != @geo_us`); covers()
  treats a negated side as covering nothing but any.
- ngfwd loads the databases (SetGeoIP) before Start; UpdateGeoIP and
  ImportGeoIP install a month (a country month re-applies the running
  revision; an AS month touches nothing in the kernel). The daily check
  runs whenever auto-update is on, since the logs use both databases.
- Fail closed (0.9.17-r02): the compiler asks GeoSource.Resolve; a full
  database resolves every code (unlisted = empty), a partial import (meta
  Partial) only what it lists, no database nothing. An unresolved country
  on an allow rule matches nothing (negated side: the rule matches
  nothing); on deny/reset the side becomes any (addrExprs). Never compile
  an unknown country to an empty set an allow negation or a deny relies
  on. Result.GeoUnresolved: commitLocked refuses (except author "system",
  the auto-rollback); startup/re-apply compile fail closed and
  noteGeoLocked records d.geoUnresolved (status geo_degraded, metric).
  Store.Current loads and validates each copy in full (DataSHA256) and
  falls back to the other.
- Activation order (installGeoLocked): compile and apply against the
  candidate, then save, then publish (d.geo.db, GeoOf); a failed save
  re-applies the previous ranges or sets d.recovery. Saves write data
  under content names, then meta (the commit point), then legacy-named
  copies for older versions. geoState.op serialises updates and imports
  (downloads outside d.mu); a download installs only a later month.
- Logs (0.9.16): traffic, threat and decryption entries embed logs.Geo,
  filled at read time by Journal.Geo (the daemon's GeoOf), which reads the
  databases through d.geoLookup (an atomic pointer) and never takes d.mu:
  reading or forwarding logs must not wait for a commit. DB-IP's ZZ
  (private, reserved) is shown blank. A journal line never supplies geo
  fields (fill replaces them). CEF uses vendor keys sjbSrcCountry etc.
- Online updates (0.9.17, internal/daemon/updates.go): a daily check of
  system update_server (default https://updates.os.sjbconsulting.ai) for
  v1/stable.json and its .sig, signed with the release key over a domain
  prefix (upgrade.SignIndex/VerifyIndex). A newer release is downloaded,
  checked (size, SHA-256, bundle signature) and staged as
  /var/lib/sjb-os/incoming/<sha256>.upgrade (never overwritten); never
  installed without an admin. Checks and downloads never hold d.mu;
  updatesState has its own lock. update_check and update_server are in
  the `upgrades` area, which is a config area.
- 0.9.17-r02: readers use v2/stable.json (schema 2: sequence, expires;
  upgrade.CheckFresh), with the watermark per server+key fingerprint in
  update-trust.json (only a verified fresh index moves it; damaged =
  explicit error, `fwctl upgrade reset-trust`). Checks need a synchronized
  clock (UpdateSource.ClockSynced). `sjbpkg index` writes v1 (for r01) and
  v2; `-refresh` re-signs within 90 days. Publishing a release: `sjbpkg
  index` into the stevejboyle/sjb-os-updates Pages repo (ask Steve before
  pushing it; never test indexes or bundles).
- Operation coordination (internal/upgrade/oplock.go): an install or
  rollback reserves itself (operation.json under the upgrade.lock flock;
  installs name the artifact's sha256 and version); fwctl apply takes
  -expect-sha256/-expect-version and ReadExpected checks hash, version and
  signature on the same bytes; Apply/Rollback remove the reservation.
  commitLocked, InstallUpdate, the web UI's Stage/Start/Rollback and
  CheckUpdates refuse with upgrade.ErrBusy (409) while Busy();
  RecoverReservation clears abandoned ones at start.
- Recovery journal (internal/upgrade/journal.go): every phase of Apply and
  Rollback is synced to upgrade-journal.json; ospkg.Install moves an
  upgrade to packages/done/recovery-required. A failed upgrade restores
  packages, then files, then activates (undoUpgrade). `fwctl upgrade
  recover` (ngfwd.service ExecStartPre) finishes or undoes an interrupted
  operation, never while the lock is held, never starting ngfwd itself.
  Keep every recovery step idempotent. cleanupKernels keeps the rollback
  target's kernel (Saved.Kernel).
- Bundles are never held in memory (0.9.17-r03, internal/upgrade/open.go):
  Open maps the file read-only, checks the signature over the mapped inner
  archive and hashes each file as it streams (manifest.json must come
  first, as Build writes it); Apply unpacks into var/lib/sjb-os/staging
  with Extract (re-checks the file's SHA-256 and every file against the
  verified manifest), copies from there with writeAtomicFrom, and removes
  it (Recover too). Mapped reads run under guarded(): a file cut short is
  an error, not a SIGBUS crash. Never io.ReadAll or os.ReadFile a bundle
  again: 600 MB of copies froze a 4 GB appliance during an install.
  Installs (fwctl apply, InstallUpdate, the web UI's Start) refuse with
  upgrade.ErrLowMemory (409) below MinFreeMemory (MemAvailable + SwapFree);
  rollbacks don't check. fwctl apply prints "install memory: N MB" (the
  boot test checks it).
- Rollbacks keep the IPS (0.9.19-r02): sjb-migrate undo stops sjb-ips only
  for targets before IPS_KEEP_VERSION (0.9.12-r02), from which an ngfwd that
  starts with Suricata running rebuilds the rules and reloads them live.
- Swap (0.9.17-r03): sjb-migrate makes /var/swap (1 GB, with 4 GB of disk
  free) and enables var-swap.swap; 91-sjb-swap.conf sets swappiness 10;
  undo below SWAP_VERSION turns it off and removes it.
- Disk (0.9.18): the OVA is 6 GB RAM, 20 GB disk (DISK_GB, the OVF). sjb-migrate
  grow_root (at every apply, and `sjb-migrate grow` for `request system disk
  grow` / the web UI's Grow disk, Daemon.GrowDisk) rescans the disk, runs
  growpart on the root partition only and resize2fs, then make_swap. It
  never fails apply. internal/sysdisk reads the state from /proc and /sys
  (show system disk, GET /v1/system/disk, sjbos_disk_unallocated_bytes).
  GrowDisk never holds d.mu and refuses while an upgrade is reserved.
  grow_fs (0.9.18-r02) runs resize2fs on growpart's NOCHANGE too, so a
  filesystem left behind by a failed resize grows on the retry; a growpart
  error (not NOCHANGE) or a resize2fs failure makes `sjb-migrate grow` exit
  1 (the request reports it) and only logs at start/upgrade. Its tests run
  the real script with stub tools (internal/sysdisk/growfs_test.go,
  `sjb-migrate grow-fs DISK PART DEV`).
- TLS outage behaviour is measured by lab/gate-decrypt-outage.sh (sourced by
  the decrypt gate): bypass is immediate (tproxy finds no socket), the 2 s
  health check only updates decrypt_ready and the status. A reset rule with
  tlsd in the path resets the client at once (0.9.19-r02): chain
  decrypt_reset (route, output) marks a reject's reset in the loop's ct zone
  with LoopResetMark (0x20000000) and sjb-decrypt-net routes that mark
  (ip rule pref 54, table 199) back into sjbd-c, to tlsd's socket for the
  leg. A deny rule's loop form, and the loop's default deny, reject with a
  reset too (compiler loopDeny, 0.9.20-r04), so tlsd's dial is refused at
  once; tlsd's loopFailure calls only a refused leg "blocked" (a timeout is
  "failed"). tlsd's learned (pinned) list (0.9.20-r04) is per client and
  server: a certificate alert (or OpenSSL's "bad record MAC") learns at
  once, a bare EOF or reset only on the third within 10 minutes
  (decrypt.StrikesToLearn, StrikeWindow); entries without a client, from
  older versions, are dropped on load.
- Loop legs reuse the client's address and port, so the loop namespaces run
  with net.ipv4.tcp_tw_reuse=1 (sjb-decrypt-net): a client reusing a port
  within a minute otherwise meets the earlier leg's TIME_WAIT (EADDRNOTAVAIL,
  a reset). tlsd resets loop legs once join is done (no TIME_WAIT), resets a
  pair it still holds for the same client address and port before opening a
  new one (p.live: legs a conntrack flush left hanging, at ngfwd start or a
  commit, otherwise hold the address for good), retries an address in use
  once after 1.1 s, and logs a second failure as failed, not blocked
  (loopFailure).
- TLS activation (0.9.18-r03): an ngfwd restart leaves tlsd and the loop
  (sjb-decrypt-net.service) running, so Installer.activate, after ngfwd is
  healthy, restarts the TLS components an install, rollback or undo changed
  by content (upgrade.TLSChange from internal/upgrade/tls.go's tlsFiles; the
  loop first) through upgrade.TLSActivator (cmd/fwctl/tlsactivate.go), only
  when the config decrypts (ngfwd's GET /v1/decryption in_use; recovery,
  before ngfwd answers: sjb-tlsd is-enabled), never inferred from tlsd's
  state (0.9.18-r04: a failed tlsd is a fault, not "off"), and checks a new
  process runs the installed binary and
  answers with a Started after the operation; failure fails the operation
  (the undo activates the old ones). Recovery queues the restart
  (--no-block: tlsd is ordered after ngfwd). The new ngfwd also restarts a
  tlsd whose /proc/PID/exe content differs from the installed binary, once
  per start (restartStaleLocked), which covers older installers; the
  installer waits briefly for that instead of restarting twice. tlsd resets
  every loop leg (p.live) at SIGTERM: a normal close leaves orphaned
  closing sockets holding clients' addresses in sjbd-c. Keep the tlsFiles
  list in step with tlsd's and the loop's files.
- IPS evidence in the baseline (0.9.18-r04, baseline_report.ips_counts): only
  a timeout, reset, abort or broken pipe after the request counts as
  blocked; any HTTP response (an error status, malformed, cut short) is
  "http" and fails the verdict, like pre-request failures ("other").
- Suricata never drops on its own (0.9.18-r02): nfq mode accept, fail-open,
  and stream.drop-invalid: no (internal/ips/config_test.go pins them). The
  inline stream engine's default drops reused-port SYNs, which broke tlsd's
  loop legs under load (allowed connections reset as "blocked"); the boot
  test's observe burst checks it.

## Known phase 1 limits

IPv4 only. Static routes only, applied at commit and re-applied every 10 s
by ngfwd (they can't go in before interfaces are up). A default route in the
default VRF overrides the deployment's (networkd re-applies outside when it is
removed); the mgmt default route stays with the deployment settings. Likewise an
address on inside/outside in the config overrides the deployment's
(internal/nicaddr writes a networkd file that wins over first boot's); mgmt's
address is never touched. DHCP servers run in Kea (shipped in bundles like FRR); one subnet per served
interface, so the same network can't be served twice (Kea forbids duplicate
subnets, even in different VRFs). App Identification policy (step 2): with rules that name applications, connections go
through the rule base until appidd settles the app (ct mark bits: done 12,
final 13, denied 14, start-logged 15); internal/appid embeds the catalog,
which build.sh checks against the nDPI build. Rules may also name categories
(category:<name>) and application_groups (apps + categories, no nesting);
the compiler expands both to app IDs. IPS: allow rules with an ips_profile
are tagged in the ct mark; chain ips (forward, filter + 10) queues their
packets to Suricata (NFQUEUE 2-3, bypass), which only marks packets with the
signature severity (packet mark bits 24-27); chain ips_enforce (filter + 20)
drops what the rule's profile blocks and sets the denied bit; ngfwd turns
Suricata's EVE alerts into "ngfw-threat" journal lines (rule and action from
the connection's ct mark via conntrack -G). IPS exceptions (0.9.12-r01,
`ips_exceptions`): decided in ips_enforce, not Suricata. A signature with
exceptions marks its matches with its severity plus a code in packet-mark
bits 17-23 (3 of 7 bits set: 35 codes); every other signature also sets
bit 31 (plain). An exception line needs exactly its code and no plain bit
(two codes OR into a non-code: fail closed), the rule tag, `ct original ip
saddr` (client) and `ct reply ip saddr` (server's inside address). Codes are
kept stable across commits (compiler.AssignIPSCodes, saved in
`<state>/ips-codes.json`) because Suricata loads a new rules file well after
the ruleset changes; the rules file and ruleset must use the same codes.
Every rules file ngfwd writes is recorded with its codes, under d.mu, before
it is written (`<state>/ips-files.json`); a code is never given a different
signature while any recorded file gives it another. Older records are
released only when a blocking `reload-rules` on Suricata's command socket
(ips.Runner.ReloadRules, sent by ngfwd itself; no USR2) returns OK after a
newer file was written: Suricata handles socket commands serially and reads
the file after the command arrives (checked with Suricata 7.0).
`ruleset-reload-time` is no proof (it changes at the end of a reload). No
free code: the exception stays inactive with a warning, never a reused
code. Trunks (0.9.10-r02): a non-mgmt interface with no zone must carry VLAN
subinterfaces and has no address; the compiler drops untagged traffic on it
in forward (in and out) and input, and nicaddr gives it an override with no
address (TrunkOnly). Never let a zoneless data interface exist otherwise:
the input chain leaves unzoned interfaces unfiltered (that is mgmt's rule).
Traffic to the firewall itself is fixed policy, not configurable:
zoned interfaces may ping it and nothing else; unzoned interfaces (mgmt) are
unfiltered. NAT (0.9.10-r01): masquerade, port-forward and static (1:1,
bidirectional by default) entries in one `nat` list. Published servers are
translated in chain prerouting_nat (the kernel NATs at dstnat whatever
a NAT chain's priority says, so chain decrypt's tproxy runs at dstnat + 10,
after it), so rules, App Identification, the IPS and decryption all see the
server's inside address (rules name it, not the public one); the compiler
warns when no allow rule lets a published server in. internal/natips puts
extra public addresses on their interface (label `<dev>:nat`, synced with
routes). Hairpin NAT (0.9.12-r01, on per entry unless `hairpin: off`):
extra prerouting_nat lines for the other zoned interfaces of the published
interface's VRF, the same translation, so rules still name the server's
inside address; a port forward on an interface's own address without a
configured address matches set `ifaddr_<iface>`, which ngfwd fills with the
live address (commit and the 10 s resync); clients on the server's own
network are masqueraded (postrouting, first, no `ct status dnat` so tlsd's
loop leg matches too). The server must be in the arrival interface's
VRF (conntrack zones). A commit (or rollback) that changes the compiled
policy has established sessions re-evaluated: never a conntrack flush (that
dropped NAT and stalled connections where the server sends), but a recheck
(0.9.19-r02): the forward chain accepts established traffic only with the
checked label (compiler.CheckedLabel, ct label 1; every accepting rule sets
it), and internal/conntrack clears it (`conntrack -U --label-del
sjb-checked`, name in /etc/xtables/connlabel.conf, which it ensures); the
client's next packet goes through the rules again, server packets pass
meanwhile. A deny, a reset and the default deny mark the connection denied
(DeniedBit, in both rule modes; 0.9.20-r02), and the forward chain drops
denied connections first, so once a recheck denies the client's packet the
server's packets stop too (the reply line would otherwise pass them). The
denial goes with the checked label (deniedLines): denied + label = dropped
both ways; denied without it (a recheck) = replies dropped, the client's
next packet meets the rules again, and an allow clears the bit (keepLow,
allowClear), so a later commit can let it carry on (0.9.20-r03). The IPS
sets IPSBlockedLabel (ct label 2) as well, which nothing clears. A new connection from the same client address and port to
the same server and port, while the blocked entry lives (about 5 minutes
after its last packet), matches it and times out: a documented limit
(found by the 0.9.21-r02 soak). ngfwd's
HTTP servers (mgmt socket, tag API, web UI) close keep-alive connections
idle for 30 s (newServer, 0.9.20-r03). Tag registration rechecks
the host's entries, daemon start all.
lab/gate-sessions.sh checks this. Rules naming applications allow at most
compiler.AppPendingPackets (40) packets of a connection before its app is
known, tagged with the rule so its IPS profile inspects them. Inspection
state (internal/nfqueue: is the queue bound?) is reported in show ips/app. TLS
decryption (0.9.9-r04 observed only; decrypts from r05, or observes with
system decryption observe): decryption rules
compile to chain decrypt (prerouting) that tproxies new TCP to tlsd only
while decrypt_ready holds an element (ngfwd fills it while tlsd answers:
fail-open); tlsd sends the bytes through the cleartext loop (veth sjbd-c ->
forward chain -> veth sjbd-s, conntrack zone 0xfff0, zone code in DSCP), and
every security rule has a loop form of its zone match. The CA lives in
/etc/ngfw/decryption, keys readable only by user sjb-tls. Config is edited as YAML
(`fwctl load`), not with `set`-style commands yet. The management certificate (web UI and tag API, `/etc/ngfw/tls.crt` and
`tls.key`) is self-signed at first boot; operators import their own or go
back to self-signed (internal/mgmtcert, area `certificates`); ngfwd serves
it from memory (GetCertificate), so a change needs no restart. Upgrades (signed bundles, `fwctl upgrade`) cover
SJB-OS files only, not the kernel or Debian packages; 0.2.0 and earlier
must be redeployed once to get the updater. Users are local only (no
LDAP/RADIUS/SAML/OIDC yet); web and SSH/console lockouts count separately.
Log forwarding (0.9.11-r01): ngfwd follows the journal itself (no
rsyslog); it configures the forwarder after its start-up conntrack flush
(a connection made before it stalls: the input chain drops the server's
reply). Queues are in memory (10,000 per server). Backups (0.9.11-r01):
a config restore only ever sets the candidate (`SetCandidateAs`); accounts
restores merge, are superuser-only, need an encrypted backup and apply at
once. Monitoring (0.9.13-r01, hardened in r03): one shared collector
(daemon/metrics.go) serves Prometheus and SNMP: callers within
MetricsMaxAge (5 s, and the same commit epoch) share the latest snapshot,
others start or join the single collection under way and wait at most
MetricsWait (4 s). The parts behind d.mu are read by one goroutine waited
on for at most slowWait (3 s), since a commit can hold d.mu for minutes.
Every section has a state (current, stale, never, failed) and read time:
stale keeps last values and says so, never/failed leave values out (no
made-up zeros), services read from a stale part are Unknown (no fault, no
"up"). nft counter reads tell absent chains from failures
(nft.ErrCounters) and time out; systemctl checks go through internal/sysd
(5 s limit). Keep every new monitoring source bounded and freshness-aware. GET /metrics on the tag API needs
scope `metrics:read`; API keys are added and deleted by superusers
(rewrites /etc/ngfw/api-keys, hot swap; the XML endpoint uses the live keys
too). SNMP credentials: lock order d.mu then snmp.credsMu; every change
(add, change, delete, restore) holds d.mu from its reference check to its
write; the store is validated whole (snmp.Validate) on every load, parse
and save and never written over when invalid. snmpd's state is explicit
(desired, written, requested, verified; phases starting/running/failed/
gave-up): a --no-block restart is not proof it runs; recovery backs off
(10 s doubling to 5 min, 6 tries per config; a commit retries). SNMP is
net-snmp's snmpd (shipped like FRR), run by a unit drop-in
in vrf-mgmt (`ip vrf exec`) with the trigger modules on; ngfwd writes
/etc/snmp/snmpd.conf (0640 root:Debian-snmp) only while `snmp.enabled` is
on and removes it otherwise (the unit needs it, so it can't start at
boot). Secrets live in /etc/ngfw/snmp-credentials (never the config);
the config names them and a commit naming a missing one is refused. Each
start strips `usmUser` lines from /var/lib/snmp/snmpd.conf: stored users
clash with changed passphrases. snmpd's internal queries (traps) use user
sjb-internal at authNoPriv (net-snmp's iquery can't encrypt) with a random
passphrase; scalar monitors need `-I`. SJB-OS-MIB is sjbOS,
1.3.6.1.4.1.67878.1: 67878 is SJB Consulting's IANA PEN (0.9.19-r01; it was
under net-snmp's playpen, .8072.9999.9999.7, before). snmp.Base and the MIB
file must agree.
Checked against Debian 13's net-snmp 5.9.4 in Docker. IPv4 only, and IPv6 is out of scope until Steve says otherwise. In real
use on ESXi; boot-test.sh in QEMU is the pre-release check for version
bumps (revision builds run the relevant tests only).

## Conventions

- Go for control-plane services; C only for appidd (nDPI, libnetfilter_queue).
- Standard library first. Current third-party deps: gopkg.in/yaml.v3 only. Ask
  before adding another.
- Config is YAML on disk, Go structs in memory. The schema lives in
  internal/config/types.go; any field added there needs validation and a test.
- Validation returns all errors at once (errors.Join), each prefixed with its
  path, e.g. `rules[2] "block-p2p": unknown zone "dmz"`.
- Table-driven tests. Compiler output is pinned by golden files in
  internal/compiler/testdata: after an intended change run
  `go test ./internal/compiler -update` and review the diff. CI checks every
  golden file parses with `nft -c`.
- Each phase has a gate script in lab/ that must pass in CI.
- Never filter the management interface; every commit path must support an
  auto-rollback timer (commit confirmed). A pending confirmation is kept in
  `<state>/pending.json` so it survives restarts; anything that restarts
  ngfwd on purpose (upgrades) refuses while one is pending.

## Commands

```bash
nix develop                 # toolchain
make test                   # go vet + go test ./...
make validate               # fwctl validate examples/*.yaml
./bin/fwctl compile examples/lab.yaml   # print the ruleset, offline
VERSION=x.y.z deploy/appliance/build.sh                     # build the OVA and .upgrade
BUNDLE_ONLY=1 VERSION=x.y.z deploy/appliance/build.sh       # just the .upgrade (fast)
deploy/appliance/boot-test.sh build/appliance/sjb-os-LAST.raw build/appliance/sjb-os-x.y.z.upgrade
deploy/appliance/boot-test.sh build/appliance/sjb-os-x.y.z.raw   # boot-test it (in nix develop)
```

The dev shell has no QEMU, and macOS's own snmpget lacks SHA-256, so run
the boot test as `nix develop -c nix shell nixpkgs#qemu nixpkgs#net-snmp -c
deploy/appliance/boot-test.sh ...`, with the Mac's lid open (a sleeping
Mac freezes the VM and fails checks). Its password logins go through
ssh's askpass hook (`pwlogin`), not sshpass, which sent wrong passwords
under load (2026-12-06).

### Web UI development

The UI's static files are embedded in ngfwd, so rebuild ngfwd after editing
them. To try the UI on a Mac, run ngfwd with stub `-nft` and `-conntrack`
scripts that exit 0, a relative `-socket` (macOS limits socket paths to 104
characters), `-bootstrap examples/basic.yaml`, a `-web-users` file made with
`fwctl web-passwd -web-only -file` (it creates `users.json` beside it; pass
that as `-users`, plus `-unix-accounts=false`), and `-ui-listen 127.0.0.1:9443 -ui-dev-http`. That
flag serves plain HTTP and is refused on anything but loopback; browsers
accept the UI's Secure cookie on `localhost`. Never use it on the appliance.

### Test harness (development and CI only)

The phase gates run ngfwd against a network-namespace lab (users, fw,
internet). It needs Linux with root, so on a Mac build Linux binaries and run
it in a privileged container (this is how it was verified):

```bash
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o bin/ ./cmd/...
docker run --rm --privileged -v "$PWD":/src:ro -w /src debian:stable-slim bash -c \
  'apt-get update -qq && apt-get install -y -qq iproute2 iputils-ping nftables conntrack python3 curl make procps && make lab-gate1'
```

`make lab-gate-users` runs the users gate (Unix logins, roles over the
socket, PAM lockout, sjb-migrate undo) in a throwaway Debian 13 container;
it refuses to run outside one, since it creates accounts and rewrites PAM.

On Linux: `make build && sudo make lab-gate1`. The gate script shows how to
drive ngfwd directly (`-state`, `-socket`, `-api-listen`, `-api-keys`) for
tests; never document that as a way to deploy.

## Effort log

This project exists to produce evidence. After a meaningful session, append a
row to docs/effort-log.md: date, phase, what got done, human hours (ask Steve
if unknown, never guess), and notes.

## Commits

Commits are SSH-signed via the global git config; don't override signing.
Small commits, imperative subject lines.
