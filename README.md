# patchbay-ssh

Read-only SSH host collector plugin for [patchbay](https://github.com/dsmorgan/patchbay).
It pulls interfaces, LLDP neighbors, bridge FDB rows, ARP/ND sightings, routes, and
VLAN membership from generic Linux and FreeBSD/OPNsense hosts without deploying a
daemon, timer, agent, or new listener. The only remote artifact is a single POSIX
`sh` forced-command script bound to a dedicated SSH key (plus an optional restrictive
sudoers entry for an unprivileged user).

This repository is designed to move upstream mechanically: the Python package is a
standard `patchbay.collectors` entry-point plugin, and `src/patchbay_ssh/` can be
copied to `src/patchbay/collectors/ssh.py` + `parsers/ssh/` with the import paths
adjusted.

## Layout

```
remote/patchbay-ssh              single-file POSIX sh forced-command endpoint
remote/authorized_keys.example   dedicated key with restrict,from=,command=
remote/sudoers.example           optional wrapper or per-command sudoers
src/patchbay_ssh/collector.py    patchbay Collector implementation (fetch-then-write)
src/patchbay_ssh/config.py       ssh-hosts.toml schema and validation
src/patchbay_ssh/transport.py    Paramiko SSH client with pinned known_hosts/timeouts/caps
src/patchbay_ssh/parsers/        built-in/declarative/custom parser registry
src/patchbay_ssh/parse.py        debug CLI (`python -m patchbay_ssh.parse`)
tests/                           pytest tests + sanitized Linux/FreeBSD fixtures
```

## Security model

- **Read-only.** The remote script dispatches only fixed capability names. Every
  command is an exact argv array executed directly; there is no `sh -c`, `eval`,
  client argument passing, pipe, or path input. Client input is validated as
  `^[a-z0-9][a-z0-9_-]*$` and must be in the capability table.
- **Only SSH pull.** Patchbay uses Paramiko's `SSHClient` (no external `ssh`
  binary): host keys are accepted only from the configured `known_hosts` file via
  `RejectPolicy`, auth uses only the configured private key (`look_for_keys=False`,
  `allow_agent=False`, no password), and no PTY or forwarding is requested. Connect,
  command, and reads share one wall-clock timeout, with output byte caps. The
  private key file must not be group/world accessible.
- **Forced command.** Install `remote/patchbay-ssh` as root-owned mode `0755`, e.g.
  `/usr/local/libexec/patchbay-ssh`, and bind one dedicated key per host with
  `restrict,from="<patchbay source IP>",command="/usr/local/libexec/patchbay-ssh"`.
  `restrict` disables pty, agent, X11, port, and stream-local forwarding.
- **Never commit site data.** Fixtures use documentation ranges (RFC 5737/3849) and
  locally administered MACs (`02:...`).

### Optional sudo wrapper (non-root SSH user)

Root SSH (e.g. OPNsense `root`) needs no sudo. For a dedicated `patchbay` user that
needs privileged reads (`bridge -j fdb`, `lldpctl`), keep the script root-owned and
not writable by the user, bind the key to `command="sudo -n /usr/local/libexec/patchbay-ssh"`,
and install the one-line sudoers example in `remote/sudoers.example`. The script
verifies, when invoked with `SUDO_USER` set, that it is root-owned and not
group/other-writable. Validate with `visudo -cf /etc/sudoers.d/patchbay-ssh`.
The stricter per-command alternative is documented in the same example file.

### Script output contract

Every invocation emits exactly one JSON object on stdout:

```json
{"schema": 1, "capability": "interfaces", "ok": true,
 "commands": [
   {"id": "ip_link", "argv": ["/usr/bin/ip", "-j", "-d", "link", "show"],
    "rc": 0, "stdout": "[...]", "stderr": ""}
 ]}
```

Unknown/invalid capabilities return `ok: false` with exit code 64. Commands run with
`LC_ALL=C` and a safe `PATH`; a non-zero command marks `ok: false` and still returns
the envelope, and the collector skips that host for the poll (no pruning).

## Host configuration

The collector declares `kind = "monitoring"`, `title = "SSH hosts"`, and
`contract_version = 5` (requires patchbay with the plugin helpers from PR #770,
merged after 0.51.0; upgrade patchbay before installing this plugin). A version 4
plugin still loads on 0.51.0/0.52+, but version 5 needs `db.retire_interfaces`
without a prefix and says so on older patchbay. Configure `config_path` on **Settings > Sources** (default
`/data/ssh-hosts.toml`): it points at the TOML file below on the patchbay host.
Secrets stay in key file paths or mounted files, never in the TOML. The debug
CLI takes the file explicitly with `--config`.

```toml
[[hosts]]
name = "host-a"                   # patchbay device name
address = "host-a.example"
user = "patchbay"
port = 22
key = "/run/secrets/patchbay/ssh_ed25519"
known_hosts = "/data/known_hosts"  # pinned host key, never TOFU at collect time
os = "linux"                       # linux | freebsd
role = "host"                      # default host; switch/router possible
capabilities = ["hostinfo", "interfaces", "lldp", "fdb", "neighbors", "routes", "vlans"]
interface_exclude = ["lo", "veth*", "podman*", "zt*"]
# interface_include = ["enp*", "br-*"]
# port_aliases = { "ETH0(PoE IN)" = "eth0.2" }
# mgmt_ip = "192.0.2.10"           # default: first observed IPv4 / address
# timeout = 20.0                   # seconds, whole ssh call
# output_limit = 2000000           # bytes per capability stdout/stderr
# expected_wrapper_sha256 = "..."  # reserved checksum pin (documented, see below)

[hosts.parsers]
# Optional: override built-in parser names, declarative specs, or module:callable.
# interfaces = "linux_ip_json"
# lldp = "lldp_json"              # or "lldp_keyvalue", "networkctl_lldp_json"
# fdb = "bridge_fdb_json"
# neighbors = "linux_ip_neigh_json"
```

Defaults per OS: Linux uses `ip -j`, `bridge -j`, `lldpctl -f json` (or `networkctl`
only if `lldpctl` is missing), and `ip -j neigh/route`. FreeBSD uses
`ifconfig -a`, `lldpctl -f json`, `arp -an` (+ `ndp -an` when present), and
`netstat -rn -f inet/inet6`; its default capability set omits `fdb` (no Linux bridge
JSON tool). `hostinfo` is optional and used for OS metadata.

### Examples

**Linux host with lldpd and a Linux bridge** (`[[hosts]]` as above):

```toml
[[hosts]]
name = "host-a"
address = "host-a.example"
user = "root"
key = "/run/secrets/patchbay/ssh_ed25519"
known_hosts = "/data/known_hosts"
os = "linux"
interface_exclude = ["lo", "veth*", "podman*", "zt*"]
port_aliases = { "ETH0(PoE IN)" = "eth0.2", "ETH3" = "eth0.3" }
```

**FreeBSD / OPNsense host** (root forced command; LLDP is the valuable addition over
the native OPNsense API collector):

```toml
[[hosts]]
name = "firewall"
address = "firewall.example"
user = "root"
key = "/run/secrets/patchbay/ssh_ed25519"
known_hosts = "/data/known_hosts"
os = "freebsd"
capabilities = ["hostinfo", "interfaces", "lldp", "neighbors", "routes", "vlans"]
```

## Deployment

On each monitored host (one time):

1. Copy `remote/patchbay-ssh` to `/usr/local/libexec/patchbay-ssh`, owned `root:root`,
   mode `0755`. Ensure no parent directory is writable by the SSH user.
2. Make sure `lldpctl` (and `ip`/`bridge` on Linux) exist at standard paths. Adjust the
   fixed candidate paths in the script if a platform puts them elsewhere.
3. Add the dedicated public key to the SSH user's `authorized_keys` with `restrict` and
   `command=`, using `remote/authorized_keys.example` as a template; optionally add
   `from="..."` for the patchbay source IP.
4. For a non-root SSH user, install `/etc/sudoers.d/patchbay-ssh` from
   `remote/sudoers.example` and use `command="sudo -n /usr/local/libexec/patchbay-ssh"`.
5. Pin the host key in the `known_hosts` file referenced by the host config (scan it
   once out of band, then keep it read-only for patchbay).

Nothing else is installed: no service, timer, spool file, or extra port. To add a new
read-only capability, add one case arm with fixed argv arrays in the script and select
or configure a parser on the patchbay side; no new remote files are needed.

### Optional wrapper checksum

`expected_wrapper_sha256` is validated by the config loader (64 lowercase hex chars).
Operator deployments can pin the installed script's hash and compare it out of band;
the collector itself does not fetch or verify remote files (the script is root-owned
and only the read-only capability output is returned).

## How data maps into patchbay

- **devices**: configured `name`, `role`, `os` (from `hostinfo` when available),
  `status = "up"`, and `mgmt_ip` (configured or first observed IPv4; otherwise the
  configured address if it is an IP).
- **interfaces**: `ip -j link` + `ip -j addr` (Linux) or `ifconfig -a` (FreeBSD):
  name, MAC, IPv4 (`ip`), IPv6 (`ip6`, global preferred), admin/oper status, speed
  (FreeBSD media line; Linux `speed` if exposed), description, ifindex, master.
  `interface_include`/`interface_exclude` fnmatch patterns filter everything,
  including LLDP local interfaces, FDB ports, and VLAN rows.
- **links**: LLDP neighbors are written with the existing `source="lldp"` tier (no new
  tier). Local interface is the LLDP capability's interface. Remote device is the LLDP
  system/chassis name; self-neighbors are skipped. Remote port resolution order:
  1. `port_aliases` keyed by `"<remote system>/<raw port>"` or bare `"<raw port>"`;
  2. LLDP port/chassis MAC matching an existing interface row in patchbay (preferring
     the same device name) — handles AP vendors whose LLDP port labels
     (`ETH0(PoE IN)`) differ from controller interface names (`eth0.N`);
  3. the raw LLDP port description/id (or `?`).
  Links are refreshed per host on a successful non-empty LLDP listing; shared `lldp`
  links are only upserted, so a link no longer reported ages out after patchbay's
  2-hour link TTL. On a failed capability the existing rows are untouched.
  Stale plugin-owned interfaces are retired with `db.retire_interfaces` (without a
  prefix).
- **fdb**: written with `db.save_mac_table` as `source="ssh"`, `device=<host>`,
  `interface`, `mac`, `vlan` (0 when the platform omits it). Replace-by-host is
  guarded: never deletes on failure or an empty answer.
- **neighbors**: ARP/ND rows become `address_sightings(kind="arp", source="ssh")`
  and endpoint rows with `ip` only; no hostname is ever recorded (ARP names are
  reverse DNS). Incomplete entries are dropped.
- **vlans**: bridge VLAN membership (`bridge -j vlan show`) or FreeBSD VLAN
  subinterfaces (`ifconfig` `vlan:` lines) are written with `db.save_port_vlans`,
  `db.save_device_vlans`, and `db.save_vlans` as `source="ssh"`, replacing only this
  host's rows.
- **routes**: parsed and available to custom parsers / the debug CLI; this MVP does
  not write `subnets`, so it never conflicts with network-source routing evidence.

Fetch-then-write: all SSH calls and parsing happen before the first DB write, so the
SQLite write lock is not held during network I/O. A failed host fetch is isolated to
that host and leaves its existing rows and pruning untouched; if every host fails the
collector raises, so the source goes stale and the transaction rolls back.

## Parser extension guide

Parsers receive the decoded `Envelope` and `HostConfig` and return normalized records
(`hostinfo` dict; lists for the other capabilities; shapes are documented at the top
of `src/patchbay_ssh/parsers/__init__.py`).

Built-ins (selected automatically by `os` + capability):

| Capability | Linux | FreeBSD |
| --- | --- | --- |
| interfaces | `linux_ip_json` | `freebsd_ifconfig` |
| lldp | `lldp_json`, `lldp_keyvalue`, `networkctl_lldp_json` | `lldp_json`, `lldp_keyvalue` |
| fdb | `bridge_fdb_json` | `bridge_fdb_json` |
| neighbors | `linux_ip_neigh_json` | `freebsd_arp` |
| routes | `linux_ip_route_json` | `freebsd_netstat` |
| vlans | `bridge_vlan_json` | `freebsd_ifconfig_vlans` |

`lldp_keyvalue` reads the `lldp_keyvalue` command (capability `lldp_keyvalue`);
`lldp_json` accepts either JSON or keyvalue output when selected explicitly.
`networkctl_lldp_json` reads the `networkctl_lldp` command from
`lldp_networkctl`.

Declarative parser tables in `[hosts.parsers.<capability>]`:

```toml
[hosts.parsers.neighbors]
type = "regex"
command = "arp"                      # command id from the envelope
pattern = '^port\s+(?P<interface>\S+)\s+(?P<mac>(?:[0-9a-f]{2}:){5}[0-9a-f]{2})\s+(?P<ip>\S+)'
defaults = { kind = "arp" }
# int_fields = ["vid"], float_fields = [], bool_fields = ["up"]

[hosts.parsers.routes]
type = "json"
command = "ip_route"
path = "routes"                      # optional dot path to a list/object
fields = { dst = "dst", gateway = "gateway", dev = "dev" }
constants = { family = "inet" }

[hosts.parsers.vlans]
type = "keyvalue"
command = "lldp_keyvalue"
split_regex = '^lldp\.(?P<interface>[^.]+)\.(?P<field>.+)$'
value_field = "value"
```

Custom Python parser: point the parser at a trusted callable
`"my_package.parsers:parse_x"`; it is called as `callable(envelope, host)` and must
return normalized records. A broken import/parser is reported in the poll summary and
only that capability's rows are left untouched.

To add a new command: extend the capability table in `remote/patchbay-ssh` (fixed argv
only, still one remote file), add a parser selection in the host config (built-in,
declarative, or custom), and optionally a CLI fixture test.

## Debug CLI

```bash
# raw stdout for a single-command capability
python -m patchbay_ssh.parse --capability lldp --parser lldp_json \
    --command-id lldp_json --input tests/fixtures/linux/lldp.json

# multi-command capabilities (e.g. interfaces needs ip_link + ip_addr) use a
# complete JSON envelope captured in a file
python -m patchbay_ssh.parse --capability interfaces --parser linux_ip_json \
    --envelope /tmp/envelope.json

# read-only live capability via ssh (never writes remotely)
python -m patchbay_ssh.parse --config /data/ssh-hosts.toml --live host-a \
    --capability lldp --parser lldp_json
```

## Nix

The repository ships a flake for the remote endpoint script, a generic NixOS
endpoint module, and a pure `ssh-hosts.toml` config renderer:

```bash
nix build .#default
nix flake check
nix develop
prek install   # optional: enable the repo's commit hooks
```

See [`docs/nix.md`](docs/nix.md) for outputs, module options, the
`lib.renderHostsConfig` helper, and the pre-commit hooks. The Python plugin and
patchbay itself are not packaged by this flake.

## Tests

The tests stub the Paramiko client and use only sanitized fixtures; no network
or remote host is required. They also import `patchbay.db` for in-memory collector
tests.

```bash
# from a checkout whose sibling is patchbay, or with patchbay installed
export PYTHONPATH=$PWD/src:/path/to/patchbay/src
pytest -q
```

The suite covers: the remote script's strict dispatch, forbidden capability forms,
envelope JSON escaping, non-zero rc handling, POSIX shellcheck cleanliness (when
shellcheck is installed), Linux/FreeBSD/LLDP/FDB/ARP/route/VLAN parsers, all three
declarative parser types, custom parser hooks, config validation, SSH argv/flags,
timeouts/output cap/key checks, fetch-before-write, per-host failure isolation, guarded
pruning, and AP port alias/MAC resolution. Fixtures were derived from read-only
captures of Linux (lldpd + bridge) and FreeBSD/OPNsense shapes and then sanitized to
documentation addresses and `02:...` MACs.

## License

MIT — see [`LICENSE`](LICENSE).

## Known limitations

- **AP port names**: LLDP port descriptions may be physical labels (`ETH0(PoE IN)`,
  `ETH3`, `ETH2`) while the controller names interfaces `eth0.N`. Use `port_aliases`
  or rely on MAC matching; otherwise the link may point at a new AP interface name.
- **networkd vs lldpd**: `lldpctl` is the primary source; `networkctl lldp` is
  supported as an alternate capability/parser (`lldp_networkctl`), not merged with
  lldpd in a single capability.
- **Virtual interfaces**: filter with `interface_include`/`interface_exclude` (sample
  configs exclude `lo`, `veth*`, `podman*`, `zt*`). Self LLDP neighbors are skipped.
- **OPNsense login shell**: its root shell is `opnsense-shell`; direct remote commands
  work, but test a real forced-command `command=` on a non-production key before
  rollout. This repository does not install `authorized_keys`, wrapper, or sudoers on
  any host.
- **Patchbay image**: the plugin depends on `paramiko`. It uses Paramiko first,
  and falls back to an OpenSSH `ssh` client when Paramiko cannot use the key
  (for example an OpenSSH ML-DSA key such as `ssh-mldsa44-ed25519`); keep an
  OpenSSH 10+ binary in the image only if you need those key types. Install the
  plugin into the patchbay environment and mount the key/known_hosts/config
  read-only. The plugin does not manage keys or fetch host keys at collect
  time.
- **Rate counters / phase 2**: sysfs counters and per-port rates are not implemented;
  `speed_bps` is populated where the command exposes it (FreeBSD media line).
- **Routes**: parsed but not written to `subnets` in this MVP.
- **Linux speed**: `ip -j -d link` does not report link speed in the captured
  shapes; speed stays unset unless a future parser reads sysfs.
- **expected_wrapper_sha256** is schema validation/pinning metadata only; automated
  remote checksum comparison is intentionally not performed by the collector.
