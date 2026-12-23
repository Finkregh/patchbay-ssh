<!--
SPDX-FileCopyrightText: © 2026 finkregh

SPDX-License-Identifier: MIT
-->

# Nix packaging for patchbay-ssh

The flake packages only the two operator-side pieces of the SSH collector:

- the remote forced-command script (`remote/patchbay-ssh`) and its example
  `authorized_keys` / `sudoers` snippets;
- a generic NixOS module to install that script and optionally wire a dedicated
  SSH user, authorized_keys entries, and sudoers;
- `lib.renderHostsConfig`, a pure renderer for the client-side `ssh-hosts.toml`.

The Python plugin (`src/patchbay_ssh/`) and patchbay itself are deliberately entry
points for a later deployment task; this flake does not package them and has no
clan or fleet-specific references.

## Outputs

- `packages.<system>.patchbay-ssh-remote` (also `default`) — installs
  `libexec/patchbay-ssh` and `share/doc/patchbay-ssh/*.example`.
- `nixosModules.default` (alias `nixosModules.patchbay-ssh`) — configures
  `services.patchbaySsh`.
- `lib.renderHostsConfig` — takes `{ hosts = [ ... ]; }` and returns TOML text
  accepted by `patchbay_ssh.config`.
- `checks.<system>.render-hosts-config` — parses generated TOML and checks nested
  fields/parsers in `nix flake check`.
- `devShells.<system>.default` — python3, uv, shellcheck, nixfmt.
- `formatter.<system>` — nixfmt-rfc-style.

## Remote endpoint module

```nix
services.patchbaySsh = {
  enable = true;
  # installPath defaults to /usr/local/libexec/patchbay-ssh.

  # Root SSH needs no extra user (the default):
  authorizedKeys = [
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample patchbay-ssh"
  ];
  from = [ "192.0.2.10" ];

  # Or an unprivileged dedicated user with a scoped sudoers rule:
  # user = "patchbay";
  # createUser = true;
  # sudoers.enable = true;
};
```

The module never generates keypairs: provide the public key string via
`authorizedKeys` and keep the matching private key out of the Nix store (for the
patchbay client, typically as a mounted secret or file path in `ssh-hosts.toml`).
The script is installed from the package store path via `systemd.tmpfiles` so the
`command=` entry has a stable path.

## Client config renderer

`renderHostsConfig` accepts the same fields as a `[[hosts]]` entry in
`README.md` (`name`, `address`, `user`, `port`, `key`, `known_hosts`, `os`,
`role`, `capabilities`, `parsers`, filters, aliases, `mgmt_ip`, `timeout`,
`output_limit`, `expected_wrapper_sha256`). Null optional fields are omitted;
nested attrsets are emitted as TOML tables and valid TOML values via
[nix-std](https://github.com/chessai/nix-std).

```nix
let
  toml = patchbay-ssh.lib.renderHostsConfig {
    hosts = [
      {
        name = "host-a";
        address = "192.0.2.10";
        user = "root";
        key = "/run/secrets/patchbay/ssh_ed25519";
        known_hosts = "/data/known_hosts";
        os = "linux";
        capabilities = [ "hostinfo" "interfaces" "lldp" ];
      }
    ];
  };
in
```

## Building and checking

```sh
nix build .#default
nix flake check
nix develop
nix fmt
```

The package's build check runs `sh -n` and `shellcheck` over
`remote/patchbay-ssh`.

## Commit hooks

Install the local hooks with `prek install` (or `pre-commit install`). The
shared [`.pre-commit-config.yaml`](../.pre-commit-config.yaml) runs:

- `scripts/pre-commit-nix-pins.sh` — runs `nix flake update` and stages
  `flake.lock` when it changes, and updates the standalone `builtins.fetchGit`
  `rev` in `nix/package.nix` to the current repository HEAD. Because pre-commit
  runs before the new commit exists, the fallback pin necessarily names the
  previous commit; the flake's package always builds with `src = self`, so this
  only affects standalone `callPackage` use;
- `nix fmt` (nixfmt) on `.nix` files;
- `shellcheck` on `remote/patchbay-ssh`;
- `nix flake check`.

The hook needs `nix`, `python3`, `shellcheck` and `prek` on `PATH`.
