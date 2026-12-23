{
  description = "Read-only SSH host collector endpoint and config helpers for patchbay";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    nix-std.url = "github:chessai/nix-std";
  };

  outputs =
    {
      self,
      nixpkgs,
      nix-std,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      helpers = import ./nix/lib.nix {
        inherit (nixpkgs) lib;
        nix-std = nix-std.lib;
      };
    in
    {
      lib = {
        inherit (helpers) renderHostsConfig;
      };

      packages = forAllSystems (pkgs: rec {
        patchbay-ssh-remote = pkgs.callPackage ./nix/package.nix { src = self; };
        default = patchbay-ssh-remote;
      });

      nixosModules.default = import ./nix/module.nix { inherit self; };
      nixosModules.patchbay-ssh = self.nixosModules.default;

      checks = forAllSystems (pkgs: {
        render-hosts-config =
          pkgs.runCommand "patchbay-ssh-render-hosts-config-check"
            {
              nativeBuildInputs = [ pkgs.python3 ];
            }
            ''
              cat > "$TMPDIR/ssh-hosts.toml" <<'TOML'
              ${self.lib.renderHostsConfig {
                hosts = [
                  {
                    name = "host-a";
                    address = "192.0.2.10";
                    user = "patchbay";
                    port = 22;
                    key = "/run/secrets/patchbay/ssh_ed25519";
                    known_hosts = "/data/known_hosts";
                    os = "linux";
                    role = "firewall";
                    capabilities = [
                      "hostinfo"
                      "interfaces"
                      "lldp"
                      "neighbors"
                    ];
                    interface_exclude = [
                      "lo"
                      "veth*"
                    ];
                    port_aliases = {
                      "ETH0(PoE IN)" = "eth0.2";
                    };
                    timeout = 20.0;
                    output_limit = 2000000;
                    parsers.neighbors = {
                      type = "regex";
                      command = "arp";
                    };
                  }
                ];
              }}
              TOML
              python3 - "$TMPDIR/ssh-hosts.toml" <<'PY'
              import sys, tomllib
              with open(sys.argv[1], "rb") as f:
                  data = tomllib.load(f)
              host = data["hosts"][0]
              assert host["name"] == "host-a"
              assert host["port"] == 22
              assert host["os"] == "linux"
              assert host["role"] == "firewall"
              assert host["interface_exclude"] == ["lo", "veth*"]
              assert host["port_aliases"] == {"ETH0(PoE IN)": "eth0.2"}
              assert host["timeout"] == 20.0
              assert host["parsers"]["neighbors"]["type"] == "regex"
              PY
              touch $out
            '';
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            python3
            uv
            shellcheck
            nixfmt
          ];
          shellHook = ''
            echo "patchbay-ssh dev shell — use 'uv sync' for the Python dev environment"
          '';
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
