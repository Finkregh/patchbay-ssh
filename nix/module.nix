# Generic NixOS module that installs the root-owned forced-command endpoint.
#
# It does not own patchbay, the Python plugin, or any secrets beyond optional
# authorized_keys lines supplied by the caller. The script is installed from
# the package store path to `installPath` via systemd-tmpfiles so the
# authorized_keys `command=` can use a stable absolute path.
{ self }:

{
  config,
  lib,
  options,
  pkgs,
  ...
}:

let
  cfg = config.services.patchbaySsh;
  command = if cfg.sudoers.enable then "sudo -n ${cfg.installPath}" else cfg.installPath;

  keyOptions = lib.concatStringsSep "," (
    [ "restrict" ]
    ++ lib.optional (cfg.from != [ ]) "from=\"${lib.concatStringsSep "," cfg.from}\""
    ++ [ "command=\"${command}\"" ]
  );

  authorizedKeys = map (key: "${keyOptions} ${key}") cfg.authorizedKeys;

  sudoConfig = {
    extraConfig = ''
      Defaults:${cfg.user} env_keep += "SSH_ORIGINAL_COMMAND"
    '';
    extraRules = [
      {
        users = [ cfg.user ];
        runAs = "root";
        commands = [
          {
            command = cfg.installPath;
            options = [ "NOPASSWD" ];
          }
        ];
      }
    ];
  };
in
{
  options.services.patchbaySsh = {
    enable = lib.mkEnableOption "the patchbay-ssh forced-command endpoint";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.patchbay-ssh-remote;
      defaultText = lib.literalExpression "patchbay-ssh-remote from this flake";
      description = "The patchbay-ssh remote package to install.";
    };

    installPath = lib.mkOption {
      type = lib.types.str;
      default = "/usr/local/libexec/patchbay-ssh";
      description = ''
        Stable absolute path for the root-owned forced-command script. The
        `command=` option in authorized_keys references this path.
      '';
    };

    user = lib.mkOption {
      type = lib.types.str;
      default = "root";
      description = ''
        SSH account that runs the forced command and owns the authorized keys.
        Root needs no sudoers entry; use `createUser = true` (or an account you
        manage separately) for a dedicated unprivileged user.
      '';
    };

    createUser = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Create a dedicated system user named by `user` with a home directory
        at `home`. Includes a shell because sshd invokes the user's shell for
        forced commands.
      '';
    };

    home = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/patchbay-ssh";
      description = "Home directory for the dedicated user when `createUser` is true.";
    };

    from = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "192.0.2.10" ];
      description = ''
        Optional source address restriction added as `from="..."` to every
        generated authorized_keys entry.
      '';
    };

    authorizedKeys = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample patchbay-ssh" ];
      description = ''
        Public key strings to authorize with `restrict`, optional `from=`, and
        the forced `command=`. The module never generates a keypair; supply
        the matching private key to the patchbay client out of band.
      '';
    };

    sudoers.enable = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Allow the non-root `user` to run only `installPath` through `sudo -n`.
        The generated authorized_keys entry then wraps the command in
        `sudo -n`.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = !cfg.createUser || cfg.user != "root";
        message = "services.patchbaySsh.createUser must name a non-root user.";
      }
      {
        assertion = cfg.authorizedKeys == [ ] || cfg.user == "root" || cfg.createUser;
        message = ''
          services.patchbaySsh.authorizedKeys names a non-root user that this
          module does not create; set createUser = true or manage that user's
          authorized_keys elsewhere.
        '';
      }
      {
        assertion = !cfg.sudoers.enable || cfg.user != "root";
        message = "services.patchbaySsh.sudoers.enable is only useful for a non-root user.";
      }
    ];

    systemd.tmpfiles.rules = [
      "d ${builtins.dirOf cfg.installPath} 0755 root root -"
      "L+ ${cfg.installPath} - - - - ${cfg.package}/libexec/patchbay-ssh"
    ];

    users.users = lib.mkMerge [
      (lib.mkIf cfg.createUser {
        ${cfg.user} = {
          isSystemUser = true;
          group = cfg.user;
          home = cfg.home;
          createHome = true;
          shell = pkgs.bash;
        };
      })
      (lib.mkIf (authorizedKeys != [ ]) {
        ${cfg.user}.openssh.authorizedKeys.keys = authorizedKeys;
      })
    ];

    users.groups = lib.mkIf cfg.createUser {
      ${cfg.user} = { };
    };

    # Support both classic sudo and sudo-rs (NixOS systems using
    # `security.sudo-rs.enable` ignore `security.sudo.extraRules`).
    security.sudo = lib.mkIf cfg.sudoers.enable sudoConfig;
    security.sudo-rs = lib.mkIf (cfg.sudoers.enable && options ? security.sudo-rs) sudoConfig;
  };
}
