# Pure helpers for generating patchbay-ssh client configuration.
#
# `renderHostsConfig` turns an attrset matching the `ssh-hosts.toml` schema
# consumed by `patchbay_ssh.config` into TOML text. It has no dependency on
# NixOS or any deployment, so service modules can call it directly.
#
# Serialization uses nix-std's TOML encoder; this module only validates the
# top-level shape and strips null-valued optional fields before encoding.
{ lib, nix-std }:

let
  inherit (builtins) isAttrs isList;
  inherit (lib) concatStringsSep;
  inherit (nix-std.serde) toTOML;

  cleanNulls =
    value:
    if isAttrs value then
      lib.mapAttrs (_: cleanNulls) (lib.filterAttrs (_: v: v != null) value)
    else if isList value then
      map cleanNulls value
    else
      value;

  validateHost =
    host: if !isAttrs host then throw "renderHostsConfig: each host must be an attribute set" else host;
in
{
  renderHostsConfig =
    config:
    let
      unknown = lib.subtractLists [ "hosts" ] (lib.attrNames config);
      hosts = config.hosts or [ ];
    in
    if unknown != [ ] then
      throw "renderHostsConfig: unknown top-level keys: ${concatStringsSep ", " unknown}"
    else if !isList hosts then
      throw "renderHostsConfig: `hosts` must be a list"
    else
      toTOML (cleanNulls {
        hosts = map validateHost hosts;
      });
}
