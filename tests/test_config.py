from __future__ import annotations

from pathlib import Path

import pytest

from patchbay_ssh.config import ConfigError, load_config, parse_config


def test_loads_plan_example_toml(tmp_path: Path):
    text = """
[[hosts]]
name = "host-a"
address = "host-a.example"
user = "patchbay"
port = 22
key = "/run/secrets/patchbay/ssh_ed25519"
known_hosts = "/data/known_hosts"
os = "linux"
role = "host"
capabilities = ["hostinfo", "interfaces", "lldp", "fdb", "neighbors", "routes"]
interface_exclude = ["lo", "veth*", "podman*"]
port_aliases = { "ETH0(PoE IN)" = "eth0.2" }

[hosts.parsers]
interfaces = "linux_ip_json"
lldp = "lldp_json"
fdb = "bridge_fdb_json"
neighbors = "linux_ip_neigh_json"

[[hosts]]
name = "firewall"
address = "firewall.example"
user = "root"
os = "freebsd"
"""
    path = tmp_path / "ssh-hosts.toml"
    path.write_text(text, encoding="utf-8")
    cfg = load_config(path)
    assert [h.name for h in cfg.hosts] == ["host-a", "firewall"]
    host_a, opn = cfg.hosts
    assert host_a.parsers["lldp"] == "lldp_json"
    assert host_a.interface_exclude == ("lo", "veth*", "podman*")
    assert host_a.port_aliases == {"ETH0(PoE IN)": "eth0.2"}
    assert host_a.timeout == 20.0
    assert host_a.output_limit == 2_000_000
    assert opn.port == 22
    assert opn.role == "host"
    assert "fdb" not in opn.capabilities
    assert "ifconfig" not in opn.parsers  # defaults selected per os


def test_environment_path_validation(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    cfg = parse_config({"hosts": [{"name": "h", "address": "a.example", "user": "u"}]})
    path = tmp_path / "hosts.toml"
    path.write_text(
        '[[hosts]]\nname = "h"\naddress = "a.example"\nuser = "u"\n', encoding="utf-8")
    monkeypatch.setenv("PATCHBAY_SSH_CONFIG", str(path))
    loaded = load_config()
    assert loaded.hosts[0].name == cfg.hosts[0].name


@pytest.mark.parametrize("data,fragment", [
    ({}, "at least one"),
    ({"hosts": [{"name": "h", "address": "a", "user": "u", "oops": 1}]}, "unknown keys"),
    ({"hosts": [{"name": "h", "address": "a", "user": "u", "os": "solaris"}]}, "os must be"),
    ({"hosts": [{"name": "h", "address": "a", "user": "u", "port": 0}]}, "port"),
    ({"hosts": [{"name": "h", "address": "a", "user": "u", "capabilities": ["rm"]}]},
     "unknown capabilities"),
    ({"hosts": [{"name": "h", "address": "a", "user": "u"},
                {"name": "h", "address": "b", "user": "v"}]}, "duplicate"),
    ({"hosts": [{"name": "h", "address": "a", "user": "u",
                 "parsers": {"interfaces": "module:parse"}}]}, None),
    ({"hosts": [{"name": "h", "address": "a", "user": "u",
                 "parsers": {"interfaces": {"type": "regex", "command": "x"}}}]},
     "needs 'pattern'"),
])
def test_invalid_config(data, fragment):
    if fragment is None:
        cfg = parse_config(data)
        assert cfg.hosts[0].parsers["interfaces"] == "module:parse"
        return
    with pytest.raises(ConfigError, match=fragment):
        parse_config(data)


def test_missing_file_raises(tmp_path: Path):
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "absent.toml")


def test_timeout_and_limit_validation():
    with pytest.raises(ConfigError):
        parse_config({"hosts": [{"name": "h", "address": "a", "user": "u", "timeout": 0}]})
    with pytest.raises(ConfigError):
        parse_config({"hosts": [{"name": "h", "address": "a", "user": "u", "output_limit": 10}]})


def test_declarative_parser_table_validation():
    with pytest.raises(ConfigError, match="type regex/json/keyvalue"):
        parse_config({"hosts": [{"name": "h", "address": "a", "user": "u",
                                 "parsers": {"routes": {"type": "yaml", "command": "x"}}}]})
    with pytest.raises(ConfigError, match="command"):
        parse_config({"hosts": [{"name": "h", "address": "a", "user": "u",
                                 "parsers": {"routes": {"type": "json"}}}]})
