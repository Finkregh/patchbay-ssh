from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from patchbay_ssh.config import HostConfig
from patchbay_ssh.parsers import (
    BUILTIN_PARSERS, ParserError, parse_capability, parse_declarative,
    select_parser,
)
from patchbay_ssh.transport import CommandResult, Envelope

from conftest import FIXTURES


def envelope(capability: str, commands: dict[str, object], rc: int = 0) -> Envelope:
    results = {}
    for cid, payload in commands.items():
        text = payload if isinstance(payload, str) else json.dumps(payload)
        results[cid] = CommandResult(cid, (), rc, text, "")
    return Envelope(capability=capability, ok=rc == 0, commands=results)


def host(os_name: str = "linux", **kwargs) -> HostConfig:
    values: dict[str, Any] = {"name": "node-a", "address": "192.0.2.10",
                              "user": "root", "os": os_name}
    values.update(kwargs)
    return HostConfig(**values)


def fixture_json(rel: str) -> Any:
    return json.loads((FIXTURES / rel).read_text(encoding="utf-8"))


def fixture_text(rel: str) -> str:
    return (FIXTURES / rel).read_text(encoding="utf-8")


def test_linux_interfaces_json():
    env = envelope("interfaces", {
        "ip_link": fixture_json("linux/ip_link.json"),
        "ip_addr": fixture_json("linux/ip_addr.json"),
    })
    records = parse_capability("interfaces", env, host())
    by_name = {r["name"]: r for r in records}
    assert "lo" in by_name
    br = by_name["br-lan"]
    assert br["mac"] == "02:00:00:00:00:12"
    assert br["ip"] == "192.0.2.10"
    assert br["ip6"] == "2001:db8::10"
    assert br["oper_status"] == "up" and br["admin_status"] == "up"
    assert by_name["enp1s0"]["master"] == "br-lan"
    assert by_name["enp1s0"]["bridge_port_state"] == "blocking"
    assert by_name["enp1s0"]["mac"] == "02:00:00:00:00:10"
    vlan = by_name["vlan.50"]
    assert vlan["oper_status"] == "down"
    assert vlan["vlan_id"] == 50 and vlan["vlan_parent"] == "enp1s0"
    assert vlan["description"] == "iot"
    filtered = parse_capability(
        "interfaces", env, host(interface_exclude=("veth*", "vlan*")))
    assert "veth-lan" not in {r["name"] for r in filtered}
    assert "vlan.50" not in {r["name"] for r in filtered}


def test_freebsd_ifconfig_and_vlans():
    env = envelope("interfaces", {"ifconfig": fixture_text("freebsd/ifconfig.txt")})
    records = parse_capability("interfaces", env, host("freebsd"))
    by_name = {r["name"]: r for r in records}
    igb0 = by_name["igb0"]
    assert igb0["mac"] == "02:00:00:00:01:10"
    assert igb0["ip"] == "192.0.2.1"
    assert igb0["ip6"] == "2001:db8::1"
    assert igb0["oper_status"] == "up"
    assert igb0["speed_bps"] == 1_000_000_000
    assert igb0["description"] == "LAN (lan)"
    re0 = by_name["re0"]
    assert re0["oper_status"] == "down"
    assert re0["speed_bps"] is None
    vlan = by_name["vlan0.51"]
    assert vlan["vlan_id"] == 51 and vlan["vlan_parent"] == "igb0"
    assert by_name["pppoe0"]["ip"] == "198.51.100.254"
    assert by_name["lo0"]["link_type"] == "loopback"
    assert by_name["wg0"]["master"] is None

    env_v = envelope("vlans", {"ifconfig": fixture_text("freebsd/ifconfig.txt")})
    vlan_rows = parse_capability("vlans", env_v, host("freebsd"))
    assert {r["vid"] for r in vlan_rows} == {50, 51}
    assert all(r["tagged"] for r in vlan_rows)
    assert {r["parent"] for r in vlan_rows} == {"igb0"}


def test_lldp_json_and_keyvalue_agree():
    linux_env = envelope("lldp", {"lldp_json": fixture_json("linux/lldp.json")})
    recs = parse_capability("lldp", linux_env, host())
    by_local = {r["local_interface"]: r for r in recs}
    ap = by_local["enp1s0"]
    assert ap["remote_system"] == "ap-one"
    assert ap["remote_chassis_mac"] == "02:aa:bb:cc:dd:ee"
    assert ap["remote_port"] == "ETH0(PoE IN)"
    assert ap["remote_port_mac"] == "02:aa:bb:cc:dd:ee"
    assert ap["remote_mgmt_ips"] == ["192.0.2.200", "fe80::a"]
    core = by_local["enp1s1"]
    assert core["remote_system"] == "core-a"
    assert core["remote_port"] == "ge-0/0/1"
    assert core["remote_chassis_mac"] is None

    kv_env = envelope("lldp_keyvalue", {"lldp_keyvalue": fixture_text("linux/lldp.kv")})
    kv = {r["local_interface"]: r for r in parse_capability(
        "lldp_keyvalue", kv_env, host())}
    assert kv["enp1s0"]["remote_system"] == "ap-one"
    assert kv["enp1s0"]["remote_port"] == "ETH0(PoE IN)"
    assert kv["enp1s0"]["remote_mgmt_ips"] == ["192.0.2.200", "fe80::a"]
    assert kv["enp1s1"]["remote_port"] == "ge-0/0/1"

    opn_env = envelope("lldp", {"lldp_json": fixture_json("freebsd/lldp.json")})
    opn = parse_capability("lldp", opn_env, host("freebsd"))
    assert {r["remote_system"] for r in opn} == {"ap-two", "node-a"}
    opn_kv_env = envelope("lldp_keyvalue",
                          {"lldp_keyvalue": fixture_text("freebsd/lldp.kv")})
    opn_kv = parse_capability("lldp_keyvalue", opn_kv_env, host("freebsd"))
    assert opn_kv[0]["remote_system"] == "ap-two"
    assert opn_kv[0]["remote_port"] == "ETH2"


def test_networkctl_lldp_json():
    env = envelope("lldp_networkctl",
                   {"networkctl_lldp": fixture_json("linux/networkctl_lldp.json")})
    recs = parse_capability("lldp_networkctl", env, host())
    by_local = {r["local_interface"]: r for r in recs}
    assert by_local["enp1s0"]["remote_system"] == "ap-one"
    assert by_local["enp1s0"]["remote_port"] == "ETH0(PoE IN)"
    assert by_local["enp1s0"]["remote_chassis_mac"] == "02:aa:bb:cc:dd:ee"
    assert by_local["enp1s1"]["remote_system"] == "core-a"


def test_fdb_and_bridge_vlans():
    fdb_env = envelope("fdb", {
        "bridge_fdb": fixture_json("linux/bridge_fdb.json"),
        "bridge_link": fixture_json("linux/bridge_link.json"),
        "bridge_vlan": fixture_json("linux/bridge_vlan.json"),
    })
    rows = parse_capability("fdb", fdb_env, host())
    assert len(rows) == 3
    assert rows[1]["mac"] == "02:aa:bb:cc:dd:01"
    assert rows[1]["vlan"] == 10 and rows[1]["interface"] == "enp1s1"
    assert rows[2]["vlan"] == 0

    vlan_env = envelope("vlans", {"bridge_vlan": fixture_json("linux/bridge_vlan.json")})
    vlans = parse_capability("vlans", vlan_env, host())
    row = {(r["interface"], r["vid"]): r for r in vlans}
    assert row[("enp1s0", 1)]["pvid"] is True
    assert row[("enp1s0", 1)]["tagged"] is False
    assert row[("enp1s0", 50)]["tagged"] is True
    assert row[("enp1s1", 1)]["pvid"] is True


def test_neighbors_linux_and_freebsd():
    env = envelope("neighbors", {"ip_neigh": fixture_json("linux/ip_neigh.json")})
    rows = parse_capability("neighbors", env, host())
    assert len(rows) == 2
    assert rows[0]["mac"] == "02:aa:bb:cc:dd:01"
    assert rows[0]["ip"] == "192.0.2.142"
    assert rows[0]["interface"] == "br-lan"

    fenv = envelope("neighbors", {
        "arp": fixture_text("freebsd/arp.txt"),
        "ndp": fixture_text("freebsd/ndp.txt"),
    })
    frows = parse_capability("neighbors", fenv, host("freebsd"))
    ips = {r["ip"] for r in frows}
    assert "192.0.2.95" in ips and "192.0.2.114" not in ips
    assert "2001:db8::1291" in ips
    assert any(r["kind"] == "ndp" for r in frows)
    assert {r["mac"] for r in frows} >= {"02:aa:bb:cc:dd:91", "02:aa:bb:cc:dd:92"}


def test_routes_linux_and_freebsd():
    env = envelope("routes", {"ip_route": fixture_json("linux/ip_route.json")})
    rows = parse_capability("routes", env, host())
    assert rows[0]["dst"] == "default" and rows[0]["gateway"] == "192.0.2.1"
    fenv = envelope("routes", {
        "routes4": fixture_text("freebsd/routes4.txt"),
        "routes6": fixture_text("freebsd/routes6.txt"),
    })
    frows = parse_capability("routes", fenv, host("freebsd"))
    assert any(r["dst"] == "default" and r["dev"] == "pppoe0" for r in frows)
    assert any(r["family"] == "inet6" and r["dst"] == "2001:db8::/64" for r in frows)


def test_hostinfo_parser():
    env = envelope("hostinfo", {
        "os": "Linux\n", "kernel": "6.1\n", "hostname": "node-a\n",
        "os_release": 'NAME="Arch Linux"\nPRETTY_NAME="Arch Linux"\nVERSION=1\n',
    })
    info = parse_capability("hostinfo", env, host())
    assert info["os"] == "linux"
    assert info["kernel"] == "6.1"
    assert info["hostname"] == "node-a"
    assert info["pretty"] == "Arch Linux"
    fenv = envelope("hostinfo", {"os": "FreeBSD\n", "kernel": "15.1\n",
                                 "hostname": "fw-a\n"})
    finfo = parse_capability("hostinfo", fenv, host("freebsd"))
    assert finfo["os"] == "freebsd" and finfo["pretty"] is None


def test_declarative_regex_parser():
    env = envelope("neighbors", {
        "cli": "port eth0 02:aa:bb:cc:dd:01 192.0.2.5 up\nignored line\n"
               "port eth1 02:aa:bb:cc:dd:02 192.0.2.6 down\n",
    })
    spec = {
        "type": "regex", "command": "cli",
        "pattern": r"^port\s+(?P<iface>\S+)\s+(?P<mac>[0-9a-f:]+)\s+"
                   r"(?P<ip>\S+)\s+(?P<up>up|down)$",
        "defaults": {"kind": "arp"},
        "bool_fields": ["up"],
    }
    rows = parse_declarative(spec, env, host())
    assert len(rows) == 2 and rows[0]["iface"] == "eth0"
    assert rows[0]["kind"] == "arp" and rows[0]["up"] is True
    assert rows[1]["up"] is False
    assert rows[0]["mac"] == "02:aa:bb:cc:dd:01"


def test_declarative_json_parser():
    env = envelope("neighbors", {"ip_neigh": fixture_json("linux/ip_neigh.json")})
    spec = {
        "type": "json", "command": "ip_neigh",
        "fields": {"mac": "lladdr", "ip": "dst", "interface": "dev"},
        "constants": {"kind": "arp"},
    }
    rows = parse_declarative(spec, env, host())
    assert rows[0] == {"kind": "arp", "mac": "02:aa:bb:cc:dd:01",
                       "ip": "192.0.2.142", "interface": "br-lan"}
    assert len(rows) == 3
    nested = {"a": {"items": [{"x": 1}, {"x": 2}]}}
    nenv = envelope("routes", {"cli": nested})
    nspec = {"type": "json", "command": "cli", "path": "a.items",
             "fields": {"value": "x"}}
    assert parse_declarative(nspec, nenv, host()) == [{"value": 1}, {"value": 2}]
    with pytest.raises(ParserError, match="not found"):
        parse_declarative({**nspec, "path": "a.missing"}, nenv, host())


def test_declarative_keyvalue_parser():
    env = envelope("lldp_keyvalue", {
        "lldp_keyvalue": "lldp.enp1s0.chassis.name=ap-one\n"
                         "lldp.enp1s0.port.descr=ETH0\n"
                         "lldp.enp1s0.age=10\n"
                         "not-a-line\n",
    })
    spec = {
        "type": "keyvalue", "command": "lldp_keyvalue",
        "split_regex": r"^lldp\.(?P<iface>[^.]+)\.(?P<field>.+)$",
    }
    rows = parse_declarative(spec, env, host())
    assert rows == [
        {"iface": "enp1s0", "field": "chassis.name", "value": "ap-one"},
        {"iface": "enp1s0", "field": "port.descr", "value": "ETH0"},
        {"iface": "enp1s0", "field": "age", "value": "10"},
    ]
    plain = parse_declarative(
        {"type": "keyvalue", "command": "lldp_keyvalue"}, env, host())
    assert plain == [
        {"key": "lldp.enp1s0.chassis.name", "value": "ap-one"},
        {"key": "lldp.enp1s0.port.descr", "value": "ETH0"},
        {"key": "lldp.enp1s0.age", "value": "10"},
    ]


def test_custom_python_parser_hook(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    module = tmp_path / "custom_parsers.py"
    module.write_text(
        "def parse_env(envelope, host):\n"
        "    return [{'host': host.name, 'ok': envelope.ok,\n"
        "             'ids': sorted(envelope.commands)}]\n",
        encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    cfg = host(parsers={"neighbors": "custom_parsers:parse_env"})
    env = envelope("neighbors", {"ip_neigh": []})
    rows = parse_capability("neighbors", env, cfg)
    assert rows == [{"host": "node-a", "ok": True, "ids": ["ip_neigh"]}]
    assert select_parser("neighbors", cfg)(env, cfg) == rows


def test_parser_errors_and_unknown_parser(tmp_path: Path):
    bad_host = host(parsers={"neighbors": "no_such_module:parse"})
    with pytest.raises(ParserError, match="cannot import"):
        parse_capability("neighbors", envelope("neighbors", {"ip_neigh": []}), bad_host)
    env = envelope("interfaces", {"ip_link": "{broken", "ip_addr": "[]"})
    with pytest.raises(ParserError, match="invalid JSON"):
        parse_capability("interfaces", env, host())
    env_rc = envelope("interfaces", {"ip_link": "[]", "ip_addr": "[]"}, rc=1)
    with pytest.raises(ParserError, match="exited 1"):
        parse_capability("interfaces", env_rc, host())
    all_builtins = set(BUILTIN_PARSERS)
    assert {"linux_ip_json", "freebsd_ifconfig", "lldp_json", "lldp_keyvalue",
            "networkctl_lldp_json", "bridge_fdb_json", "linux_ip_neigh_json",
            "freebsd_arp", "linux_ip_route_json", "freebsd_netstat",
            "bridge_vlan_json", "freebsd_ifconfig_vlans"} <= all_builtins
