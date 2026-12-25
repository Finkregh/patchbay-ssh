from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Iterator

import pytest

from patchbay import db
from patchbay_ssh.collector import SSHCollector
from patchbay_ssh.config import HostConfig, SSHConfig
from patchbay_ssh.transport import CommandResult, Envelope, TransportError

from conftest import FIXTURES


def _env(capability: str, commands: dict[str, Any], *, ok: bool = True) -> Envelope:
    results = {}
    for cid, payload in commands.items():
        text = payload if isinstance(payload, str) else json.dumps(payload)
        results[cid] = CommandResult(cid, (), 0 if ok else 1, text, "")
    return Envelope(capability=capability, ok=ok, commands=results)


def _fixture(rel: str) -> Any:
    path = FIXTURES / rel
    text = path.read_text(encoding="utf-8")
    return text if not rel.endswith(".json") else json.loads(text)


CAPABILITIES = ("hostinfo", "interfaces", "lldp", "fdb", "neighbors", "routes", "vlans")
CAPABILITIES_FBSD = ("hostinfo", "interfaces", "lldp", "neighbors", "routes", "vlans")


def _linux_host(**kwargs: Any) -> HostConfig:
    values = dict(
        name="node-a", address="192.0.2.10", user="root",
        key="/unused", known_hosts="/unused", os="linux",
        capabilities=CAPABILITIES,
        interface_exclude=("lo", "veth*"),
    )
    values.update(kwargs)
    return HostConfig(**values)


def _freebsd_host(**kwargs: Any) -> HostConfig:
    values = dict(
        name="fw-a", address="192.0.2.1", user="root",
        key="/unused", known_hosts="/unused", os="freebsd",
        capabilities=CAPABILITIES_FBSD,
        interface_exclude=("lo0",),
    )
    values.update(kwargs)
    return HostConfig(**values)


def _linux_fetch(host: HostConfig, capability: str) -> Envelope:
    if capability == "hostinfo":
        return _env(capability, {"os": "Linux\n", "kernel": "6.18\n",
                                 "hostname": "node-a\n",
                                 "os_release": 'PRETTY_NAME="Arch Linux"\n'})
    if capability == "interfaces":
        return _env(capability, {
            "ip_link": _fixture("linux/ip_link.json"),
            "ip_addr": _fixture("linux/ip_addr.json"),
        })
    if capability == "lldp":
        return _env(capability, {"lldp_json": _fixture("linux/lldp.json")})
    if capability == "fdb":
        return _env(capability, {
            "bridge_fdb": _fixture("linux/bridge_fdb.json"),
            "bridge_link": _fixture("linux/bridge_link.json"),
            "bridge_vlan": _fixture("linux/bridge_vlan.json"),
        })
    if capability == "neighbors":
        return _env(capability, {"ip_neigh": _fixture("linux/ip_neigh.json")})
    if capability == "routes":
        return _env(capability, {"ip_route": _fixture("linux/ip_route.json")})
    if capability == "vlans":
        return _env(capability, {"bridge_vlan": _fixture("linux/bridge_vlan.json")})
    raise AssertionError(capability)


def _freebsd_fetch(host: HostConfig, capability: str) -> Envelope:
    if capability == "hostinfo":
        return _env(capability, {"os": "FreeBSD\n", "kernel": "15.1\n",
                                 "hostname": "fw-a\n"})
    if capability == "interfaces":
        return _env(capability, {"ifconfig": _fixture("freebsd/ifconfig.txt")})
    if capability == "lldp":
        return _env(capability, {"lldp_json": _fixture("freebsd/lldp.json")})
    if capability == "neighbors":
        return _env(capability, {"arp": _fixture("freebsd/arp.txt"),
                                 "ndp": _fixture("freebsd/ndp.txt")})
    if capability == "routes":
        return _env(capability, {"routes4": _fixture("freebsd/routes4.txt"),
                                 "routes6": _fixture("freebsd/routes6.txt")})
    if capability == "vlans":
        return _env(capability, {"ifconfig": _fixture("freebsd/ifconfig.txt")})
    raise AssertionError(capability)


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    db.init(connection)
    connection.commit()
    yield connection
    connection.close()


def _collector(conn: sqlite3.Connection, hosts: tuple[HostConfig, ...],
               fetch=None, *, assert_no_tx: bool = False) -> SSHCollector:
    def default_fetch(host: HostConfig, capability: str) -> Envelope:
        if assert_no_tx:
            assert not conn.in_transaction
        if host.name == "node-a":
            return _linux_fetch(host, capability)
        if host.name == "fw-a":
            return _freebsd_fetch(host, capability)
        raise AssertionError(host.name)

    return SSHCollector(
        fetch=fetch or default_fetch,
        config_loader=lambda: SSHConfig(hosts),
    )


def _rows(conn: sqlite3.Connection, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
    return conn.execute(sql, params).fetchall()


class _SettingsMap:
    def __init__(self, values: dict[str, Any] | None = None):
        self._values = values or {}

    def values_for(self, source: str) -> dict[str, Any]:
        return self._values if source == "ssh" else {}

def test_configured_and_loader_use_plugin_setting(tmp_path: Path):
    path = tmp_path / "ssh-hosts.toml"
    path.write_text(
        '[[hosts]]\nname = "h"\naddress = "a.example"\nuser = "u"\n', encoding="utf-8")
    settings = _SettingsMap({"config_path": str(path)})
    c = SSHCollector(fetch=lambda h, cap: _env(cap, {}),
                     config_loader=lambda: (_ for _ in ()).throw(AssertionError("unused")))
    assert c.configured(settings) is True
    assert [h.name for h in c._load_config(settings).hosts] == ["h"]
    assert c.configured(_SettingsMap()) is False
    assert c.configured(None) is False


def test_full_collection_linux_and_freebsd(conn: sqlite3.Connection):
    hosts = (_linux_host(), _freebsd_host())
    collector = _collector(conn, hosts, assert_no_tx=True)
    summary = collector.collect(None, conn)
    assert summary.startswith("2 hosts,")
    assert "lldp links" in summary and "failed" not in summary

    devices = {r["name"]: r for r in _rows(conn, "SELECT * FROM devices")}
    assert devices["node-a"]["os"] == "linux"
    assert devices["node-a"]["role"] == "host"
    assert devices["node-a"]["status"] == "up"
    assert devices["node-a"]["mgmt_ip"] == "192.0.2.10"
    assert devices["node-a"]["source"] == "ssh"
    assert devices["fw-a"]["os"] == "freebsd"
    assert devices["fw-a"]["mgmt_ip"] == "192.0.2.1"

    ifaces = {r["name"]: r for r in _rows(conn, "SELECT * FROM interfaces")}
    assert "br-lan" in ifaces
    assert ifaces["br-lan"]["mac"] == "02:00:00:00:00:12"
    assert ifaces["br-lan"]["ip"] == "192.0.2.10"
    assert ifaces["br-lan"]["ip6"] == "2001:db8::10"
    assert ifaces["enp1s0"]["oper_status"] == "up"
    assert ifaces["vlan.50"]["oper_status"] == "down"
    assert "veth-lan" not in ifaces  # filtered by interface_exclude
    assert "lo" not in ifaces
    assert ifaces["igb0"]["ip"] == "192.0.2.1"
    assert ifaces["igb0"]["speed_bps"] == 1_000_000_000
    assert ifaces["re0"]["oper_status"] == "down"
    assert "lo0" not in ifaces

    links = _rows(conn, "SELECT a_device, a_interface, b_device, b_interface, source "
                        "FROM links ORDER BY a_device, a_interface, b_device, b_interface")
    ends = {(r["a_device"], r["a_interface"], r["b_device"], r["b_interface"], r["source"])
            for r in links}
    # core-a on enp1s1; AP alias configured below in another test; raw ETH0 here.
    assert ("core-a", "ge-0/0/1", "node-a", "enp1s1", "lldp") in ends
    assert ("ap-one", "ETH0(PoE IN)", "node-a", "enp1s0", "lldp") in ends
    assert ("ap-two", "ETH2", "fw-a", "igb0", "lldp") in ends
    assert ("fw-a", "igb0", "node-a", "enp1s1", "lldp") in ends
    assert all(r["source"] == "lldp" for r in links)
    # The self neighbor on veth-lan is filtered twice: interface filter + self check.
    assert not any("veth-lan" in (r["a_interface"], r["b_interface"]) for r in links)

    fdb_rows = _rows(conn, "SELECT * FROM fdb WHERE source='ssh' ORDER BY device, mac")
    assert {r["device"] for r in fdb_rows} == {"node-a"}
    assert len(fdb_rows) == 3
    by_mac = {r["mac"]: r for r in fdb_rows}
    assert by_mac["02:aa:bb:cc:dd:01"]["vlan"] == 10
    assert by_mac["02:aa:bb:cc:dd:01"]["interface"] == "enp1s1"
    assert by_mac["02:aa:bb:cc:dd:02"]["vlan"] == 0

    sightings = _rows(conn, "SELECT * FROM address_sightings WHERE source='ssh' "
                            "AND kind='arp' ORDER BY mac, ip")
    sight_pairs = {(r["mac"], r["ip"]) for r in sightings}
    assert ("02:aa:bb:cc:dd:01", "192.0.2.142") in sight_pairs
    assert ("02:aa:bb:cc:dd:95", "192.0.2.95") in sight_pairs
    assert ("02:aa:bb:cc:dd:91", "2001:db8::1291") in sight_pairs
    assert all(r["hostname"] is None for r in sightings)
    assert not any(r["mac"] == "02:aa:bb:cc:dd:94" for r in sightings)  # incomplete skipped
    endpoints = {r["mac"]: r for r in _rows(conn, "SELECT * FROM endpoints")}
    assert endpoints["02:aa:bb:cc:dd:01"]["ip"] == "192.0.2.142"

    pv = _rows(conn, "SELECT device, interface, vid, tagged, source FROM port_vlans "
                     "ORDER BY device, interface, vid")
    pv_set = {(r["device"], r["interface"], r["vid"], r["tagged"]) for r in pv}
    assert ("node-a", "enp1s0", 1, 0) in pv_set
    assert ("node-a", "enp1s0", 50, 1) in pv_set
    assert ("fw-a", "vlan0.51", 51, 1) in pv_set
    dv = {(r["device"], r["vid"]) for r in _rows(conn, "SELECT * FROM device_vlans")}
    assert {("node-a", 1), ("node-a", 50), ("fw-a", 50), ("fw-a", 51)} <= dv
    vids = {r["vid"] for r in _rows(conn, "SELECT vid FROM vlans WHERE source='ssh'")}
    assert {1, 50, 51} <= vids


def test_port_alias_and_mac_resolution(conn: sqlite3.Connection):
    alias_host = _linux_host(port_aliases={"ETH0(PoE IN)": "eth0.2"})
    collector = _collector(conn, (alias_host,))
    collector.collect(None, conn)
    links = {(r["a_device"], r["a_interface"], r["b_device"], r["b_interface"])
             for r in _rows(conn, "SELECT * FROM links WHERE source='lldp'")}
    assert ("ap-one", "eth0.2", "node-a", "enp1s0") in links

    # Second host resolves through an existing interface MAC instead.
    conn2 = sqlite3.connect(":memory:")
    conn2.row_factory = sqlite3.Row
    db.init(conn2)
    ap_id = db.upsert_device(conn2, name="ap-one", source="omada", role="ap")
    db.upsert_interface(conn2, device_id=ap_id, name="eth0.7",
                        source="omada", mac="02:aa:bb:cc:dd:ee")
    conn2.commit()
    host = _linux_host(name="node-a")
    collector2 = _collector(conn2, (host,))
    collector2.collect(None, conn2)
    links2 = {(r["a_device"], r["a_interface"], r["b_device"], r["b_interface"])
              for r in _rows(conn2, "SELECT * FROM links WHERE source='lldp'")}
    assert ("ap-one", "eth0.7", "node-a", "enp1s0") in links2
    conn2.close()


def test_ambiguous_mac_resolution_prefers_reported_port_name(conn: sqlite3.Connection):
    ap_id = db.upsert_device(conn, name="ap-one", source="omada", role="ap")
    for name in ("br0", "eth0", "eth0.1"):
        db.upsert_interface(conn, device_id=ap_id, name=name,
                            source="omada", mac="02:aa:bb:cc:dd:ee")
    conn.commit()
    host = _linux_host(name="node-a")
    _collector(conn, (host,)).collect(None, conn)
    links = {(r["a_device"], r["a_interface"], r["b_device"], r["b_interface"])
             for r in _rows(conn, "SELECT * FROM links WHERE source='lldp'")}
    assert ("ap-one", "eth0", "node-a", "enp1s0") in links
    assert not any(row[1] == "br0" for row in links)


def test_ambiguous_mac_resolution_falls_back_to_reported_port(conn: sqlite3.Connection):
    ap_id = db.upsert_device(conn, name="ap-one", source="omada", role="ap")
    for name in ("br0", "eth0"):
        db.upsert_interface(conn, device_id=ap_id, name=name,
                            source="omada", mac="02:aa:bb:cc:dd:ee")
    conn.commit()
    host = _linux_host(name="node-a")

    def fetch(host: HostConfig, capability: str) -> Envelope:
        if capability == "lldp":
            data = _fixture("linux/lldp.json")
            port = data["lldp"]["interface"][0]["enp1s0"]["port"]
            port["descr"] = "uplink"
            return _env(capability, {"lldp_json": data})
        return _linux_fetch(host, capability)

    _collector(conn, (host,), fetch=fetch).collect(None, conn)
    links = {(r["a_device"], r["a_interface"], r["b_device"], r["b_interface"])
             for r in _rows(conn, "SELECT * FROM links WHERE source='lldp'")}
    assert ("ap-one", "uplink", "node-a", "enp1s0") in links
    assert not any(row[1] == "br0" for row in links)


def test_interfaces_gone_from_latest_run_are_removed(conn: sqlite3.Connection):
    hosts = (_linux_host(),)
    _collector(conn, hosts).collect(None, conn)
    conn.commit()

    def interface_names() -> set[str]:
        return {r["name"] for r in _rows(
            conn, "SELECT name FROM interfaces WHERE device_id = "
                  "(SELECT id FROM devices WHERE name = 'node-a')")}

    assert {"enp1s0", "enp1s1", "br-lan"} <= interface_names()

    # filtered out by the current config no longer remains in the table
    _collector(conn, (_linux_host(
        interface_exclude=("lo", "veth*", "br-lan")),)).collect(None, conn)
    assert "br-lan" not in interface_names()
    assert "enp1s0" in interface_names()

    # an interface missing from the latest listing goes too, with its links
    def fetch_without_enp1s1(host: HostConfig, capability: str) -> Envelope:
        env = _linux_fetch(host, capability)
        if capability == "interfaces":
            data = json.loads(env.command("ip_link").stdout)
            data = [r for r in data if r.get("ifname") != "enp1s1"]
            env = _env(capability, {
                "ip_link": data,
                "ip_addr": _fixture("linux/ip_addr.json"),
            })
        elif capability == "lldp":
            data = _fixture("linux/lldp.json")
            data["lldp"]["interface"] = [
                entry for entry in data["lldp"]["interface"]
                if "enp1s1" not in entry]
            env = _env(capability, {"lldp_json": data})
        return env

    _collector(conn, hosts, fetch=fetch_without_enp1s1).collect(None, conn)
    assert "enp1s1" not in interface_names()
    # Shared LLDP links are not pruned directly; a stopped link ages out
    # after patchbay's 2-hour link TTL.
    assert _rows(
        conn, "SELECT 1 FROM links WHERE a_interface = 'enp1s1' "
              "OR b_interface = 'enp1s1'")


def test_failed_host_is_isolated_and_never_pruned(conn: sqlite3.Connection):
    hosts = (_linux_host(), _freebsd_host())
    _collector(conn, hosts).collect(None, conn)
    conn.commit()
    before = {
        "fdb": [tuple(r) for r in _rows(conn, "SELECT * FROM fdb ORDER BY mac")],
        "links": [tuple(r) for r in _rows(
            conn, "SELECT a_device, a_interface, b_device, b_interface, source "
                  "FROM links ORDER BY a_device, a_interface")],
        "ifaces": [tuple(r) for r in _rows(
            conn, "SELECT device_id, name, mac, ip, ip6, oper_status, admin_status, "
                  "speed_bps FROM interfaces ORDER BY name")],
    }

    def failing_fetch(host: HostConfig, capability: str) -> Envelope:
        if host.name == "node-a":
            raise TransportError("connection refused")
        return _freebsd_fetch(host, capability)

    summary = _collector(conn, hosts, fetch=failing_fetch).collect(None, conn)
    assert "failed: node-a" in summary
    assert summary.startswith("1 hosts,")
    assert [tuple(r) for r in _rows(conn, "SELECT * FROM fdb ORDER BY mac")] == before["fdb"]
    assert [tuple(r) for r in _rows(
        conn, "SELECT a_device, a_interface, b_device, b_interface, source "
              "FROM links ORDER BY a_device, a_interface")] == before["links"]
    assert [tuple(r) for r in _rows(
        conn, "SELECT device_id, name, mac, ip, ip6, oper_status, admin_status, "
              "speed_bps FROM interfaces ORDER BY name")] == before["ifaces"]


def test_all_hosts_failing_raises_without_writes(conn: sqlite3.Connection):
    hosts = (_linux_host(),)

    def always_fail(host: HostConfig, capability: str) -> Envelope:
        raise TransportError("no route to host")

    with pytest.raises(RuntimeError, match="all hosts failed"):
        _collector(conn, hosts, fetch=always_fail).collect(None, conn)
    assert _rows(conn, "SELECT * FROM devices") == []
    assert _rows(conn, "SELECT * FROM fdb") == []
    assert not conn.in_transaction


def test_failed_capability_parse_keeps_rows_and_notes_error(conn: sqlite3.Connection):
    hosts = (_linux_host(),)
    _collector(conn, hosts).collect(None, conn)
    before_links = [tuple(r) for r in _rows(conn, "SELECT * FROM links ORDER BY a_device")]
    assert before_links

    def bad_lldp(host: HostConfig, capability: str) -> Envelope:
        env = _linux_fetch(host, capability)
        if capability == "lldp":
            env = _env(capability, {"lldp_json": "{not json"})
        return env

    summary = _collector(conn, hosts, fetch=bad_lldp).collect(None, conn)
    assert "lldp" in summary and "invalid JSON" in summary
    assert [tuple(r) for r in _rows(conn, "SELECT * FROM links ORDER BY a_device")] == before_links


def test_empty_fdb_and_lldp_do_not_prune(conn: sqlite3.Connection):
    hosts = (_linux_host(),)
    _collector(conn, hosts).collect(None, conn)
    before_fdb = [tuple(r) for r in _rows(conn, "SELECT * FROM fdb ORDER BY mac")]
    before_links = [tuple(r) for r in _rows(conn, "SELECT * FROM links ORDER BY a_device")]
    assert before_fdb and before_links

    def empty_fetch(host: HostConfig, capability: str) -> Envelope:
        if capability == "fdb":
            return _env(capability, {
                "bridge_fdb": [], "bridge_link": [], "bridge_vlan": [],
            })
        if capability == "lldp":
            return _env(capability, {"lldp_json": {"lldp": {"interface": []}}})
        return _linux_fetch(host, capability)

    _collector(conn, hosts, fetch=empty_fetch).collect(None, conn)
    assert [tuple(r) for r in _rows(conn, "SELECT * FROM fdb ORDER BY mac")] == before_fdb
    assert [tuple(r) for r in _rows(conn, "SELECT * FROM links ORDER BY a_device")] == before_links


def test_nonempty_refresh_replaces_stale_rows(conn: sqlite3.Connection):
    hosts = (_linux_host(),)
    _collector(conn, hosts).collect(None, conn)
    assert len(_rows(conn, "SELECT * FROM fdb WHERE source='ssh'")) == 3
    assert len(_rows(conn, "SELECT * FROM links WHERE source='lldp'")) == 2

    def changed(host: HostConfig, capability: str) -> Envelope:
        if capability == "fdb":
            return _env(capability, {
                "bridge_fdb": [{"mac": "02:aa:bb:cc:dd:99", "ifname": "enp1s1",
                                "vlan": 20, "master": "br-lan", "state": "dynamic"}],
                "bridge_link": [], "bridge_vlan": [],
            })
        if capability == "lldp":
            lldp = _fixture("linux/lldp.json")
            lldp["lldp"]["interface"] = [lldp["lldp"]["interface"][0]]
            return _env(capability, {"lldp_json": lldp})
        return _linux_fetch(host, capability)

    _collector(conn, hosts, fetch=changed).collect(None, conn)
    fdb_rows = _rows(conn, "SELECT * FROM fdb WHERE source='ssh'")
    assert [r["mac"] for r in fdb_rows] == ["02:aa:bb:cc:dd:99"]
    # Shared LLDP links are upserted, not replaced; the one no longer listed
    # ages out after patchbay's 2-hour link TTL.
    link_rows = _rows(conn, "SELECT * FROM links WHERE source='lldp'")
    assert len(link_rows) == 2
    ends = {(r["a_device"], r["b_device"]) for r in link_rows}
    assert ("ap-one", "node-a") in ends


def test_routes_are_parsed_but_not_written_as_conflicts(conn: sqlite3.Connection):
    hosts = (_linux_host(),)
    _collector(conn, hosts).collect(None, conn)
    # routes capability is available to custom parsers/CLI; it does not overwrite
    # subnets owned by network sources.
    assert _rows(conn, "SELECT * FROM subnets") == []
