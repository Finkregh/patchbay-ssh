"""Parser registry: built-in parsers, declarative specs, and custom hooks.

A parser receives the decoded Envelope and the HostConfig and returns
normalized records for one capability:

- hostinfo:    dict {os, kernel, hostname, os_release}
- interfaces:  list of interface dicts
- lldp / lldp_*: list of neighbor dicts
- fdb:         list of {mac, interface, vlan, state, master?}
- neighbors:   list of {mac, ip, interface, ...}
- routes:      list of {dst, gateway, dev, ...}
- vlans:       list of {interface, vid, tagged, pvid, parent?}

Declarative specs in the host config replace a built-in parser:
  type = "regex"    -> pattern with named groups over line-oriented text
  type = "json"     -> dot-path selection and field mapping over JSON
  type = "keyvalue" -> key=value lines, optional split_regex
Custom parsers are named ``module.path:callable`` and called as
``callable(envelope, host)``.
"""

from __future__ import annotations

import fnmatch
import importlib
import json
import re
from typing import Any, Callable

from ..config import HostConfig
from ..transport import Envelope, TransportError

Parser = Callable[[Envelope, HostConfig], Any]


class ParserError(ValueError):
    """A capability output could not be parsed."""


# ---------------------------------------------------------------------------
# shared helpers


def _json_command(envelope: Envelope, *ids: str) -> Any:
    for command_id in ids:
        if command_id in envelope.commands:
            result = envelope.command(command_id)
            if result.rc != 0:
                raise ParserError(f"command {command_id!r} exited {result.rc}")
            try:
                return json.loads(result.stdout)
            except json.JSONDecodeError as exc:
                raise ParserError(f"command {command_id!r} returned invalid JSON: {exc}") from exc
    raise ParserError(
        f"envelope {envelope.capability!r} lacks any of commands {', '.join(ids)}")


def _text_command(envelope: Envelope, *ids: str) -> str:
    for command_id in ids:
        if command_id in envelope.commands:
            result = envelope.command(command_id)
            if result.rc != 0:
                raise ParserError(f"command {command_id!r} exited {result.rc}")
            return result.stdout
    raise ParserError(
        f"envelope {envelope.capability!r} lacks any of commands {', '.join(ids)}")


def interface_allowed(name: str, host: HostConfig) -> bool:
    """Honor the host's interface_include/interface_exclude fnmatch lists."""
    if host.interface_include and not any(
            fnmatch.fnmatch(name, pat) for pat in host.interface_include):
        return False
    if any(fnmatch.fnmatch(name, pat) for pat in host.interface_exclude):
        return False
    return True


_MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")


def _clean_mac(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    mac = value.strip().lower()
    if mac in ("", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return None
    return mac if _MAC_RE.match(mac) else None


# ---------------------------------------------------------------------------
# hostinfo


def parse_hostinfo(envelope: Envelope, host: HostConfig) -> dict[str, Any]:
    raw_os = _text_command(envelope, "os").strip().lower()
    kernel = _text_command(envelope, "kernel").strip()
    hostname = _text_command(envelope, "hostname").strip()
    os_name = "freebsd" if "freebsd" in raw_os else "linux" if "linux" in raw_os else raw_os
    release: dict[str, str] = {}
    if "os_release" in envelope.commands and envelope.command("os_release").rc == 0:
        for line in envelope.command("os_release").stdout.splitlines():
            key, sep, value = line.partition("=")
            if sep and not key.startswith("#"):
                release[key.strip()] = value.strip().strip('"')
    return {
        "os": os_name,
        "raw_os": raw_os,
        "kernel": kernel,
        "hostname": hostname,
        "os_release": release,
        "pretty": release.get("PRETTY_NAME") or release.get("NAME"),
    }


# ---------------------------------------------------------------------------
# Linux interfaces (ip -j link + ip -j addr)


def _linux_ip_json(envelope: Envelope, host: HostConfig) -> list[dict[str, Any]]:
    links = _json_command(envelope, "ip_link")
    addrs = _json_command(envelope, "ip_addr")
    if not isinstance(links, list) or not isinstance(addrs, list):
        raise ParserError("ip link/addr JSON is not a list")
    addr_by_name: dict[str, list[dict[str, Any]]] = {}
    for item in addrs:
        if isinstance(item, dict) and isinstance(item.get("ifname"), str):
            addr_by_name.setdefault(item["ifname"], []).extend(
                a for a in item.get("addr_info", []) or [] if isinstance(a, dict))
    records: list[dict[str, Any]] = []
    for link in links:
        if not isinstance(link, dict):
            continue
        name = link.get("ifname")
        if not isinstance(name, str) or not interface_allowed(name, host):
            continue
        flags = [str(f) for f in link.get("flags", []) or []]
        oper = str(link.get("operstate", "")).lower()
        oper_status = {
            "up": "up", "down": "down", "lowerlayerdown": "down",
            "dormant": "down", "unknown": "unknown", "notpresent": "down",
        }.get(oper, oper or "unknown")
        admin_status = "up" if "UP" in flags else "down"
        addr_info = addr_by_name.get(name, [])
        v4 = [a.get("local") for a in addr_info
              if a.get("family") == "inet" and isinstance(a.get("local"), str)]
        v6_all = [str(a.get("local")).split("%")[0] for a in addr_info
                  if a.get("family") == "inet6" and isinstance(a.get("local"), str)]
        v6_global = [ip for ip in v6_all if not ip.lower().startswith("fe80:")]
        vlan_id = vlan_parent = None
        raw_linkinfo = link.get("linkinfo")
        linkinfo: dict[str, Any] = raw_linkinfo if isinstance(raw_linkinfo, dict) else {}
        if linkinfo.get("info_kind") == "vlan":
            raw_data = linkinfo.get("info_data")
            data: dict[str, Any] = raw_data if isinstance(raw_data, dict) else {}
            raw_vlan = data.get("id")
            try:
                vlan_id = int(raw_vlan) if isinstance(raw_vlan, (str, int)) else None
            except (TypeError, ValueError):
                vlan_id = None
            vlan_parent = link.get("link")
        slave = None
        raw_slave = linkinfo.get("info_slave_data")
        if isinstance(raw_slave, dict):
            slave = raw_slave.get("state")
        speed = link.get("speed")
        try:
            speed_bps = int(speed) * 1_000_000 if speed is not None and int(speed) > 0 else None
        except (TypeError, ValueError):
            speed_bps = None
        description = link.get("ifalias") or None
        records.append({
            "name": name,
            "ifindex": link.get("ifindex"),
            "mac": _clean_mac(link.get("address")),
            "ip": v4[0] if v4 else None,
            "ip6": (v6_global or v6_all)[0] if (v6_global or v6_all) else None,
            "ips": [*v4, *v6_all],
            "oper_status": oper_status,
            "admin_status": admin_status,
            "mtu": link.get("mtu"),
            "speed_bps": speed_bps,
            "description": description,
            "master": link.get("master"),
            "vlan_id": vlan_id,
            "vlan_parent": vlan_parent,
            "bridge_port_state": slave,
            "link_type": link.get("link_type"),
        })
    return records


# ---------------------------------------------------------------------------
# FreeBSD / OPNsense ifconfig -a


_SPEED_RE = re.compile(r"(\d+(?:\.\d+)?)\s*(G|M)?base", re.I)
_FREEBSD_VLAN_RE = re.compile(
    r"\bvlan:\s*(\d+)\b.*?\bparent interface:\s*(\S+)")


def _parse_media_speed(text: str) -> int | None:
    match = _SPEED_RE.search(text)
    if not match:
        return None
    value = float(match.group(1))
    unit = (match.group(2) or "M").upper()
    mbps = value * 1000 if unit == "G" else value
    return int(mbps * 1_000_000)


def _parse_ifconfig(text: str, host: HostConfig) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for raw_line in text.splitlines():
        if not raw_line.strip():
            continue
        if not raw_line[0].isspace():
            match = re.match(r"^([^\s:]+):\s*flags=([^<]*)<([^>]*)>(.*)$", raw_line)
            if not match:
                current = None
                continue
            name = match.group(1)
            flags = [f.strip().upper() for f in match.group(3).split(",") if f.strip()]
            mtu_match = re.search(r"\bmtu\s+(\d+)", match.group(4))
            current = {
                "name": name,
                "ifindex": None,
                "mac": None,
                "ip": None,
                "ip6": None,
                "ips": [],
                "oper_status": "unknown",
                "admin_status": "up" if "UP" in flags else "down",
                "mtu": int(mtu_match.group(1)) if mtu_match else None,
                "speed_bps": None,
                "description": None,
                "master": None,
                "vlan_id": None,
                "vlan_parent": None,
                "flags": flags,
            }
            if interface_allowed(name, host):
                records.append(current)
            else:
                current = None
            continue
        if current is None:
            continue
        line = raw_line.strip()
        if line.startswith("description:"):
            current["description"] = line.split(":", 1)[1].strip() or None
        elif line.startswith("ether "):
            parts = line.split()
            if len(parts) >= 2:
                current["mac"] = _clean_mac(parts[1])
        elif line.startswith("inet "):
            parts = line.split()
            if len(parts) >= 2:
                ip = parts[1]
                v4_match = re.match(r"^\d+\.\d+\.\d+\.\d+$", ip)
                if v4_match:
                    current["ips"].append(ip)
                    if current["ip"] is None:
                        current["ip"] = ip
        elif line.startswith("inet6 "):
            parts = line.split()
            if len(parts) >= 2:
                ip = parts[1].split("%")[0]
                current["ips"].append(ip)
                if not ip.lower().startswith("fe80:"):
                    if current["ip6"] is None or str(current["ip6"]).lower().startswith("fe80:"):
                        current["ip6"] = ip
                elif current["ip6"] is None:
                    current["ip6"] = ip
        elif line.startswith("status:"):
            status = line.split(":", 1)[1].strip().lower()
            if status == "active" or "up" in status:
                current["oper_status"] = "up"
            elif status in ("no carrier", "down"):
                current["oper_status"] = "down"
        elif line.startswith("media:"):
            current["speed_bps"] = _parse_media_speed(line)
        elif line.startswith("vlan:"):
            match = _FREEBSD_VLAN_RE.search(line)
            if match:
                current["vlan_id"] = int(match.group(1))
                current["vlan_parent"] = match.group(2)
        elif line.startswith("groups:"):
            groups = line.split(":", 1)[1].split()
            if "lo" in groups:
                current["link_type"] = "loopback"
    for rec in records:
        flags = rec.pop("flags", [])
        if rec["oper_status"] == "unknown":
            if "LOWER_UP" in flags or "RUNNING" in flags:
                rec["oper_status"] = "up"
            elif "UP" not in flags:
                rec["oper_status"] = "down"
        if "LOOPBACK" in flags:
            rec["link_type"] = "loopback"
    return records


def parse_freebsd_ifconfig(envelope: Envelope, host: HostConfig) -> list[dict[str, Any]]:
    return _parse_ifconfig(_text_command(envelope, "ifconfig"), host)


def parse_freebsd_ifconfig_vlans(envelope: Envelope, host: HostConfig) -> list[dict[str, Any]]:
    rows = []
    for rec in _parse_ifconfig(_text_command(envelope, "ifconfig"), host):
        if rec.get("vlan_id"):
            rows.append({
                "interface": rec["name"],
                "vid": int(rec["vlan_id"]),
                "tagged": True,
                "pvid": False,
                "parent": rec.get("vlan_parent"),
            })
    return rows


# ---------------------------------------------------------------------------
# LLDP


def _lldp_record(
    local_interface: str,
    *,
    remote_system: str | None,
    remote_chassis_mac: str | None,
    remote_port_id: str | None,
    remote_port_id_type: str | None,
    remote_port_descr: str | None,
    remote_port_mac: str | None,
    remote_descr: str | None,
    remote_mgmt_ips: list[str],
    remote_port_ifname: str | None = None,
) -> dict[str, Any]:
    port = (remote_port_descr or remote_port_ifname or remote_port_id or "?").strip() or "?"
    return {
        "local_interface": local_interface,
        "remote_system": (remote_system or "").strip() or None,
        "remote_chassis_mac": _clean_mac(remote_chassis_mac),
        "remote_port": port,
        "remote_port_id": remote_port_id,
        "remote_port_id_type": remote_port_id_type,
        "remote_port_descr": remote_port_descr,
        "remote_port_ifname": remote_port_ifname,
        "remote_port_mac": _clean_mac(remote_port_mac or remote_chassis_mac),
        "remote_descr": remote_descr,
        "remote_mgmt_ips": [ip for ip in remote_mgmt_ips if isinstance(ip, str) and ip],
    }


def _lldp_json_from_obj(obj: Any) -> list[dict[str, Any]]:
    if not isinstance(obj, dict):
        raise ParserError("lldpctl JSON is not an object")
    lldp = obj.get("lldp")
    if not isinstance(lldp, dict):
        raise ParserError("lldpctl JSON lacks 'lldp'")
    interfaces = lldp.get("interface")
    if isinstance(interfaces, dict):
        interfaces = [{k: v} for k, v in interfaces.items()]
    if not isinstance(interfaces, list):
        raise ParserError("lldpctl JSON 'interface' is not a list or object")
    records: list[dict[str, Any]] = []
    for entry in interfaces:
        if not isinstance(entry, dict):
            continue
        for local_interface, data in entry.items():
            if not isinstance(data, dict):
                continue
            chassis_raw = data.get("chassis")
            chassis_entries: list[tuple[str | None, dict[str, Any]]] = []
            if isinstance(chassis_raw, dict):
                for cname, cdata in chassis_raw.items():
                    if isinstance(cdata, dict):
                        chassis_entries.append((str(cname), cdata))
            elif isinstance(chassis_raw, list):
                for cdata in chassis_raw:
                    if isinstance(cdata, dict):
                        chassis_entries.append((str(cdata.get("name") or "") or None, cdata))
            if not chassis_entries:
                chassis_entries.append((None, {}))
            raw_port = data.get("port")
            port: dict[str, Any] = raw_port if isinstance(raw_port, dict) else {}
            raw_pid = port.get("id")
            port_id: dict[str, Any] = raw_pid if isinstance(raw_pid, dict) else {}
            for system_name, chassis in chassis_entries:
                if not system_name:
                    system_name = str(chassis.get("name") or "") or None
                raw_cid = chassis.get("id")
                cid: dict[str, Any] = raw_cid if isinstance(raw_cid, dict) else {}
                raw_cid_type = cid.get("type")
                cid_type = raw_cid_type if isinstance(raw_cid_type, str) else None
                raw_cid_value = cid.get("value")
                cid_value = raw_cid_value if isinstance(raw_cid_value, str) else None
                mgmt = chassis.get("mgmt-ip")
                if isinstance(mgmt, str):
                    mgmt = [mgmt]
                elif not isinstance(mgmt, list):
                    mgmt = []
                descr = chassis.get("descr")
                port_descr = port.get("descr")
                port_ifname = port.get("ifname")
                raw_pid_type = port_id.get("type")
                port_id_type = raw_pid_type if isinstance(raw_pid_type, str) else None
                raw_pid_value = port_id.get("value")
                port_id_value = raw_pid_value if isinstance(raw_pid_value, str) else None
                port_mac = port.get("mac")
                chassis_mac = cid_value if cid_type == "mac" else None
                if port_mac is None and port_id_type == "mac":
                    port_mac = port_id_value
                records.append(_lldp_record(
                    str(local_interface),
                    remote_system=system_name,
                    remote_chassis_mac=chassis_mac,
                    remote_port_id=port_id_value,
                    remote_port_id_type=port_id_type,
                    remote_port_descr=port_descr if isinstance(port_descr, str) else None,
                    remote_port_mac=port_mac if isinstance(port_mac, str) else None,
                    remote_descr=descr if isinstance(descr, str) else None,
                    remote_mgmt_ips=[str(ip) for ip in mgmt],
                    remote_port_ifname=port_ifname if isinstance(port_ifname, str) else None,
                ))
    return records


_LLDP_KV_RE = re.compile(r"^lldp\.(.+?)\.(via|rid|age|chassis|port)(?:\.(.*))?$")


def parse_lldp_keyvalue(envelope: Envelope, host: HostConfig) -> list[dict[str, Any]]:
    text = _text_command(envelope, "lldp_keyvalue")
    per_if: dict[str, dict[str, Any]] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or "=" not in line:
            continue
        key, value = line.split("=", 1)
        match = _LLDP_KV_RE.match(key)
        if not match:
            continue
        iface, section, rest = match.group(1), match.group(2), match.group(3) or ""
        data = per_if.setdefault(iface, {"chassis": {}, "port": {}})
        if section in ("via", "rid", "age"):
            data[section] = value
            continue
        target = data[section]
        if not rest:
            continue
        # known dotted suffixes; chassis capability keys look like
        # "Bridge.enabled" and are ignored for normalized records.
        if section == "chassis" and rest in ("mac", "name", "descr", "mgmt-ip", "mgmt-iface"):
            if rest in ("mgmt-ip", "mgmt-iface"):
                target.setdefault(rest, []).append(value)
            else:
                target[rest] = value
        elif section == "port" and rest in ("mac", "descr", "ttl", "ifname", "id.type", "id.value"):
            if rest.startswith("id."):
                target.setdefault("id", {})[rest.split(".", 1)[1]] = value
            else:
                target[rest] = value
    records: list[dict[str, Any]] = []
    for iface, data in per_if.items():
        chassis = data.get("chassis", {})
        port = data.get("port", {})
        pid = port.get("id") if isinstance(port.get("id"), dict) else {}
        records.append(_lldp_record(
            iface,
            remote_system=chassis.get("name") or chassis.get("mac"),
            remote_chassis_mac=chassis.get("mac"),
            remote_port_id=pid.get("value") or port.get("mac"),
            remote_port_id_type=pid.get("type"),
            remote_port_descr=port.get("descr"),
            remote_port_mac=port.get("mac"),
            remote_descr=chassis.get("descr"),
            remote_mgmt_ips=list(chassis.get("mgmt-ip", []) or []),
            remote_port_ifname=port.get("ifname"),
        ))
    return records


def parse_lldp_json(envelope: Envelope, host: HostConfig) -> list[dict[str, Any]]:
    # Accept either lldp_json or keyvalue if the caller selected this parser
    # for a capability whose envelope carries a different LLDP command.
    if "lldp_json" in envelope.commands:
        return _lldp_json_from_obj(_json_command(envelope, "lldp_json"))
    if "lldp_keyvalue" in envelope.commands:
        return parse_lldp_keyvalue(envelope, host)
    if "networkctl_lldp" in envelope.commands:
        return parse_networkctl_lldp_json(envelope, host)
    raise ParserError("envelope has no LLDP command")


def _first(mapping: dict[str, Any], *names: str) -> Any:
    lowered = {str(k).lower(): v for k, v in mapping.items()}
    for name in names:
        if name.lower() in lowered:
            return lowered[name.lower()]
    return None


def parse_networkctl_lldp_json(envelope: Envelope, host: HostConfig) -> list[dict[str, Any]]:
    obj = _json_command(envelope, "networkctl_lldp")
    records: list[dict[str, Any]] = []
    entries: list[Any]
    if isinstance(obj, list):
        entries = obj
    elif isinstance(obj, dict):
        # Either {iface: [neighbors]} or {"Interfaces": [...]}.
        inner = _first(obj, "interfaces", "links")
        if isinstance(inner, list):
            entries = inner
        else:
            entries = [{k: v} for k, v in obj.items()]
    else:
        raise ParserError("networkctl lldp JSON is not a list or object")
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        # Flat neighbor record with an Interface field.
        local = _first(entry, "interface", "ifname", "localinterface", "local-interface")
        neighbors = _first(entry, "neighbors", "neighbour", "neighbor")
        if local is not None and isinstance(neighbors, list):
            for nb in neighbors:
                if isinstance(nb, dict):
                    records.append(_networkctl_neighbor(str(local), nb))
            continue
        if len(entry) == 1 and isinstance(next(iter(entry.values())), list):
            local_name, nbs = next(iter(entry.items()))
            for nb in nbs:
                if isinstance(nb, dict):
                    records.append(_networkctl_neighbor(str(local_name), nb))
            continue
        if local is not None:
            records.append(_networkctl_neighbor(str(local), entry))
    return records


def _networkctl_neighbor(local: str, nb: dict[str, Any]) -> dict[str, Any]:
    system = _first(nb, "systemname", "chassisname", "chassis", "name")
    if isinstance(system, dict):
        system = _first(system, "name", "id")
    chassis_id = _first(nb, "chassisid", "chassisidvalue", "chassismac")
    port_id = _first(nb, "portid", "portidvalue")
    port_descr = _first(nb, "portdescription", "portdescr", "port")
    port_ifname = _first(nb, "portifname", "ifname")
    descr = _first(nb, "systemdescription", "chassisdescription", "description")
    mgmt = _first(nb, "managementaddress", "mgmtip", "managementaddresses")
    if isinstance(mgmt, str):
        mgmt = [mgmt]
    elif not isinstance(mgmt, list):
        mgmt = []
    port_type = _first(nb, "portidtype")
    chassis_type = _first(nb, "chassisidtype")
    chassis_mac = chassis_id if str(chassis_type or "").lower() == "mac" or not chassis_type else None
    if chassis_mac is None:
        chassis_mac = nb.get("chassis_mac") if isinstance(nb.get("chassis_mac"), str) else None
    return _lldp_record(
        local,
        remote_system=str(system) if system is not None else None,
        remote_chassis_mac=str(chassis_mac) if isinstance(chassis_mac, str) else None,
        remote_port_id=str(port_id) if port_id is not None else None,
        remote_port_id_type=str(port_type) if port_type is not None else None,
        remote_port_descr=str(port_descr) if port_descr is not None else None,
        remote_port_mac=str(chassis_mac) if isinstance(chassis_mac, str) else None,
        remote_descr=str(descr) if descr is not None else None,
        remote_mgmt_ips=[str(ip) for ip in mgmt],
        remote_port_ifname=str(port_ifname) if port_ifname is not None else None,
    )


# ---------------------------------------------------------------------------
# FDB and VLANs (Linux bridge JSON)


def parse_bridge_fdb_json(envelope: Envelope, host: HostConfig) -> list[dict[str, Any]]:
    data = _json_command(envelope, "bridge_fdb")
    if not isinstance(data, list):
        raise ParserError("bridge -j fdb show is not a list")
    records = []
    for item in data:
        if not isinstance(item, dict):
            continue
        iface = item.get("ifname")
        mac = _clean_mac(item.get("mac"))
        if not isinstance(iface, str) or not mac:
            continue
        if not interface_allowed(iface, host):
            continue
        try:
            vlan = int(item.get("vlan") or 0)
        except (TypeError, ValueError):
            vlan = 0
        records.append({
            "mac": mac,
            "interface": iface,
            "vlan": vlan,
            "state": item.get("state"),
            "master": item.get("master"),
            "flags": list(item.get("flags", []) or []),
        })
    return records


def parse_bridge_vlan_json(envelope: Envelope, host: HostConfig) -> list[dict[str, Any]]:
    data = _json_command(envelope, "bridge_vlan")
    if not isinstance(data, list):
        raise ParserError("bridge -j vlan show is not a list")
    rows = []
    for item in data:
        if not isinstance(item, dict) or not isinstance(item.get("ifname"), str):
            continue
        iface = item["ifname"]
        if not interface_allowed(iface, host):
            continue
        for entry in item.get("vlans", []) or []:
            if not isinstance(entry, dict):
                continue
            raw_vid = entry.get("vlan")
            if not isinstance(raw_vid, (str, int)):
                continue
            try:
                vid = int(raw_vid)
            except (TypeError, ValueError):
                continue
            flags = [str(f) for f in entry.get("flags", []) or []]
            rows.append({
                "interface": iface,
                "vid": vid,
                "tagged": "Egress Untagged" not in flags and "PVID" not in flags,
                "pvid": "PVID" in flags,
                "untagged": "Egress Untagged" in flags or "PVID" in flags,
                "flags": flags,
            })
    return rows


# ---------------------------------------------------------------------------
# neighbors / ARP


def parse_linux_ip_neigh_json(envelope: Envelope, host: HostConfig) -> list[dict[str, Any]]:
    data = _json_command(envelope, "ip_neigh")
    if not isinstance(data, list):
        raise ParserError("ip -j neigh show is not a list")
    rows = []
    for item in data:
        if not isinstance(item, dict):
            continue
        mac = _clean_mac(item.get("lladdr"))
        ip = item.get("dst")
        if not mac or not isinstance(ip, str) or not ip:
            continue
        states = [str(s).upper() for s in item.get("state", []) or []]
        if "FAILED" in states or "INCOMPLETE" in states:
            continue
        rows.append({
            "mac": mac,
            "ip": ip.split("%")[0],
            "interface": item.get("dev"),
            "state": states,
        })
    return rows


_ARP_RE = re.compile(
    r"\((?P<ip>[^)]+)\)\s+at\s+(?P<mac>[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s+on\s+(?P<iface>\S+)")


def parse_freebsd_arp(envelope: Envelope, host: HostConfig) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if "arp" in envelope.commands:
        text = _text_command(envelope, "arp")
        for line in text.splitlines():
            match = _ARP_RE.search(line)
            if not match:
                continue
            mac = _clean_mac(match.group("mac"))
            if not mac:
                continue
            rows.append({
                "mac": mac,
                "ip": match.group("ip"),
                "interface": match.group("iface"),
                "kind": "arp",
            })
    if "ndp" in envelope.commands:
        result = envelope.command("ndp")
        if result.rc == 0:
            for line in result.stdout.splitlines():
                parts = line.split()
                if len(parts) < 4:
                    continue
                ip = parts[0].split("%")[0]
                if ":" not in ip:
                    continue
                mac = _clean_mac(parts[1])
                if not mac:
                    continue
                rows.append({
                    "mac": mac,
                    "ip": ip,
                    "interface": parts[2],
                    "kind": "ndp",
                })
    if "arp" not in envelope.commands and "ndp" not in envelope.commands:
        raise ParserError("envelope has neither arp nor ndp command")
    return rows


# ---------------------------------------------------------------------------
# routes


def parse_linux_ip_route_json(envelope: Envelope, host: HostConfig) -> list[dict[str, Any]]:
    data = _json_command(envelope, "ip_route")
    if not isinstance(data, list):
        raise ParserError("ip -j route show is not a list")
    rows = []
    for item in data:
        if not isinstance(item, dict):
            continue
        dst = item.get("dst")
        if not isinstance(dst, str):
            continue
        rows.append({
            "dst": dst,
            "gateway": item.get("gateway"),
            "dev": item.get("dev"),
            "prefsrc": item.get("prefsrc"),
            "metric": item.get("metric"),
            "protocol": item.get("protocol"),
            "scope": item.get("scope"),
        })
    return rows


def _parse_netstat(text: str, family: str) -> list[dict[str, Any]]:
    rows = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith(("Routing tables", "Internet:", "Internet6:", "Destination")):
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        dst, gateway, flags, netif = parts[0], parts[1], parts[2], parts[3]
        if not all(re.search(r"[A-Za-z]", p) or p == "default" for p in (dst, flags, netif)):
            continue
        if not re.match(r"^[A-Za-z0-9<>=*:.\-/#]+$", flags):
            continue
        rows.append({
            "dst": dst,
            "gateway": gateway,
            "flags": flags,
            "dev": netif,
            "expire": parts[4] if len(parts) > 4 else None,
            "family": family,
        })
    return rows


def parse_freebsd_netstat(envelope: Envelope, host: HostConfig) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if "routes4" in envelope.commands:
        rows.extend(_parse_netstat(_text_command(envelope, "routes4"), "inet"))
    if "routes6" in envelope.commands:
        result = envelope.command("routes6")
        if result.rc == 0:
            rows.extend(_parse_netstat(result.stdout, "inet6"))
    if not rows and "routes4" not in envelope.commands and "routes6" not in envelope.commands:
        raise ParserError("envelope has no route commands")
    return rows


# ---------------------------------------------------------------------------
# declarative parsers and custom hooks


def _get_path(obj: Any, path: str | None) -> Any:
    if path is None or path == "" or path == ".":
        return obj
    cur = obj
    for part in path.split("."):
        if isinstance(cur, list):
            try:
                cur = cur[int(part)]
                continue
            except (ValueError, IndexError) as exc:
                raise ParserError(f"invalid list index {part!r} in path {path!r}") from exc
        if isinstance(cur, dict):
            if part not in cur:
                return None
            cur = cur[part]
        else:
            return None
    return cur


def parse_declarative(spec: dict[str, Any], envelope: Envelope,
                      host: HostConfig) -> list[dict[str, Any]]:
    kind = spec.get("type")
    command_id = spec.get("command")
    if not isinstance(command_id, str):
        raise ParserError("declarative parser needs a command id")
    if command_id not in envelope.commands:
        raise ParserError(f"envelope lacks command {command_id!r}")
    result = envelope.command(command_id)
    if result.rc != 0:
        raise ParserError(f"command {command_id!r} exited {result.rc}")
    text = result.stdout

    if kind == "regex":
        pattern = spec.get("pattern")
        if not isinstance(pattern, str):
            raise ParserError("regex parser needs pattern")
        try:
            regex = re.compile(pattern, re.MULTILINE)
        except re.error as exc:
            raise ParserError(f"bad regex: {exc}") from exc
        defaults = spec.get("defaults", {}) if isinstance(spec.get("defaults"), dict) else {}
        int_fields = set(spec.get("int_fields", []) or [])
        float_fields = set(spec.get("float_fields", []) or [])
        bool_fields = set(spec.get("bool_fields", []) or [])
        rows: list[dict[str, Any]] = []
        matches = list(regex.finditer(text))
        if not matches and pattern.startswith("^"):
            # Also try line-by-line so ^...$ works without re.M matching issues.
            matches = []
            for line in text.splitlines():
                m = re.match(pattern, line)
                if m:
                    matches.append(m)
        for match in matches:
            groups = {k: v for k, v in match.groupdict().items() if v is not None}
            if not groups:
                continue
            row: dict[str, Any] = dict(defaults)
            for key, value in groups.items():
                if key in int_fields:
                    try:
                        value = int(value)
                    except ValueError as exc:
                        raise ParserError(f"regex field {key!r}={value!r} is not int") from exc
                elif key in float_fields:
                    try:
                        value = float(value)
                    except ValueError as exc:
                        raise ParserError(f"regex field {key!r}={value!r} is not float") from exc
                elif key in bool_fields:
                    value = str(value).lower() in ("1", "true", "yes", "on", "up")
                row[key] = value
            rows.append(row)
        return rows

    if kind == "json":
        try:
            obj = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ParserError(f"command {command_id!r} returned invalid JSON: {exc}") from exc
        selected = _get_path(obj, spec.get("path"))
        if isinstance(selected, list):
            items = selected
        elif selected is None:
            raise ParserError(f"json path {spec.get('path')!r} not found")
        else:
            items = [selected]
        fields = spec.get("fields")
        constants = spec.get("constants", {}) if isinstance(spec.get("constants"), dict) else {}
        rows = []
        for item in items:
            if isinstance(fields, dict) and fields:
                row = dict(constants)
                for target, source in fields.items():
                    if not isinstance(target, str) or not isinstance(source, str):
                        raise ParserError("json fields must map strings to strings")
                    value = _get_path(item, source)
                    if value is not None:
                        row[target] = value
                rows.append(row)
            elif isinstance(item, dict):
                rows.append({**constants, **item})
            else:
                rows.append({"value": item, **constants})
        return rows

    if kind == "keyvalue":
        split_raw = spec.get("split_regex")
        try:
            split = re.compile(split_raw) if isinstance(split_raw, str) else None
        except re.error as exc:
            raise ParserError(f"bad split_regex: {exc}") from exc
        value_field = spec.get("value_field") or "value"
        defaults = spec.get("defaults", {}) if isinstance(spec.get("defaults"), dict) else {}
        rows = []
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or "=" not in line or line.startswith("#"):
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            if split is None:
                rows.append({**defaults, "key": key, value_field: value})
            else:
                match = split.match(key)
                if not match:
                    continue
                groups = {k: v for k, v in match.groupdict().items() if v is not None}
                if not groups:
                    continue
                rows.append({**defaults, **groups, value_field: value})
        return rows

    raise ParserError(f"unknown declarative parser type {kind!r}")


def resolve_custom_parser(name: str) -> Parser:
    module_name, sep, attr = name.partition(":")
    if not sep or not module_name or not attr:
        raise ParserError(f"unknown parser {name!r}")
    try:
        module = importlib.import_module(module_name)
    except Exception as exc:
        raise ParserError(f"cannot import custom parser module {module_name!r}: {exc}") from exc
    func = getattr(module, attr, None)
    if not callable(func):
        raise ParserError(f"custom parser {name!r} is not callable")
    return func


BUILTIN_PARSERS: dict[str, Parser] = {
    "hostinfo": parse_hostinfo,
    "linux_ip_json": _linux_ip_json,
    "freebsd_ifconfig": parse_freebsd_ifconfig,
    "freebsd_ifconfig_vlans": parse_freebsd_ifconfig_vlans,
    "lldp_json": parse_lldp_json,
    "lldp_keyvalue": parse_lldp_keyvalue,
    "networkctl_lldp_json": parse_networkctl_lldp_json,
    "bridge_fdb_json": parse_bridge_fdb_json,
    "bridge_vlan_json": parse_bridge_vlan_json,
    "linux_ip_neigh_json": parse_linux_ip_neigh_json,
    "freebsd_arp": parse_freebsd_arp,
    "linux_ip_route_json": parse_linux_ip_route_json,
    "freebsd_netstat": parse_freebsd_netstat,
}

DEFAULT_PARSERS: dict[str, dict[str, str]] = {
    "linux": {
        "hostinfo": "hostinfo",
        "interfaces": "linux_ip_json",
        "lldp": "lldp_json",
        "lldp_keyvalue": "lldp_keyvalue",
        "lldp_networkctl": "networkctl_lldp_json",
        "fdb": "bridge_fdb_json",
        "neighbors": "linux_ip_neigh_json",
        "routes": "linux_ip_route_json",
        "vlans": "bridge_vlan_json",
    },
    "freebsd": {
        "hostinfo": "hostinfo",
        "interfaces": "freebsd_ifconfig",
        "lldp": "lldp_json",
        "lldp_keyvalue": "lldp_keyvalue",
        "lldp_networkctl": "networkctl_lldp_json",
        "fdb": "bridge_fdb_json",
        "neighbors": "freebsd_arp",
        "routes": "freebsd_netstat",
        "vlans": "freebsd_ifconfig_vlans",
    },
}


def select_parser(capability: str, host: HostConfig) -> Parser:
    spec: Any = host.parsers.get(capability)
    if spec is None:
        name = DEFAULT_PARSERS.get(host.os, {}).get(capability)
        if name is None:
            raise ParserError(f"no default parser for {host.os}/{capability}")
        return BUILTIN_PARSERS[name]
    if isinstance(spec, dict):
        return lambda envelope, h: parse_declarative(spec, envelope, h)
    if not isinstance(spec, str):
        raise ParserError(f"invalid parser spec for {capability}")
    if spec in BUILTIN_PARSERS:
        return BUILTIN_PARSERS[spec]
    return resolve_custom_parser(spec)


def parse_capability(capability: str, envelope: Envelope, host: HostConfig) -> Any:
    parser = select_parser(capability, host)
    try:
        return parser(envelope, host)
    except ParserError:
        raise
    except Exception as exc:
        raise ParserError(f"{capability}: {exc}") from exc
