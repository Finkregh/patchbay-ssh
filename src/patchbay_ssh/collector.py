"""patchbay Collector plugin: read-only SSH host ingestion."""

from __future__ import annotations

import ipaddress
import sqlite3
from typing import Any, Callable

from patchbay.plugin_settings import Text  # pyright: ignore[reportMissingImports]

from .config import HostConfig, SSHConfig, load_config
from .parsers import ParserError, interface_allowed, parse_capability
from .transport import Envelope, TransportError, run_ssh

SOURCE = "ssh"
LLDP_SOURCE = "lldp"
DEFAULT_CONFIG_PATH = "/data/ssh-hosts.toml"

def _settings_config_path(settings: Any) -> str | None:
    getter = getattr(settings, "values_for", None)
    if not callable(getter):
        return None
    try:
        values: Any = getter(SOURCE) or {}
    except Exception:
        return None
    configured = values.get("config_path") if hasattr(values, "get") else None
    if isinstance(configured, str) and configured.strip():
        return configured.strip()
    return None


def _looks_like_ip(value: str | None) -> bool:
    if not value:
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


class SSHCollector:
    """Read-only SSH collector with fetch-then-write semantics.

    `fetch` and `config_loader` are injectable for tests; production uses
    Paramiko SSH (`transport.run_ssh`) and the TOML file configured by the
    plugin's `config_path` setting.
    """

    name = SOURCE
    kind = "monitoring"
    title = "SSH hosts"
    contract_version = 4
    settings_fields = (
        Text(
            "config_path",
            "Hosts config file",
            default=DEFAULT_CONFIG_PATH,
            example=DEFAULT_CONFIG_PATH,
            help="TOML file with [[hosts]] entries; key and known_hosts paths "
                 "are read on the patchbay host.",
        ),
    )

    def __init__(
        self,
        *,
        fetch: Callable[[HostConfig, str], Envelope] | None = None,
        config_loader: Callable[[], SSHConfig] | None = None,
    ) -> None:
        self._fetch = fetch or run_ssh
        self._config_loader = config_loader or (
            lambda: load_config(DEFAULT_CONFIG_PATH))

    def configured(self, settings: Any) -> bool:
        return bool(_settings_config_path(settings))

    def _load_config(self, settings: Any) -> SSHConfig:
        chosen = _settings_config_path(settings)
        if chosen:
            return load_config(chosen)
        return self._config_loader()

    def collect(self, settings: Any, conn: sqlite3.Connection) -> str:
        from patchbay import db  # pyright: ignore[reportMissingImports]

        config = self._load_config(settings)
        fetched: list[tuple[HostConfig, dict[str, Any], list[str]]] = []
        failures: list[str] = []

        # Phase 1: fetch every host/capability and parse into memory. No DB
        # writes happen here, so the write lock is not held during SSH.
        for host in config.hosts:
            envelopes: dict[str, Envelope] = {}
            try:
                for capability in host.capabilities:
                    envelope = self._fetch(host, capability)
                    if not envelope.ok:
                        raise TransportError(
                            f"capability {capability!r} reported failure")
                    envelopes[capability] = envelope
            except Exception as exc:
                failures.append(f"{host.name}: {exc}")
                continue
            parsed: dict[str, Any] = {}
            parse_errors: list[str] = []
            for capability, envelope in envelopes.items():
                try:
                    parsed[capability] = parse_capability(capability, envelope, host)
                except ParserError as exc:
                    parse_errors.append(f"{host.name}: {capability}: {exc}")
            fetched.append((host, parsed, parse_errors))

        if not fetched:
            raise RuntimeError("ssh: all hosts failed: " + "; ".join(failures))

        # Phase 2: writes only.
        counts = {
            "hosts": 0, "interfaces": 0, "links": 0, "fdb": 0,
            "sightings": 0, "vlans": 0,
        }
        notes: list[str] = []
        for host, parsed, parse_errors in fetched:
            notes.extend(parse_errors)
            self._write_host(db, conn, host, parsed, counts)

        summary = (
            f"{counts['hosts']} hosts, {counts['interfaces']} interfaces, "
            f"{counts['links']} lldp links, {counts['fdb']} fdb, "
            f"{counts['sightings']} arp, {counts['vlans']} vlans"
        )
        if failures:
            notes.append("failed: " + "; ".join(failures))
        if notes:
            summary += " (" + "; ".join(notes) + ")"
        return summary

    # ------------------------------------------------------------------

    def _write_host(
        self,
        db: Any,
        conn: sqlite3.Connection,
        host: HostConfig,
        parsed: dict[str, Any],
        counts: dict[str, int],
    ) -> bool:
        raw_hostinfo = parsed.get("hostinfo")
        hostinfo: dict[str, Any] = raw_hostinfo if isinstance(raw_hostinfo, dict) else {}
        raw_interfaces = parsed.get("interfaces")
        interfaces_listed = isinstance(raw_interfaces, list)
        interfaces = raw_interfaces if isinstance(raw_interfaces, list) else []

        lldp: list[dict[str, Any]] | None = None
        for cap in ("lldp", "lldp_keyvalue", "lldp_networkctl"):
            if cap in parsed:
                value = parsed[cap]
                if isinstance(value, list):
                    lldp = (lldp or []) + value
        fdb = parsed.get("fdb") if isinstance(parsed.get("fdb"), list) else None
        neighbors = parsed.get("neighbors") if isinstance(parsed.get("neighbors"), list) else None
        vlans = parsed.get("vlans") if isinstance(parsed.get("vlans"), list) else None
        if vlans is not None and not all(isinstance(v, dict) for v in vlans):
            vlans = None

        mgmt_ip = host.mgmt_ip
        if not mgmt_ip:
            observed = [rec.get("ip") for rec in interfaces if isinstance(rec, dict)]
            mgmt_ip = next((ip for ip in observed if _looks_like_ip(ip)), None)
            if mgmt_ip is None and _looks_like_ip(host.address):
                mgmt_ip = host.address

        os_name = hostinfo.get("os") if hostinfo.get("os") in ("linux", "freebsd") else host.os
        fields: dict[str, Any] = {
            "role": host.role,
            "os": os_name,
            "status": "up",
        }
        if mgmt_ip:
            fields["mgmt_ip"] = mgmt_ip
        device_id = db.upsert_device(
            conn, name=host.name, source=SOURCE, **fields)
        counts["hosts"] += 1

        kept_interfaces: set[str] = set()
        for rec in interfaces:
            if not isinstance(rec, dict) or not isinstance(rec.get("name"), str):
                continue
            if not interface_allowed(rec["name"], host):
                continue
            iface_fields = {
                "ifindex": rec.get("ifindex"),
                "admin_status": rec.get("admin_status"),
                "oper_status": rec.get("oper_status"),
                "speed_bps": rec.get("speed_bps"),
                "mac": rec.get("mac"),
                "description": rec.get("description"),
                "ip": rec.get("ip"),
                "ip6": rec.get("ip6"),
            }
            iface_fields = {k: v for k, v in iface_fields.items() if v is not None}
            db.upsert_interface(
                conn, device_id=device_id, name=rec["name"],
                source=SOURCE, **iface_fields)
            kept_interfaces.add(rec["name"])
            counts["interfaces"] += 1

        # Remove interfaces this host no longer reports (or that the filter
        # now excludes). Only when the latest interfaces read produced a list;
        # failed/missing reads keep the previous rows.
        if interfaces_listed:
            if kept_interfaces:
                marks = ",".join("?" * len(kept_interfaces))
                stale = conn.execute(
                    "SELECT id, name FROM interfaces WHERE device_id = ? "
                    f"AND librenms_seen IS NULL AND name NOT IN ({marks})",
                    (device_id, *sorted(kept_interfaces))).fetchall()
            else:
                stale = conn.execute(
                    "SELECT id, name FROM interfaces WHERE device_id = ? "
                    "AND librenms_seen IS NULL", (device_id,)).fetchall()
            for iid, name in stale:
                conn.execute("DELETE FROM interfaces WHERE id = ?", (iid,))
                conn.execute(
                    "DELETE FROM links WHERE source = ? AND "
                    "((a_device = ? AND a_interface = ?) OR "
                    " (b_device = ? AND b_interface = ?))",
                    (LLDP_SOURCE, host.name, name, host.name, name))

        # Precompute remote port resolutions with reads before writing links.
        local_names = {
            rec["name"] for rec in interfaces
            if isinstance(rec, dict) and isinstance(rec.get("name"), str)
        }
        resolved_links: list[tuple[str, str, str]] = []
        if lldp is not None:
            for rec in lldp:
                if not isinstance(rec, dict):
                    continue
                local = rec.get("local_interface")
                if not isinstance(local, str) or not interface_allowed(local, host):
                    continue
                remote_system = rec.get("remote_system")
                if not isinstance(remote_system, str) or not remote_system.strip():
                    continue
                if remote_system.strip().lower() == host.name.strip().lower():
                    continue
                raw_port = str(rec.get("remote_port") or "?")
                port = self._resolve_remote_port(
                    conn, host, remote_system, raw_port, rec)
                resolved_links.append((local, remote_system.strip(), port))

        # Write links, pruning this host's stale LLDP links only when the
        # LLDP capability parsed successfully and returned rows.
        if lldp is not None:
            if resolved_links:
                self._prune_links(conn, host.name, local_names, resolved_links)
            for local, remote_system, port in resolved_links:
                db.upsert_link(
                    conn, a_device=host.name, a_interface=local,
                    b_device=remote_system, b_interface=port,
                    source=LLDP_SOURCE)
                counts["links"] += 1

        # FDB: replace this host's source-scoped rows, guarded on non-empty.
        if fdb:
            conn.execute(
                "DELETE FROM fdb WHERE source = ? AND device = ?", (SOURCE, host.name))
            now = db.now()
            rows = []
            for rec in fdb:
                if not isinstance(rec, dict):
                    continue
                mac = rec.get("mac")
                iface = rec.get("interface")
                if not isinstance(mac, str) or not isinstance(iface, str):
                    continue
                try:
                    vlan = int(rec.get("vlan") or 0)
                except (TypeError, ValueError):
                    vlan = 0
                rows.append((host.name, iface, mac.lower(), SOURCE, vlan))
                counts["fdb"] += 1
            if rows:
                conn.executemany(
                    "INSERT INTO fdb (device, interface, mac, source, vlan, seen_at) "
                    "VALUES (?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(device, interface, mac, source, vlan) DO UPDATE SET "
                    "seen_at=excluded.seen_at, aged=0",
                    [(*row, now) for row in rows])

        # ARP/ND sightings. Never a hostname: ARP names are reverse DNS.
        if neighbors is not None:
            sightings = []
            for rec in neighbors:
                if not isinstance(rec, dict):
                    continue
                mac = rec.get("mac")
                ip = rec.get("ip")
                if not isinstance(mac, str) or not isinstance(ip, str):
                    continue
                mac = mac.lower()
                db.upsert_endpoint(conn, mac=mac, source=SOURCE, ip=ip)
                sightings.append((mac, ip))
            if sightings:
                counts["sightings"] += db.save_sightings(
                    conn, source=SOURCE, kind="arp", rows=sightings)

        # VLANs / bridge port membership.
        if vlans is not None:
            conn.execute(
                "DELETE FROM port_vlans WHERE source = ? AND device = ?",
                (SOURCE, host.name))
            conn.execute(
                "DELETE FROM device_vlans WHERE source = ? AND device = ?",
                (SOURCE, host.name))
            seen_vids: set[int] = set()
            for rec in vlans:
                if not isinstance(rec, dict):
                    continue
                iface = rec.get("interface")
                raw_vid = rec.get("vid")
                if not isinstance(raw_vid, (str, int)):
                    continue
                try:
                    vid = int(raw_vid)
                except (TypeError, ValueError):
                    continue
                if not isinstance(iface, str) or not interface_allowed(iface, host):
                    continue
                seen_vids.add(vid)
                tagged = 1 if rec.get("tagged") else 0
                conn.execute(
                    "INSERT INTO port_vlans (device, interface, vid, tagged, source) "
                    "VALUES (?, ?, ?, ?, ?) ON CONFLICT(device, interface, vid) DO NOTHING",
                    (host.name, iface, vid, tagged, SOURCE))
                counts["vlans"] += 1
            if seen_vids:
                conn.executemany(
                    "INSERT INTO device_vlans (device, vid, source) VALUES (?, ?, ?) "
                    "ON CONFLICT(device, vid) DO NOTHING",
                    [(host.name, vid, SOURCE) for vid in sorted(seen_vids)])
            for vid in sorted(seen_vids):
                conn.execute(
                    "INSERT INTO vlans (vid, name, source, last_seen) VALUES (?, ?, ?, ?) "
                    "ON CONFLICT(vid) DO UPDATE SET last_seen=excluded.last_seen, "
                    "name=COALESCE(vlans.name, excluded.name)",
                    (vid, None, SOURCE, db.now()))
            if seen_vids:
                placeholders = ",".join("?" * len(seen_vids))
                conn.execute(
                    f"DELETE FROM vlans WHERE source = ? AND vid NOT IN ({placeholders}) "
                    "AND vid NOT IN (SELECT vid FROM device_vlans) "
                    "AND vid NOT IN (SELECT vid FROM port_vlans) "
                    "AND vid NOT IN (SELECT vid FROM vnic_vlans)",
                    (SOURCE, *sorted(seen_vids)))

        return True

    def _resolve_remote_port(
        self,
        conn: sqlite3.Connection,
        host: HostConfig,
        remote_system: str,
        raw_port: str,
        rec: dict[str, Any],
    ) -> str:
        # 1. Explicit operator alias; support "system/port" and bare "port".
        aliases = {k.lower(): v for k, v in host.port_aliases.items()}
        for key in (f"{remote_system}/{raw_port}".lower(), raw_port.lower()):
            if key in aliases:
                return aliases[key]
        # 2. Match the LLDP port/chassis MAC to an interface another source
        #    already created (e.g. Omada's eth0.N names for an AP).
        mac = rec.get("remote_port_mac")
        if isinstance(mac, str) and mac:
            rows = conn.execute(
                "SELECT d.name, i.name FROM interfaces i "
                "JOIN devices d ON d.id = i.device_id "
                "WHERE lower(i.mac) = ? ORDER BY d.name, i.name",
                (mac.lower(),)).fetchall()
            matching = [str(iface_name) for device_name, iface_name in rows
                        if str(device_name).lower() == remote_system.lower()]
            candidates = matching or [str(iface_name) for _, iface_name in rows]
            if len(candidates) == 1:
                return candidates[0]
            if len(candidates) > 1:
                by_name = {name.lower(): name for name in candidates}
                for reported in self._reported_port_names(raw_port, rec):
                    normalized = self._normalize_port_name(reported)
                    if normalized in by_name:
                        return by_name[normalized]
                # A shared MAC (common on Linux bridges and OpenWrt VLAN
                # interfaces) says nothing about which port LLDP meant. Keep
                # the reported name instead of guessing alphabetically.
                return raw_port
        return raw_port

    @staticmethod
    def _reported_port_names(raw_port: str, rec: dict[str, Any]) -> list[str]:
        names: list[str] = []
        for value in (
            rec.get("remote_port_ifname"),
            raw_port,
            rec.get("remote_port_descr"),
            rec.get("remote_port_id"),
        ):
            if isinstance(value, str) and value.strip() and value.strip() not in names:
                names.append(value.strip())
        return names

    @staticmethod
    def _normalize_port_name(value: str) -> str:
        # LLDP descriptions often carry a parenthetical role such as
        # "ETH0(PoE IN)"; compare only the interface name before it.
        base = value.split("(", 1)[0].split("[", 1)[0]
        return base.strip().lower()

    def _prune_links(
        self,
        conn: sqlite3.Connection,
        host_name: str,
        local_names: set[str],
        current: list[tuple[str, str, str]],
    ) -> None:
        keep: set[tuple[str, str, str, str]] = set()
        for local, remote_system, port in current:
            a, b = sorted([(host_name, local), (remote_system, port)])
            keep.add((a[0], a[1], b[0], b[1]))
        rows = conn.execute(
            "SELECT a_device, a_interface, b_device, b_interface FROM links "
            "WHERE source = ? AND (a_device = ? OR b_device = ?)",
            (LLDP_SOURCE, host_name, host_name)).fetchall()
        for a_dev, a_if, b_dev, b_if in rows:
            key = (a_dev, a_if, b_dev, b_if)
            if key in keep:
                continue
            ends_host = (
                (a_dev == host_name and (not local_names or a_if in local_names)) or
                (b_dev == host_name and (not local_names or b_if in local_names))
            )
            if ends_host:
                conn.execute(
                    "DELETE FROM links WHERE a_device=? AND a_interface=? "
                    "AND b_device=? AND b_interface=? AND source=?",
                    (a_dev, a_if, b_dev, b_if, LLDP_SOURCE))


collector = SSHCollector()
