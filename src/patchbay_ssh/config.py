"""Loading and validation for the ssh-hosts TOML configuration."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CONFIG_ENV = "PATCHBAY_SSH_CONFIG"
DEFAULT_CAPABILITIES = {
    "linux": ("hostinfo", "interfaces", "lldp", "fdb", "neighbors", "routes", "vlans"),
    "freebsd": ("hostinfo", "interfaces", "lldp", "neighbors", "routes", "vlans"),
}
ALLOWED_CAPABILITIES = (
    "hostinfo",
    "interfaces",
    "lldp",
    "lldp_keyvalue",
    "lldp_networkctl",
    "fdb",
    "neighbors",
    "routes",
    "vlans",
)
_HASH_LIKE = object()


class ConfigError(ValueError):
    """The ssh-hosts configuration is missing, malformed, or unsafe."""


@dataclass(frozen=True)
class HostConfig:
    name: str
    address: str
    user: str
    port: int = 22
    key: str | None = None
    known_hosts: str | None = None
    os: str = "linux"
    role: str = "host"
    capabilities: tuple[str, ...] = ()
    parsers: dict[str, Any] = field(default_factory=dict)
    timeout: float = 20.0
    output_limit: int = 2_000_000
    mgmt_ip: str | None = None
    interface_include: tuple[str, ...] = ()
    interface_exclude: tuple[str, ...] = ()
    port_aliases: dict[str, str] = field(default_factory=dict)
    expected_wrapper_sha256: str | None = None

    @property
    def target(self) -> str:
        return f"{self.user}@{self.address}"


@dataclass(frozen=True)
class SSHConfig:
    hosts: tuple[HostConfig, ...]

    def by_name(self) -> dict[str, HostConfig]:
        return {h.name: h for h in self.hosts}


def config_path() -> Path | None:
    raw = os.environ.get(CONFIG_ENV, "").strip()
    return Path(raw) if raw else None


def load_config(path: str | os.PathLike[str] | None = None) -> SSHConfig:
    """Read and validate the TOML file. Raises ConfigError on any problem."""
    chosen = Path(path) if path is not None else config_path()
    if chosen is None:
        raise ConfigError(f"{CONFIG_ENV} is not set")
    try:
        data = tomllib.loads(chosen.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ConfigError(f"config file not found: {chosen}") from exc
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"cannot read config {chosen}: {exc}") from exc
    return parse_config(data)


def parse_config(data: dict[str, Any]) -> SSHConfig:
    if not isinstance(data, dict):
        raise ConfigError("config must be a TOML table")
    unknown_top = set(data) - {"hosts"}
    if unknown_top:
        raise ConfigError(f"unknown top-level keys: {', '.join(sorted(unknown_top))}")
    raw_hosts = data.get("hosts")
    if not isinstance(raw_hosts, list) or not raw_hosts:
        raise ConfigError("config needs at least one [[hosts]] entry")
    hosts: list[HostConfig] = []
    seen: set[str] = set()
    for index, raw in enumerate(raw_hosts):
        host = _parse_host(raw, index)
        if host.name in seen:
            raise ConfigError(f"duplicate host name {host.name!r}")
        seen.add(host.name)
        hosts.append(host)
    return SSHConfig(tuple(hosts))


def _parse_host(raw: Any, index: int) -> HostConfig:
    where = f"hosts[{index}]"
    if not isinstance(raw, dict):
        raise ConfigError(f"{where} must be a table")
    allowed = {
        "name", "address", "user", "port", "key", "known_hosts", "os", "role",
        "capabilities", "parsers", "timeout", "output_limit", "mgmt_ip",
        "interface_include", "interface_exclude", "port_aliases",
        "expected_wrapper_sha256",
    }
    unknown = set(raw) - allowed
    if unknown:
        raise ConfigError(f"{where}: unknown keys: {', '.join(sorted(unknown))}")

    def text(key: str, default: str | None = None, *, required: bool = False) -> str | None:
        value = raw.get(key, default)
        if value is None:
            if required:
                raise ConfigError(f"{where}: missing {key!r}")
            return None
        if not isinstance(value, str) or not value.strip():
            raise ConfigError(f"{where}: {key!r} must be a non-empty string")
        return value.strip()

    name = text("name", required=True)
    address = text("address", required=True)
    user = text("user", required=True)
    assert name and address and user

    os_name = (text("os", "linux") or "linux").lower()
    if os_name not in DEFAULT_CAPABILITIES:
        raise ConfigError(f"{where}: os must be linux or freebsd, got {os_name!r}")

    port = raw.get("port", 22)
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ConfigError(f"{where}: port must be an integer 1..65535")

    caps_raw = raw.get("capabilities")
    if caps_raw is None:
        capabilities = DEFAULT_CAPABILITIES[os_name]
    else:
        if not isinstance(caps_raw, list) or not all(isinstance(c, str) for c in caps_raw):
            raise ConfigError(f"{where}: capabilities must be a list of strings")
        bad = [c for c in caps_raw if c not in ALLOWED_CAPABILITIES]
        if bad:
            raise ConfigError(f"{where}: unknown capabilities: {', '.join(bad)}")
        if len(set(caps_raw)) != len(caps_raw):
            raise ConfigError(f"{where}: duplicate capabilities")
        capabilities = tuple(caps_raw)

    parsers = raw.get("parsers", {})
    if not isinstance(parsers, dict):
        raise ConfigError(f"{where}: parsers must be a table")
    for cap, spec in parsers.items():
        if cap not in ALLOWED_CAPABILITIES:
            raise ConfigError(f"{where}: parser configured for unknown capability {cap!r}")
        if isinstance(spec, str):
            if not spec.strip():
                raise ConfigError(f"{where}: parser for {cap!r} is empty")
        elif isinstance(spec, dict):
            kind = spec.get("type")
            if kind not in ("regex", "json", "keyvalue"):
                raise ConfigError(
                    f"{where}: parser table for {cap!r} needs type regex/json/keyvalue")
            if not isinstance(spec.get("command"), str) or not spec["command"].strip():
                raise ConfigError(f"{where}: parser for {cap!r} needs a 'command' id")
            if kind == "regex" and not isinstance(spec.get("pattern"), str):
                raise ConfigError(f"{where}: regex parser for {cap!r} needs 'pattern'")
        else:
            raise ConfigError(f"{where}: parser for {cap!r} must be a name or table")

    timeout = raw.get("timeout", 20.0)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 300:
        raise ConfigError(f"{where}: timeout must be a number in (0, 300]")

    output_limit = raw.get("output_limit", 2_000_000)
    if isinstance(output_limit, bool) or not isinstance(output_limit, int) or output_limit < 1024:
        raise ConfigError(f"{where}: output_limit must be an integer >= 1024")

    def string_map(key: str) -> dict[str, str]:
        value = raw.get(key, {})
        if not isinstance(value, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in value.items()):
            raise ConfigError(f"{where}: {key} must be a table of strings")
        return dict(value)

    def string_tuple(key: str) -> tuple[str, ...]:
        value = raw.get(key, [])
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise ConfigError(f"{where}: {key} must be a list of strings")
        return tuple(value)

    digest = text("expected_wrapper_sha256")
    if digest is not None:
        digest = digest.lower()
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ConfigError(f"{where}: expected_wrapper_sha256 must be 64 hex chars")

    return HostConfig(
        name=name,
        address=address,
        user=user,
        port=port,
        key=text("key"),
        known_hosts=text("known_hosts"),
        os=os_name,
        role=text("role", "host") or "host",
        capabilities=capabilities,
        parsers=dict(parsers),
        timeout=float(timeout),
        output_limit=output_limit,
        mgmt_ip=text("mgmt_ip"),
        interface_include=string_tuple("interface_include"),
        interface_exclude=string_tuple("interface_exclude"),
        port_aliases=string_map("port_aliases"),
        expected_wrapper_sha256=digest,
    )
