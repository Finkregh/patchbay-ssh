"""Read-only SSH subprocess transport for the forced-command script."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

from .config import HostConfig

SCHEMA_VERSION = 1


class TransportError(RuntimeError):
    """A host could not be reached, or answered with a bad envelope."""


@dataclass(frozen=True)
class CommandResult:
    id: str
    argv: tuple[str, ...]
    rc: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class Envelope:
    capability: str
    ok: bool
    commands: dict[str, CommandResult]

    def command(self, command_id: str) -> CommandResult:
        try:
            return self.commands[command_id]
        except KeyError as exc:
            raise TransportError(
                f"envelope for {self.capability!r} has no command {command_id!r}") from exc

    def stdout(self, *command_ids: str) -> str:
        return "\n".join(self.command(command_id).stdout for command_id in command_ids)


def build_ssh_argv(host: HostConfig, capability: str) -> list[str]:
    """The exact SSH command line. No shell is involved."""
    ssh = shutil.which("ssh") or "ssh"
    argv = [
        ssh,
        "-T",
        "-F", "/dev/null",
        "-o", "BatchMode=yes",
        "-o", "IdentityAgent=none",
        "-o", "ControlMaster=no",
        "-o", "ControlPath=none",
        "-o", "StrictHostKeyChecking=yes",
        "-o", f"UserKnownHostsFile={host.known_hosts}",
        "-o", "IdentitiesOnly=yes",
        "-o", "PasswordAuthentication=no",
        "-o", "KbdInteractiveAuthentication=no",
        "-o", "ForwardAgent=no",
        "-o", "ClearAllForwardings=yes",
        "-o", "RequestTTY=no",
        "-o", f"ConnectTimeout={max(1, int(host.timeout))}",
        "-i", host.key,
        "-p", str(host.port),
        f"{host.user}@{host.address}",
        capability,
    ]
    return argv


def _check_key_files(host: HostConfig) -> None:
    if not host.key:
        raise TransportError(f"{host.name}: no key configured")
    if not host.known_hosts:
        raise TransportError(f"{host.name}: no known_hosts configured (host key must be pinned)")
    key = Path(host.key)
    try:
        mode = key.stat().st_mode
    except OSError as exc:
        raise TransportError(f"{host.name}: cannot read key {key}: {exc}") from exc
    if not key.is_file():
        raise TransportError(f"{host.name}: key is not a regular file: {key}")
    if os.name == "posix" and mode & 0o077:
        raise TransportError(
            f"{host.name}: private key {key} must not be accessible by group/other")
    if not Path(host.known_hosts).is_file():
        raise TransportError(f"{host.name}: known_hosts file not found: {host.known_hosts}")


def _read_limited(path: Path, limit: int) -> bytes:
    with path.open("rb") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise TransportError(f"output exceeded {limit} bytes")
    return data


def run_ssh(
    host: HostConfig,
    capability: str,
    *,
    popen: Callable[..., Any] = subprocess.Popen,
    check_files: bool = True,
) -> Envelope:
    """Run one capability and decode the JSON envelope.

    Output is spooled to temp files and bounded after the process ends; the
    process is killed on timeout. `popen` is injectable for tests.
    """
    if check_files:
        _check_key_files(host)
    argv = build_ssh_argv(host, capability)
    if host.key is None or host.known_hosts is None:
        raise TransportError(f"{host.name}: key and known_hosts are required")
    with tempfile.TemporaryDirectory(prefix="patchbay-ssh-") as tmp:
        out_path = Path(tmp) / "stdout"
        err_path = Path(tmp) / "stderr"
        with out_path.open("wb") as out, err_path.open("wb") as err:
            proc = popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                         shell=False, close_fds=True)
            try:
                rc = proc.wait(timeout=host.timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
                raise TransportError(f"{host.name}: ssh {capability} timed out after {host.timeout}s")
        try:
            out_bytes = _read_limited(out_path, host.output_limit)
            err_bytes = _read_limited(err_path, min(host.output_limit, 65536))
        except TransportError as exc:
            raise TransportError(f"{host.name}: {capability}: {exc}") from exc
    stderr = err_bytes.decode("utf-8", "replace")
    if rc != 0 and not out_bytes.strip():
        raise TransportError(
            f"{host.name}: ssh {capability} exited {rc}: {stderr.strip()[:300]}")
    try:
        body = json.loads(out_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TransportError(
            f"{host.name}: invalid envelope from {capability}: {exc}") from exc
    return decode_envelope(body, capability)


def decode_envelope(body: Any, capability: str) -> Envelope:
    if not isinstance(body, dict):
        raise TransportError("envelope is not a JSON object")
    if body.get("schema") != SCHEMA_VERSION:
        raise TransportError(f"unsupported envelope schema {body.get('schema')!r}")
    if body.get("capability") != capability:
        raise TransportError(
            f"envelope capability {body.get('capability')!r} != requested {capability!r}")
    raw_commands = body.get("commands")
    if not isinstance(raw_commands, list):
        raise TransportError("envelope commands is not a list")
    commands: dict[str, CommandResult] = {}
    for item in raw_commands:
        if not isinstance(item, dict):
            raise TransportError("envelope command entry is not an object")
        cid = item.get("id")
        if not isinstance(cid, str) or not cid:
            raise TransportError("envelope command without id")
        if cid in commands:
            raise TransportError(f"duplicate command id {cid!r} in envelope")
        argv = item.get("argv")
        if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
            raise TransportError(f"command {cid!r} has invalid argv")
        rc = item.get("rc")
        if isinstance(rc, bool) or not isinstance(rc, int):
            raise TransportError(f"command {cid!r} has invalid rc")
        stdout = item.get("stdout", "")
        stderr = item.get("stderr", "")
        if not isinstance(stdout, str) or not isinstance(stderr, str):
            raise TransportError(f"command {cid!r} output is not a string")
        commands[cid] = CommandResult(cid, tuple(argv), rc, stdout, stderr)
    ok = body.get("ok") is True
    return Envelope(capability=capability, ok=ok, commands=commands)
