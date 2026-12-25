"""Read-only SSH transport for the forced-command script.

Uses Paramiko's SSH client by default, so a standard container image needs
no external `ssh` binary. When Paramiko cannot use the configured key (for
example an OpenSSH ML-DSA key that Paramiko does not understand), falls back
to the OpenSSH `ssh` client with the same pinned key and known_hosts file.
Host keys are accepted only from the configured known_hosts file, and only
key-based auth with the configured private key is attempted.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import paramiko  # pyright: ignore[reportMissingImports]

from .config import HostConfig

SCHEMA_VERSION = 1
STDERR_LIMIT = 65536


class TransportError(RuntimeError):
    """A host could not be reached, or answered with a bad envelope."""


class _FallbackToOpenSSH(Exception):
    """Paramiko cannot use the key; try the OpenSSH client instead."""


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


def _check_key_files(host: HostConfig) -> None:
    if not host.key:
        raise TransportError(f"{host.name}: no key configured")
    if not host.known_hosts:
        raise TransportError(
            f"{host.name}: no known_hosts configured (host key must be pinned)")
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
        raise TransportError(
            f"{host.name}: known_hosts file not found: {host.known_hosts}")


def _make_client() -> Any:
    return paramiko.SSHClient()


def _paramiko_key_fallback(exc: BaseException) -> bool:
    """Whether Paramiko failed because it cannot use the key/algorithm.

    Authentication and host-key refusals are real answers from the server;
    an OpenSSH retry would not change them. Key parsing/algorithm errors are
    where the fallback helps (for example OpenSSH ML-DSA keys).
    """
    return (isinstance(exc, paramiko.SSHException)
            and not isinstance(exc, (paramiko.AuthenticationException,
                                     paramiko.BadHostKeyException)))


def _read_channel(
    host: HostConfig,
    capability: str,
    channel: Any,
    deadline: float,
) -> tuple[bytes, bytes, int]:
    out = bytearray()
    err = bytearray()
    err_limit = min(host.output_limit, STDERR_LIMIT)

    def append(buf: bytearray, chunk: bytes, limit: int) -> None:
        buf.extend(chunk)
        if len(buf) > limit:
            raise TransportError(
                f"{host.name}: {capability}: output exceeded {limit} bytes")

    while True:
        while channel.recv_ready():
            append(out, channel.recv(32768), host.output_limit)
        while channel.recv_stderr_ready():
            append(err, channel.recv_stderr(32768), err_limit)
        if (channel.exit_status_ready() and not channel.recv_ready()
                and not channel.recv_stderr_ready()):
            break
        if time.monotonic() >= deadline:
            raise TransportError(
                f"{host.name}: ssh {capability} timed out after {host.timeout}s")
        time.sleep(0.01)

    try:
        rc = int(channel.recv_exit_status())
    except Exception as exc:
        raise TransportError(
            f"{host.name}: ssh {capability} exited without a status: {exc}") from exc
    return bytes(out), bytes(err), rc


def _openssh_argv(host: HostConfig, capability: str) -> list[str]:
    """The exact OpenSSH command line. No shell is involved."""
    ssh = shutil.which("ssh") or "ssh"
    assert host.key is not None and host.known_hosts is not None
    return [
        ssh,
        "-i", host.key,
        "-p", str(host.port),
        "-o", "BatchMode=yes",
        "-o", "IdentitiesOnly=yes",
        "-o", "IdentityAgent=none",
        "-o", "PasswordAuthentication=no",
        "-o", "KbdInteractiveAuthentication=no",
        "-o", "StrictHostKeyChecking=yes",
        "-o", f"UserKnownHostsFile={host.known_hosts}",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", f"ConnectTimeout={max(1, int(host.timeout))}",
        "-o", "ControlMaster=no",
        "-o", "ControlPath=none",
        "-o", "LogLevel=ERROR",
        f"{host.user}@{host.address}",
        capability,
    ]


def _read_limited(host: HostConfig, capability: str, path: Path, limit: int,
                  what: str) -> bytes:
    with path.open("rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise TransportError(
            f"{host.name}: {capability}: {what} exceeded {limit} bytes")
    return data


def _run_openssh(host: HostConfig, capability: str) -> Envelope:
    """Run one capability with the OpenSSH client, bounded by host.timeout."""
    argv = _openssh_argv(host, capability)
    with tempfile.TemporaryDirectory(prefix="patchbay-ssh-") as tmp:
        out_path = Path(tmp) / "stdout"
        err_path = Path(tmp) / "stderr"
        with out_path.open("wb") as out, err_path.open("wb") as err:
            try:
                proc = subprocess.Popen(
                    argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                    start_new_session=True)
            except OSError as exc:
                raise TransportError(
                    f"{host.name}: cannot start OpenSSH ssh: {exc}") from exc
            try:
                rc = proc.wait(timeout=host.timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                with suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=2)
                raise TransportError(
                    f"{host.name}: ssh {capability} timed out after {host.timeout}s") from None
        out_bytes = _read_limited(host, capability, out_path, host.output_limit,
                                  "output")
        err_bytes = _read_limited(host, capability, err_path,
                                  min(host.output_limit, STDERR_LIMIT), "stderr")
    return _decode_output(host, capability, out_bytes, err_bytes, rc)


def _run_paramiko(
    host: HostConfig,
    capability: str,
    client_factory: Callable[[], Any] | None = None,
) -> Envelope:
    deadline = time.monotonic() + host.timeout
    client = (client_factory or _make_client)()
    channel = None
    try:
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        try:
            client.load_host_keys(host.known_hosts)
        except (OSError, paramiko.SSHException) as exc:
            raise TransportError(
                f"{host.name}: cannot read known_hosts {host.known_hosts}: {exc}") from exc
        remaining = max(0.001, deadline - time.monotonic())
        try:
            client.connect(
                hostname=host.address,
                port=host.port,
                username=host.user,
                key_filename=host.key,
                password=None,
                pkey=None,
                look_for_keys=False,
                allow_agent=False,
                timeout=remaining,
                banner_timeout=remaining,
                auth_timeout=remaining,
            )
        except (paramiko.SSHException, OSError) as exc:
            if _paramiko_key_fallback(exc):
                raise _FallbackToOpenSSH(str(exc)) from exc
            raise TransportError(
                f"{host.name}: ssh {capability} failed: {exc}") from exc

        transport = client.get_transport()
        if transport is None:
            raise TransportError(f"{host.name}: ssh {capability} has no transport")
        remaining = max(0.001, deadline - time.monotonic())
        try:
            channel = transport.open_session(timeout=remaining)
            channel.settimeout(remaining)
            channel.exec_command(capability, timeout=remaining)
            out_bytes, err_bytes, rc = _read_channel(
                host, capability, channel, deadline)
        except TransportError:
            raise
        except (paramiko.SSHException, OSError) as exc:
            raise TransportError(
                f"{host.name}: ssh {capability} failed: {exc}") from exc
    finally:
        if channel is not None:
            with suppress(Exception):
                channel.close()
        with suppress(Exception):
            client.close()

    return _decode_output(host, capability, out_bytes, err_bytes, rc)


def _decode_output(
    host: HostConfig,
    capability: str,
    out_bytes: bytes,
    err_bytes: bytes,
    rc: int,
) -> Envelope:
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


def run_ssh(
    host: HostConfig,
    capability: str,
    *,
    client_factory: Callable[[], Any] | None = None,
    check_files: bool = True,
    openssh_runner: Callable[[HostConfig, str], Envelope] | None = None,
) -> Envelope:
    """Run one capability over SSH and decode the JSON envelope.

    Uses Paramiko first. If Paramiko cannot use the configured key (for
    example an OpenSSH ML-DSA key), falls back to the OpenSSH client when
    available (or to ``openssh_runner``, injectable for tests). Output is
    bounded while it is read; the connection and command share one wall-clock
    deadline of ``host.timeout`` seconds.
    """
    if check_files:
        _check_key_files(host)
    if host.key is None or host.known_hosts is None:
        raise TransportError(f"{host.name}: key and known_hosts are required")
    try:
        return _run_paramiko(host, capability, client_factory)
    except _FallbackToOpenSSH as exc:
        if openssh_runner is None and shutil.which("ssh") is None:
            raise TransportError(
                f"{host.name}: ssh {capability} failed: {exc.__cause__} "
                "(and no ssh binary is available for fallback)") from exc
        try:
            if openssh_runner is not None:
                return openssh_runner(host, capability)
            return _run_openssh(host, capability)
        except TransportError as ssh_exc:
            raise TransportError(
                f"{host.name}: ssh {capability} failed (openssh fallback): "
                f"{ssh_exc}") from ssh_exc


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
