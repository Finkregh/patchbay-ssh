from __future__ import annotations

import json
from pathlib import Path

import paramiko
import pytest

from patchbay_ssh.config import HostConfig
from patchbay_ssh.transport import TransportError, decode_envelope, run_ssh


def _host(tmp_path: Path, **overrides) -> HostConfig:
    key = tmp_path / "id_ed25519"
    key.write_text("not-a-real-key\n", encoding="utf-8")
    key.chmod(0o600)
    known = tmp_path / "known_hosts"
    known.write_text("host ssh-ed25519 AAAA\n", encoding="utf-8")
    values = dict(
        name="node-a", address="192.0.2.10", user="patchbay", port=2222,
        key=str(key), known_hosts=str(known), timeout=7.5, output_limit=4096,
    )
    values.update(overrides)
    return HostConfig(**values)


def _envelope(capability: str, *, ok: bool = True) -> bytes:
    return json.dumps({
        "schema": 1, "capability": capability, "ok": ok,
        "commands": [{"id": "ip_link", "argv": ["ip", "-j", "-d", "link", "show"],
                      "rc": 0, "stdout": "[]", "stderr": ""}],
    }).encode()


class FakeChannel:
    def __init__(self, data: bytes = b"", stderr: bytes = b"", rc: int = 0,
                 *, hang: bool = False):
        self._out = data
        self._err = stderr
        self.rc = rc
        self.hang = hang
        self.command = None
        self.closed = False

    def settimeout(self, timeout):
        self.timeout = timeout

    def exec_command(self, command, timeout=None):
        self.command = command

    def recv_ready(self):
        return bool(self._out) and not self.hang

    def recv_stderr_ready(self):
        return bool(self._err) and not self.hang

    def recv(self, size):
        chunk, self._out = self._out[:size], self._out[size:]
        return chunk

    def recv_stderr(self, size):
        chunk, self._err = self._err[:size], self._err[size:]
        return chunk

    def exit_status_ready(self):
        return not self.hang

    def recv_exit_status(self):
        return self.rc

    def close(self):
        self.closed = True


class FakeTransport:
    def __init__(self, channel):
        self.channel = channel

    def open_session(self, timeout=None):
        self.timeout = timeout
        return self.channel


class FakeClient:
    def __init__(self, channel=None, *, connect_exc=None, load_exc=None):
        self.channel = channel if channel is not None else FakeChannel()
        self.connect_exc = connect_exc
        self.load_exc = load_exc
        self.policy = None
        self.known_hosts = None
        self.connect_kwargs = None
        self.closed = False

    def set_missing_host_key_policy(self, policy):
        self.policy = policy

    def load_host_keys(self, path):
        if self.load_exc:
            raise self.load_exc
        self.known_hosts = path

    def connect(self, **kwargs):
        self.connect_kwargs = kwargs
        if self.connect_exc:
            raise self.connect_exc

    def get_transport(self):
        return FakeTransport(self.channel)

    def close(self):
        self.closed = True


def test_run_ssh_uses_pinned_key_and_decodes_envelope(tmp_path: Path):
    host = _host(tmp_path)
    channel = FakeChannel(_envelope("interfaces"))
    client = FakeClient(channel)
    env = run_ssh(host, "interfaces", client_factory=lambda: client)
    assert env.ok and env.capability == "interfaces"
    assert env.command("ip_link").stdout == "[]"
    assert isinstance(client.policy, paramiko.RejectPolicy)
    assert client.known_hosts == host.known_hosts
    assert client.connect_kwargs["hostname"] == host.address
    assert client.connect_kwargs["port"] == host.port
    assert client.connect_kwargs["username"] == host.user
    assert client.connect_kwargs["key_filename"] == host.key
    assert client.connect_kwargs["password"] is None
    assert client.connect_kwargs["pkey"] is None
    assert client.connect_kwargs["look_for_keys"] is False
    assert client.connect_kwargs["allow_agent"] is False
    assert 0 < client.connect_kwargs["timeout"] <= 7.5
    assert channel.command == "interfaces"
    assert channel.closed and client.closed


def test_run_ssh_connect_failure_is_transport_error(tmp_path: Path):
    host = _host(tmp_path)
    client = FakeClient(connect_exc=paramiko.AuthenticationException("no"))
    with pytest.raises(TransportError, match="failed"):
        run_ssh(host, "interfaces", client_factory=lambda: client,
                openssh_runner=lambda *_: pytest.fail("must not fall back on auth refusal"))
    assert client.closed


def test_run_ssh_falls_back_to_openssh_for_unsupported_key(tmp_path: Path):
    host = _host(tmp_path)
    client = FakeClient(connect_exc=paramiko.SSHException("Invalid key"))
    calls = []

    def fallback(h, capability):
        calls.append((h, capability))
        return decode_envelope(json.loads(_envelope(capability)), capability)

    env = run_ssh(host, "interfaces", client_factory=lambda: client,
                  openssh_runner=fallback)
    assert calls == [(host, "interfaces")]
    assert env.ok and env.capability == "interfaces"
    assert client.closed


def test_open_ssh_fallback_argv_pins_key_and_known_hosts(tmp_path: Path):
    from patchbay_ssh.transport import _openssh_argv

    host = _host(tmp_path)
    argv = _openssh_argv(host, "interfaces")
    assert host.key in argv and f"UserKnownHostsFile={host.known_hosts}" in argv
    assert "BatchMode=yes" in argv
    assert "StrictHostKeyChecking=yes" in argv
    assert f"{host.user}@{host.address}" in argv
    assert argv[-1] == "interfaces"


def test_run_ssh_rejects_bad_envelope(tmp_path: Path):
    host = _host(tmp_path)
    client = FakeClient(FakeChannel(b"not json"))
    with pytest.raises(TransportError, match="invalid envelope"):
        run_ssh(host, "interfaces", client_factory=lambda: client)
    wrong = json.dumps({"schema": 1, "capability": "lldp", "ok": True, "commands": []}).encode()
    with pytest.raises(TransportError, match="capability"):
        run_ssh(host, "interfaces", client_factory=lambda: FakeClient(FakeChannel(wrong)))
    schema = json.dumps({"schema": 2, "capability": "interfaces", "ok": True,
                         "commands": []}).encode()
    with pytest.raises(TransportError, match="schema"):
        run_ssh(host, "interfaces", client_factory=lambda: FakeClient(FakeChannel(schema)))


def test_run_ssh_nonzero_empty_stdout_and_stderr(tmp_path: Path):
    host = _host(tmp_path)
    channel = FakeChannel(b"", stderr=b"Permission denied", rc=255)
    with pytest.raises(TransportError, match="exited 255"):
        run_ssh(host, "interfaces", client_factory=lambda: FakeClient(channel))


def test_run_ssh_timeout_closes_channel_and_client(tmp_path: Path):
    host = _host(tmp_path, timeout=0.05)
    channel = FakeChannel(hang=True)
    client = FakeClient(channel)
    with pytest.raises(TransportError, match="timed out"):
        run_ssh(host, "interfaces", client_factory=lambda: client)
    assert channel.closed is True
    assert client.closed is True


def test_run_ssh_output_cap(tmp_path: Path):
    host = _host(tmp_path, output_limit=1024)
    channel = FakeChannel(b"x" * 2000)
    with pytest.raises(TransportError, match="exceeded 1024 bytes"):
        run_ssh(host, "interfaces", client_factory=lambda: FakeClient(channel))


def test_key_and_known_hosts_checks(tmp_path: Path):
    host = _host(tmp_path)
    key = Path(host.key)
    key.chmod(0o644)
    with pytest.raises(TransportError, match="group/other"):
        run_ssh(host, "interfaces", client_factory=lambda: FakeClient())
    key.chmod(0o600)
    Path(host.known_hosts).unlink()
    with pytest.raises(TransportError, match="known_hosts"):
        run_ssh(host, "interfaces", client_factory=lambda: FakeClient())


def test_decode_envelope_validation():
    good = {"schema": 1, "capability": "routes", "ok": False,
            "commands": [{"id": "ip_route", "argv": ["ip"], "rc": 2,
                          "stdout": "", "stderr": "nope"}]}
    env = decode_envelope(good, "routes")
    assert env.ok is False
    assert env.command("ip_route").rc == 2
    for broken in (
        [], {"schema": 1}, {"schema": 1, "capability": "x", "commands": {}},
        {"schema": 1, "capability": "x", "commands": [{"id": "a", "argv": "ip", "rc": 0}]},
        {"schema": 1, "capability": "x",
         "commands": [{"id": "a", "argv": ["ip"], "rc": True}]},
        {"schema": 1, "capability": "x",
         "commands": [{"id": "a", "argv": ["ip"], "rc": 0, "stdout": 1}]},
    ):
        with pytest.raises(TransportError):
            decode_envelope(broken, "x")
