from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from patchbay_ssh.config import HostConfig
from patchbay_ssh.transport import (
    TransportError, build_ssh_argv, decode_envelope, run_ssh,
)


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


class FakePopen:
    instances: list["FakePopen"] = []

    def __init__(self, data: bytes = b"", rc: int = 0, timeout: bool = False):
        self.data, self.rc, self.timeout = data, rc, timeout
        self.killed = False
        self.argv = None

    def install(self, calls: list):
        fake = self

        def popen(argv, stdin=None, stdout=None, stderr=None, shell=None, close_fds=None):
            calls.append((argv, stdin, shell, close_fds))
            fake.argv = argv
            stdout.write(fake.data)
            return fake
        return popen

    def wait(self, timeout=None):
        if self.timeout:
            raise subprocess.TimeoutExpired("ssh", timeout)
        return self.rc

    def kill(self):
        self.killed = True


def test_build_ssh_argv_exact_flags(tmp_path: Path):
    host = _host(tmp_path)
    argv = build_ssh_argv(host, "lldp")
    assert argv[0].endswith("ssh") or argv[0] == "ssh"
    assert "-T" in argv
    assert argv[-2:] == ["patchbay@192.0.2.10", "lldp"]
    pairs = [(argv[i], argv[i + 1]) for i in range(len(argv) - 2)
             if argv[i] in ("-o", "-i", "-p")]
    opts = {v for k, v in pairs if k == "-o"}
    for required in (
        "BatchMode=yes", "StrictHostKeyChecking=yes",
        f"UserKnownHostsFile={host.known_hosts}", "IdentitiesOnly=yes",
        "PasswordAuthentication=no", "KbdInteractiveAuthentication=no",
        "ForwardAgent=no", "ClearAllForwardings=yes", "RequestTTY=no",
        "IdentityAgent=none", "ControlMaster=no", "ControlPath=none",
        "ConnectTimeout=7",
    ):
        assert required in opts
    assert ("-i", host.key) in pairs
    assert ("-p", "2222") in pairs
    assert "shell" not in " ".join(argv)
    assert len(argv) == len(build_ssh_argv(host, "lldp"))


def test_run_ssh_decodes_envelope_and_passes_exact_argv(tmp_path: Path):
    host = _host(tmp_path)
    calls = []
    fake = FakePopen(_envelope("interfaces"))
    env = run_ssh(host, "interfaces", popen=fake.install(calls))
    assert env.ok and env.capability == "interfaces"
    assert env.command("ip_link").stdout == "[]"
    argv, stdin, shell, close_fds = calls[0]
    assert argv == build_ssh_argv(host, "interfaces")
    assert stdin == subprocess.DEVNULL
    assert shell is False
    assert close_fds is True


def test_run_ssh_rejects_bad_envelope(tmp_path: Path):
    host = _host(tmp_path)
    with pytest.raises(TransportError, match="invalid envelope"):
        run_ssh(host, "interfaces", popen=FakePopen(b"not json").install([]))
    wrong = json.dumps({"schema": 1, "capability": "lldp", "ok": True, "commands": []}).encode()
    with pytest.raises(TransportError, match="capability"):
        run_ssh(host, "interfaces", popen=FakePopen(wrong).install([]))
    schema = json.dumps({"schema": 2, "capability": "interfaces", "ok": True,
                         "commands": []}).encode()
    with pytest.raises(TransportError, match="schema"):
        run_ssh(host, "interfaces", popen=FakePopen(schema).install([]))


def test_run_ssh_nonzero_empty_stdout_and_stderr(tmp_path: Path):
    host = _host(tmp_path)
    fake = FakePopen(b"", rc=255)
    with pytest.raises(TransportError, match="exited 255"):
        run_ssh(host, "interfaces", popen=lambda argv, **kw: (
            kw["stderr"].write(b"Permission denied"), fake)[1])


def test_run_ssh_timeout_kills_process(tmp_path: Path):
    host = _host(tmp_path, timeout=0.1)
    fake = FakePopen(_envelope("interfaces"), timeout=True)
    with pytest.raises(TransportError, match="timed out"):
        run_ssh(host, "interfaces", popen=fake.install([]))
    assert fake.killed is True


def test_run_ssh_output_cap(tmp_path: Path):
    host = _host(tmp_path, output_limit=1024)
    fake = FakePopen(b"x" * 2000)
    with pytest.raises(TransportError, match="exceeded 1024 bytes"):
        run_ssh(host, "interfaces", popen=fake.install([]))


def test_key_and_known_hosts_checks(tmp_path: Path):
    host = _host(tmp_path)
    key = Path(host.key)
    key.chmod(0o644)
    with pytest.raises(TransportError, match="group/other"):
        run_ssh(host, "interfaces", popen=FakePopen(_envelope("interfaces")).install([]))
    key.chmod(0o600)
    Path(host.known_hosts).unlink()
    with pytest.raises(TransportError, match="known_hosts"):
        run_ssh(host, "interfaces", popen=FakePopen(_envelope("interfaces")).install([]))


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
