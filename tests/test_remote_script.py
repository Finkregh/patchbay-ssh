from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import FIXTURES, ROOT

SCRIPT = ROOT / "remote" / "patchbay-ssh"


def _run(script: Path, capability: str | None, *, env: dict[str, str] | None = None):
    full_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    full_env.update(env or {})
    if capability is not None:
        full_env["SSH_ORIGINAL_COMMAND"] = capability
    return subprocess.run(
        ["/bin/sh", str(script)], capture_output=True, text=True,
        env=full_env, timeout=15)


def _make_stub_script(tmp_path: Path) -> Path:
    """Copy the forced-command script with a test PATH containing stubs."""
    stub = tmp_path / "bin"
    stub.mkdir()
    copy = tmp_path / "patchbay-ssh"
    text = SCRIPT.read_text(encoding="utf-8")
    lines = text.splitlines(keepends=True)
    path_index = next(i for i, line in enumerate(lines) if line.startswith("PATH="))
    old = lines[path_index].removeprefix("PATH=").strip()
    lines[path_index] = f'PATH="{stub}:{old}"\n'
    text = "".join(lines)
    copy.write_text(text, encoding="utf-8")
    copy.chmod(0o755)

    def stub_cmd(name: str, body: str) -> None:
        path = stub / name
        path.write_text(
            f"#!{sys.executable}\n" + body, encoding="utf-8")
        path.chmod(0o755)

    def writer_for(fixture: str) -> str:
        data = (FIXTURES / fixture).read_text(encoding="utf-8")
        return f"import sys\nsys.stdout.write({data!r})\n"

    (stub / "ip").write_text(
        f"#!{sys.executable}\nimport sys\n"
        f"args = sys.argv[1:]\n"
        f"if args[:2] == ['-j', '-d']:\n"
        f"    sys.stdout.write({(FIXTURES / 'linux/ip_link.json').read_text()!r})\n"
        f"elif args[:2] == ['-j', 'addr']:\n"
        f"    sys.stdout.write({(FIXTURES / 'linux/ip_addr.json').read_text()!r})\n"
        f"elif args[:2] == ['-j', 'neigh']:\n"
        f"    sys.stdout.write({(FIXTURES / 'linux/ip_neigh.json').read_text()!r})\n"
        f"elif args[:2] == ['-j', 'route']:\n"
        f"    sys.stdout.write({(FIXTURES / 'linux/ip_route.json').read_text()!r})\n"
        f"else:\n    sys.exit(2)\n",
        encoding="utf-8")
    (stub / "ip").chmod(0o755)
    (stub / "bridge").write_text(
        f"#!{sys.executable}\nimport sys\n"
        f"args = sys.argv[1:]\n"
        f"mapping = {{('fdb',): 'linux/bridge_fdb.json', ('link',): 'linux/bridge_link.json', "
        f"('vlan',): 'linux/bridge_vlan.json'}}\n"
        f"key = (args[2] if len(args) > 2 else '',)\n"
        f"fixture = mapping.get(key)\n"
        f"if not fixture:\n    sys.exit(2)\n"
        f"sys.stdout.write(open({str(FIXTURES)!r} + '/' + fixture).read())\n",
        encoding="utf-8")
    (stub / "bridge").chmod(0o755)
    (stub / "lldpctl").write_text(
        f"#!{sys.executable}\nimport sys\n"
        f"sys.stdout.write('line \\\"quoted\\\" back\\\\slash\\tend\\nsecond\\n')\n",
        encoding="utf-8")
    (stub / "lldpctl").chmod(0o755)
    (stub / "uname").write_text(
        f"#!{sys.executable}\nimport sys\nprint('Linux' if '-s' in sys.argv else '6.1-test')\n",
        encoding="utf-8")
    (stub / "uname").chmod(0o755)
    (stub / "hostname").write_text(
        f"#!{sys.executable}\nprint('node-a')\n", encoding="utf-8")
    (stub / "hostname").chmod(0o755)
    return copy


def test_shellcheck_clean():
    if shutil.which("shellcheck") is None:
        pytest.skip("shellcheck not installed")
    result = subprocess.run(["shellcheck", str(SCRIPT)], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr


def test_script_has_no_shell_eval_or_client_arguments():
    text = SCRIPT.read_text(encoding="utf-8")
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert "eval " not in code
    assert "sh -c" not in code
    assert "bash" not in code
    for cap in ("hostinfo", "interfaces", "lldp", "fdb", "neighbors", "routes", "vlans"):
        assert cap in code


def test_capability_table_has_only_fixed_readonly_argv():
    text = SCRIPT.read_text(encoding="utf-8")
    run_lines = [line.strip() for line in text.splitlines() if "run_cmd " in line]
    assert len(run_lines) >= 15
    for line in run_lines:
        assert "$raw" not in line and "$SSH_ORIGINAL_COMMAND" not in line
        assert "$capability" not in line
    run_text = "\n".join(run_lines)
    for forbidden in ("rm ", "dd ", "tee ", "sed -i", "mount", "sysctl -w",
                      "ip link set", "bridge fdb del", "sh -c", "eval "):
        assert forbidden not in run_text
        code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
        if forbidden in ("sh -c", "eval "):
            assert forbidden not in code
    assert "| sh" not in text


def test_invalid_and_unknown_capabilities_are_rejected():
    for bad in ("", "hostinfo; id", "interfaces extra", "Hostinfo", "../x", "bogus", "a|b"):
        result = _run(SCRIPT, bad)
        assert result.returncode == 64, (bad, result.stdout, result.stderr)
        body = json.loads(result.stdout)
        assert body["schema"] == 1
        assert body["ok"] is False
        assert body["commands"] == []


def test_hostinfo_envelope_with_stubbed_commands(tmp_path: Path):
    script = _make_stub_script(tmp_path)
    result = _run(script, "hostinfo")
    assert result.returncode == 0, result.stderr
    body = json.loads(result.stdout)
    assert body["schema"] == 1
    assert body["capability"] == "hostinfo"
    assert body["ok"] is True
    commands = {c["id"]: c for c in body["commands"]}
    assert commands["os"]["argv"] == [shutil.which("uname") or "/usr/bin/uname", "-s"] or \
        commands["os"]["argv"][-1] == "-s"
    assert commands["os"]["stdout"].strip() == "Linux"
    assert commands["hostname"]["stdout"].strip() == "node-a"


def test_json_escaping_of_command_output(tmp_path: Path):
    script = _make_stub_script(tmp_path)
    result = _run(script, "lldp")
    assert result.returncode == 0, result.stderr
    body = json.loads(result.stdout)
    out = body["commands"][0]["stdout"]
    assert 'line "quoted" back\\slash\tend' in out
    assert "second" in out


def test_fixed_argv_and_json_escaping(tmp_path: Path):
    script = _make_stub_script(tmp_path)
    result = _run(script, "interfaces")
    assert result.returncode == 0, result.stderr
    body = json.loads(result.stdout)
    assert body["capability"] == "interfaces"
    ids = {c["id"]: c for c in body["commands"]}
    assert [c["id"] for c in body["commands"]] == ["ip_link", "ip_addr"]
    assert ids["ip_link"]["argv"][1:] == ["-j", "-d", "link", "show"]
    assert ids["ip_addr"]["argv"][1:] == ["-j", "addr", "show"]
    assert json.loads(ids["ip_link"]["stdout"])[0]["ifname"] == "lo"


def test_nonzero_command_marks_envelope_not_ok(tmp_path: Path):
    script = _make_stub_script(tmp_path)
    # lldpctl stub exits 0; make it fail instead
    lldp = tmp_path / "bin" / "lldpctl"
    lldp.write_text(f"#!{sys.executable}\nimport sys\nsys.stdout.write('partial')\n"
                    f"sys.stderr.write('boom')\nsys.exit(3)\n", encoding="utf-8")
    result = _run(script, "lldp")
    assert result.returncode == 1
    body = json.loads(result.stdout)
    assert body["ok"] is False
    cmd = body["commands"][0]
    assert cmd["rc"] == 3
    assert cmd["stderr"].strip() == "boom"
    assert cmd["argv"][1:] == ["-f", "json"]


def test_freebsd_profile_uses_ifconfig_and_routes(tmp_path: Path):
    script = _make_stub_script(tmp_path)
    # Replace uname with FreeBSD and ifconfig/arp/ndp/netstat stubs.
    stub = tmp_path / "bin"
    (stub / "uname").write_text(
        f"#!{sys.executable}\nimport sys\nprint('FreeBSD' if '-s' in sys.argv else '15.1')\n",
        encoding="utf-8")
    (stub / "ifconfig").write_text(
        f"#!{sys.executable}\nimport sys\n"
        f"sys.stdout.write(open({str(FIXTURES / 'freebsd/ifconfig.txt')!r}).read())\n",
        encoding="utf-8")
    for name in ("ifconfig",):
        (stub / name).chmod(0o755)
    (stub / "arp").write_text(
        f"#!{sys.executable}\nimport sys\n"
        f"sys.stdout.write(open({str(FIXTURES / 'freebsd/arp.txt')!r}).read())\n",
        encoding="utf-8")
    (stub / "arp").chmod(0o755)
    result = _run(script, "interfaces")
    body = json.loads(result.stdout)
    assert body["capability"] == "interfaces"
    cmd = body["commands"][0]
    assert cmd["argv"][1:] == ["-a"]
    assert "igb0:" in cmd["stdout"]
    result = _run(script, "neighbors")
    body = json.loads(result.stdout)
    assert body["capability"] == "neighbors"
    assert body["commands"][0]["argv"][1:] == ["-an"]
