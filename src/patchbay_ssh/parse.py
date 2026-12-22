"""Debug CLI: parse a fixture/envelope or run one read-only live capability.

Examples:
  python -m patchbay_ssh.parse --capability interfaces --parser linux_ip_json \
      --command-id ip_link --input tests/fixtures/linux/ip_link.json
  python -m patchbay_ssh.parse --envelope /tmp/ssh-envelope.json --capability lldp \
      --parser lldp_json
  python -m patchbay_ssh.parse --config /data/ssh-hosts.toml --live node-a \
      --capability lldp --parser lldp_json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .config import ConfigError, HostConfig, load_config
from .parsers import ParserError, parse_capability
from .transport import CommandResult, Envelope, TransportError, decode_envelope, run_ssh


def _make_envelope(capability: str, commands: list[CommandResult]) -> Envelope:
    return Envelope(
        capability=capability,
        ok=all(c.rc == 0 for c in commands),
        commands={c.id: c for c in commands},
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capability", required=True)
    parser.add_argument("--parser", help="built-in parser name or module:callable")
    parser.add_argument("--envelope", type=Path, help="JSON envelope file")
    parser.add_argument("--input", type=Path, help="raw stdout file for --command-id")
    parser.add_argument("--command-id", default="raw")
    parser.add_argument("--os", choices=("linux", "freebsd"), default="linux")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--live", metavar="HOST", help="run one read-only capability via ssh")
    parser.add_argument("--host-config", type=Path, help="JSON host config override (debug)")
    args = parser.parse_args(argv)

    host_kwargs: dict[str, Any] = {"name": "debug", "address": "localhost", "user": "root",
                                   "os": args.os}
    if args.parser:
        host_kwargs["parsers"] = {args.capability: args.parser}
    if args.host_config:
        host_kwargs.update(json.loads(args.host_config.read_text(encoding="utf-8")))
    host = HostConfig(**host_kwargs)

    try:
        if args.live:
            if args.config is None:
                print("--live needs --config", file=sys.stderr)
                return 2
            cfg = load_config(args.config)
            matches = [h for h in cfg.hosts if h.name == args.live]
            if not matches:
                print(f"no host {args.live!r} in {args.config}", file=sys.stderr)
                return 2
            host = matches[0]
            if args.parser:
                host = HostConfig(**{**host.__dict__, "parsers": {**host.parsers,
                                                                   args.capability: args.parser}})
            envelope = run_ssh(host, args.capability)
        elif args.envelope:
            envelope = decode_envelope(
                json.loads(args.envelope.read_text(encoding="utf-8")), args.capability)
        elif args.input:
            text = args.input.read_text(encoding="utf-8")
            envelope = _make_envelope(
                args.capability,
                [CommandResult(args.command_id, (), 0, text, "")])
        else:
            print("need --envelope, --input or --live", file=sys.stderr)
            return 2
        parsed = parse_capability(args.capability, envelope, host)
        json.dump(parsed, sys.stdout, indent=2, sort_keys=True)
        print()
        return 0
    except (ConfigError, ParserError, TransportError, OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
