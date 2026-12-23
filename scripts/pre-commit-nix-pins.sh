#!/usr/bin/env bash
# Pre-commit hook: keep flake.lock current and refresh the standalone source pin
# in nix/package.nix to the repository HEAD (a real, fetchable git revision).
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

# Refresh flake inputs and stage the resulting lockfile if it changed.
nix flake update >/dev/null
git add flake.lock

# `builtins.fetchGit` with a commit rev needs no separate NAR hash; keep the
# fallback source pin in step with HEAD. The flake itself always builds from
# `src = self`, so this only affects standalone `callPackage` use.
rev="$(git rev-parse HEAD)"
python3 - "$rev" <<'PY'
import pathlib
import re
import sys

rev = sys.argv[1]
path = pathlib.Path("nix/package.nix")
text = path.read_text(encoding="utf-8")
new_text, count = re.subn(
    r'(?m)^(\s*rev = ")[0-9a-f]{40}(";)',
    rf"\g<1>{rev}\g<2>",
    text,
    count=1,
)
if count != 1:
    raise SystemExit("pre-commit-nix-pins: expected exactly one rev pin in nix/package.nix")
path.write_text(new_text, encoding="utf-8")
PY
git add nix/package.nix
