#!/usr/bin/env bash
# Pre-commit hook: keep flake.lock current.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

nix flake update >/dev/null
git add flake.lock
