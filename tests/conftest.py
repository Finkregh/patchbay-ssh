"""Shared test helpers.

Tests that touch the patchbay database import patchbay from the environment;
set PYTHONPATH to include both this repo's src/ and patchbay's src/.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"

# Convenience for running `pytest` from a checkout beside a patchbay checkout.
if os.environ.get("PATCHBAY_SRC"):
    extra = str(Path(os.environ["PATCHBAY_SRC"]).resolve())
    if extra not in sys.path:
        sys.path.insert(0, extra)


@pytest.fixture(autouse=True)
def _no_ssh_config_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PATCHBAY_SSH_CONFIG", raising=False)
