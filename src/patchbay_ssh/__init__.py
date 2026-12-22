"""Read-only SSH host collector plugin for patchbay."""

from .collector import SSHCollector, collector

__all__ = ["SSHCollector", "collector"]
