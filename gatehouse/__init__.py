"""gatehouse — one-install security suite for AI agents.

Components: ``gatehouse.frisk`` (vet MCP servers), ``gatehouse.tollbooth`` (firewall + audit),
``gatehouse.dlpguard`` (read guard). The ``gatehouse`` CLI in ``gatehouse.cli`` ties them together.
"""

from importlib.metadata import PackageNotFoundError, version

DISTRIBUTION = "agent-gatehouse"

try:
    # Read from installed metadata, never a literal: reports and audit records stamp this
    # value, and a hand-copied constant drifts from pyproject silently.
    __version__ = version(DISTRIBUTION)
except PackageNotFoundError:  # a source tree with no install
    __version__ = "0.0.0+unknown"

__all__ = ["DISTRIBUTION", "__version__"]
