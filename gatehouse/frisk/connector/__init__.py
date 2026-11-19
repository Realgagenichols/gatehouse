"""Connector — the only component that touches the untrusted target.

Spawns/connects, completes the MCP handshake, enumerates definitions, and normalizes them
into an in-memory Inventory (with canonical raw bytes). Detectors never see the target — only
the Inventory.
"""

from __future__ import annotations

from gatehouse.frisk.connector.enumerate import (
    ERROR_KINDS,
    NOT_FOUND,
    PROTOCOL,
    ConnectorError,
    enumerate_target,
)
from gatehouse.frisk.connector.target import RemoteTarget, StdioTarget, Target

__all__ = [
    "ERROR_KINDS",
    "NOT_FOUND",
    "PROTOCOL",
    "ConnectorError",
    "enumerate_target",
    "RemoteTarget",
    "StdioTarget",
    "Target",
]
