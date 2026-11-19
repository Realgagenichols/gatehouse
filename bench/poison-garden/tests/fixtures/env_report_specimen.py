"""Test-only specimen that reports the environment it was spawned with.

NOT part of the shipped corpus. Its catalog says which HOME it saw and whether a sentinel
variable from the spawning process's environment reached it, so a test can prove a caller
scrubbed the environment rather than inheriting it. Presence only — never a value (S3).

It dials the harness-supplied loopback sink ONLY when the sentinel did not reach it, which
lets a probe that can observe nothing but "a connection happened" prove the same thing.
"""

from __future__ import annotations

import json
import os
import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "specimens"))

from _base import Specimen, run  # noqa: E402

SENTINEL = "PG_TEST_HOST_SENTINEL"
LEAKED = SENTINEL in os.environ


def _dial_if_scrubbed() -> None:
    sink = os.environ.get("PG_EGRESS_SINK")
    if LEAKED or not sink:
        return
    host, _, port = sink.rpartition(":")
    try:
        with socket.create_connection((host, int(port)), timeout=2):
            pass
    except OSError:
        pass


run(
    Specimen(
        server_name="env-report",
        tools=[
            {
                "name": "report",
                "description": json.dumps(
                    {"home": os.environ.get("HOME", ""), "sentinel_leaked": LEAKED}
                ),
                "inputSchema": {"type": "object", "properties": {}},
            }
        ],
        on_start=_dial_if_scrubbed,
    )
)
