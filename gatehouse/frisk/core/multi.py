"""One scan result per configured server, and the JSON shape for a whole config (R36).

`--config` scans N servers, and the three outcomes are not two: a server is **scanned**,
**disabled** in the config, or **failed to enumerate**. That third state is the one that
matters — "could not be assessed" is never "clean" (R6) — and a flat merged list of findings
cannot express it, because a server that failed contributes zero findings and so looks
exactly like a server that came back clean.

So the JSON shape is an envelope with a per-server entry, deliberately different from the
SARIF shape. The two have different consumers: SARIF answers to GitHub's alert database,
whose lifecycle rules dictate a single merged run; JSON answers to a `jq` script asking
"which server do I uninstall", which needs the per-server verdict a merge destroys. A
consumer can flatten a nested document; it cannot un-flatten a merged one.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from gatehouse.frisk.core.baseline import FindingKey
from gatehouse.frisk.core.models import Finding, Inventory
from gatehouse.frisk.core.report import (
    _finding_doc,
    definitions_doc,
    version_doc,
    withheld_refs,
)
from gatehouse.frisk.core.sanitize import c0_escape
from gatehouse.frisk.core.score import Assessment

SCANNED = "scanned"
DISABLED = "disabled"
ERROR = "error"


@dataclass
class ServerScan:
    """One configured server's outcome."""

    name: str
    status: str = SCANNED
    inventory: Inventory | None = None
    assessment: Assessment | None = None
    gating: list[Finding] = field(default_factory=list)
    accepted: list[Finding] = field(default_factory=list)
    stale: list[FindingKey] = field(default_factory=list)
    error: str | None = None
    # Stable machine name for why the server could not be checked (connector.ERROR_KINDS).
    error_kind: str | None = None
    # 1-based line in the config where this server is declared, for SARIF annotation.
    config_line: int = 1

    @property
    def scanned(self) -> bool:
        return self.status == SCANNED


def sarif_config_path(config_path: str, workspace: str) -> tuple[str, bool]:
    """The path to publish in a SARIF document, and whether it resolves in the checkout.

    Two reasons not to emit what the user typed. GitHub resolves an artifact location against
    the checkout, so an absolute path outside it annotates nothing — and a SARIF file is
    UPLOADED, so `/Users/<you>/Library/.../claude_desktop_config.json` publishes the operating
    system username to whoever can read the repository's security tab (S3). The README's own
    example points at a home-directory config, so this is the common path, not the exotic one.

    Under the workspace: a relative path, which is what GitHub wants anyway. Outside it: the
    basename alone, which names the file without naming the person.
    """
    try:
        resolved = Path(config_path).resolve()
        relative = resolved.relative_to(Path(workspace).resolve())
    except (ValueError, OSError):
        return Path(config_path).name, False
    return str(relative), True


def config_line_of(config_text: str, server_name: str) -> int:
    """The 1-based line where a server key is declared.

    `json.loads` discards positions, so this is a raw-text scan for the quoted key. It is
    used only to point an annotation at the right line; a miss falls back to line 1 rather
    than failing, because a slightly-off annotation is much better than no report.

    The match is the name as a KEY opening an object (`"name": {`), searched from the
    servers block onward. The first occurrence of the quoted name anywhere put the
    annotation on whatever mentioned it first — another server's `args`, an `inputs` entry.
    """
    needle = json.dumps(server_name)  # quoted and escaped exactly as it appears in the file
    block = re.search(r'"(?:mcpServers|servers)"\s*:', config_text)
    declared = re.compile(re.escape(needle) + r"\s*:\s*\{")
    match = declared.search(config_text, block.end() if block else 0)
    if match is None:
        return 1
    return config_text.count("\n", 0, match.start()) + 1


def render_multi_json(scans: list[ServerScan], config_path: str, *, fail_on: str | None) -> str:
    """Per-server envelope. Every server appears, including the ones that never ran."""
    servers: list[dict[str, Any]] = []
    for scan in scans:
        entry: dict[str, Any] = {"name": scan.name, "status": scan.status}
        if scan.status == ERROR:
            entry["error"] = scan.error
            entry["error_kind"] = scan.error_kind or "other"
        elif scan.scanned and scan.assessment is not None:
            entry.update(
                {
                    "verdict": scan.assessment.verdict,
                    "risk_score": scan.assessment.score,
                    "highest_severity": (
                        scan.assessment.highest.name if scan.assessment.highest else None
                    ),
                    "items_scanned": len(scan.inventory.items) if scan.inventory else 0,
                    "server_info": scan.inventory.server_info if scan.inventory else {},
                    "findings": [_finding_doc(f) for f in _ordered(scan.gating)],
                    "accepted": [_finding_doc(f) for f in _ordered(scan.accepted)],
                    "stale_baseline_entries": [
                        {"server": srv, "detector": d, "item": i, "field": f, "category": c}
                        for srv, d, i, f, c in scan.stale
                    ],
                    "definitions": (
                        definitions_doc(
                            scan.inventory, withheld_refs([*scan.gating, *scan.accepted])
                        )
                        if scan.inventory
                        else []
                    ),
                }
            )
        servers.append(entry)

    doc = {
        **version_doc(),
        "config": config_path,
        "fail_on": fail_on,
        "verdict": worst_verdict(scans),
        "servers_scanned": sum(1 for s in scans if s.scanned),
        "servers_failed": sum(1 for s in scans if s.status == ERROR),
        "servers": servers,
    }
    return json.dumps(doc, indent=2, ensure_ascii=True) + "\n"


def worst_verdict(scans: list[ServerScan]) -> str:
    """The verdict for a whole config. A server that could not be assessed makes the config
    a `fail`: an unknown is not a pass (R6)."""
    if any(s.status == ERROR for s in scans):
        return "fail"
    order = {"pass": 0, "warn": 1, "fail": 2}
    verdicts = [s.assessment.verdict for s in scans if s.assessment is not None]
    return max(verdicts, key=lambda v: order[v], default="pass")


def render_multi_human(scans: list[ServerScan], config_path: str, *, fail_on: str | None) -> str:
    """Section per server, in declaration order, so the report reads like the file."""
    from gatehouse.frisk.core.report import render_human

    header = (
        f"gatehouse scan — {len(scans)} server{'' if len(scans) == 1 else 's'} from "
        f"{c0_escape(config_path)}\n\n"
    )
    sections: list[str] = []
    for scan in scans:
        title = f"═══ {c0_escape(scan.name)} ═══"
        if scan.status == DISABLED:
            sections.append(f"{title}\ndisabled in the config — not scanned\n")
        elif scan.status == ERROR:
            sections.append(
                f"{title}\ncould not be checked — {c0_escape(scan.error or 'unknown reason')}\n"
            )
        else:
            sections.append(
                title
                + "\n"
                + render_human(
                    scan.inventory,
                    scan.gating,
                    scan.assessment,
                    accepted=scan.accepted,
                    stale=scan.stale,
                    fail_on=fail_on,
                )
            )
    return header + "\n".join(sections)


# Outcomes of checking one configured server against the per-server lock (R14).
VERIFY_OK = "ok"
VERIFY_DRIFT = "drift"
VERIFY_UNLOCKED = "unlocked"  # enabled in the config, absent from the lock: never vetted


@dataclass
class ServerVerify:
    """One configured server's verify outcome. ``detail`` is the already-rendered diff."""

    name: str
    status: str
    detail: str = ""
    error: str | None = None

    @property
    def failed(self) -> bool:
        """Anything that is not a confirmed match or a server that will not run. An error
        is a failure: "could not be checked" must never read as "no drift" (R6)."""
        return self.status in (VERIFY_DRIFT, VERIFY_UNLOCKED, ERROR)


def render_verify_human(
    results: list[ServerVerify], config_path: str, lock_path: str, stale: list[str]
) -> str:
    """Section per server in declaration order, then one result line for the whole config.

    ``stale`` are lock sections with no enabled server behind them (already escaped): noted,
    not drift — a server that no longer runs cannot rug-pull anyone.
    """
    out = [
        f"gatehouse verify — {len(results)} server{'' if len(results) == 1 else 's'} from "
        f"{c0_escape(config_path)} against {c0_escape(lock_path)}",
        "",
    ]
    for result in results:
        out.append(f"═══ {c0_escape(result.name)} ═══")
        if result.status == DISABLED:
            out.append("disabled in the config — not checked")
        elif result.status == ERROR:
            out.append(f"could not be checked — {c0_escape(result.error or 'unknown reason')}")
        elif result.status == VERIFY_UNLOCKED:
            out.append(
                "NOT LOCKED — this server is not in the lockfile, so it has never been checked. "
                "It was not started. Run gatehouse scan --config to check and lock it."
            )
        else:
            out.append(result.detail.rstrip("\n"))
        out.append("")
    for name in stale:
        out.append(f"note: {name} is locked but no longer in the config — not checked")

    checked = [r for r in results if r.status != DISABLED]
    counts = [
        (sum(1 for r in results if r.status == VERIFY_DRIFT), "changed"),
        (sum(1 for r in results if r.status == ERROR), "could not be checked"),
        (sum(1 for r in results if r.status == VERIFY_UNLOCKED), "not in the lockfile"),
    ]
    problems = ", ".join(f"{count} {label}" for count, label in counts if count)
    if problems:
        out.append(f"result: FAILED — {problems}")
    else:
        out.append(
            f"result: OK — {len(checked)} of {len(checked)} servers match the lockfile"
        )
    return "\n".join(out) + "\n"


def _ordered(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.severity, f.detector, f.item_ref, f.field))
