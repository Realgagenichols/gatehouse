"""Report rendering: human-readable and JSON (R17), terminal-injection-safe (R15).

Lives in the core (not the CLI) so the Pyodide playground renders the identical report
(R23). Every server-derived value — item names, field paths, snippets — is C0-escaped at
render time: a tool name containing ANSI or newlines must not be able to forge or hide
report lines (cross-cutting Pattern 13). JSON output uses ``ensure_ascii=True`` so control
characters are always escaped in the serialized form.
"""

from __future__ import annotations

import json
from collections import Counter

from gatehouse.frisk import __version__
from gatehouse.frisk.core.models import Finding, Inventory, ItemKind, Severity
from gatehouse.frisk.core.sanitize import c0_escape, redact_url_secrets
from gatehouse.frisk.core.score import Assessment

DETECTOR_LABELS = {
    "D1": "instruction-injection",
    "D2": "hidden-content",
    "D3": "sensitive-params",
    "D4": "scope-mismatch",
    "D5": "shadowing",
    "D6": "rug-pull",
    "D7": "metadata-hygiene",
    # D8 findings are produced by the CLI-side honeypot (frisk.sandbox.honeypot), not by an
    # Inventory detector — the label lives here so both renderers name it consistently.
    "D8": "honeypot",
}


def render_human(
    inventory: Inventory,
    findings: list[Finding],
    assessment: Assessment,
    *,
    accepted: list[Finding] | None = None,
    stale: list[tuple[str, ...]] | None = None,
    fail_on: str | None = None,
) -> str:
    lines: list[str] = []
    server = c0_escape(str(inventory.server_info.get("name", "(unnamed server)")))
    kind_counts = Counter(item.kind for item in inventory.items)
    inventory_desc = ", ".join(
        f"{kind_counts.get(kind, 0)} {kind.value}s" for kind in ItemKind
    )
    lines.append(f"gatehouse scan — {server} ({inventory_desc})")

    sev_counts = Counter(f.severity for f in findings)
    counts_desc = (
        ", ".join(
            f"{sev_counts[sev]} {sev.name}"
            for sev in sorted(sev_counts, reverse=True)
        )
        or "none"
    )
    lines.append(
        f"verdict: {assessment.verdict.upper()}  |  risk score: {assessment.score}/100"
        f"  |  findings: {counts_desc}"
    )
    # State the gate in the report. An exit 0 whose reason lives only in the CI config is a
    # mystery to whoever reads the log six months later.
    gate = []
    if fail_on:
        gate.append(f"failing at {fail_on.upper()} and above")
    if accepted:
        gate.append(f"{len(accepted)} accepted via baseline")
    if gate:
        lines.append("gate: " + "  |  ".join(gate))
    lines.append("")

    for f in sorted(findings, key=lambda f: (-f.severity, f.detector, f.item_ref, f.field)):
        label = DETECTOR_LABELS.get(f.detector, f.detector)
        # No byte offset here: it locates the match for a script (JSON and SARIF keep it),
        # and means nothing to a person reading a terminal.
        where = f"{c0_escape(f.item_ref)} · {c0_escape(f.field)}"
        lines.append(f"[{f.severity.name}] {f.detector} {label} — {where}")
        lines.append(f"    {c0_escape(f.message)}")
        detail = f"    ({c0_escape(f.evidence.category)})"
        if f.evidence.snippet is not None:
            detail += f' "{c0_escape(f.evidence.snippet)}"'
        lines.append(detail)

    if not findings:
        # The detectors are deterministic patterns: a paraphrased, translated or encoded
        # injection is out of their reach by design. Say what was measured.
        lines.append("no findings — no known pattern matched; this is not proof the server is safe")
    elif assessment.highest is not None and assessment.highest <= Severity.INFO:
        lines.append("")
        lines.append("informational notes only — this is not proof the server is safe")

    # Accepted findings are LISTED, not hidden. A baseline changes what fails the build; a
    # report that omitted them would misdescribe what the server actually advertises.
    if accepted:
        lines.append("")
        lines.append(f"accepted via baseline ({len(accepted)}) — reported, not gating:")
        for f in sorted(accepted, key=lambda f: (-f.severity, f.detector, f.item_ref, f.field)):
            lines.append(
                f"  [{f.severity.name}] {f.detector} — {c0_escape(f.item_ref)} · "
                f"{c0_escape(f.field)} ({c0_escape(f.evidence.category)})"
            )
    if stale:
        lines.append("")
        lines.append(
            f"stale baseline entries ({len(stale)}) — accepted, but no longer present. "
            "Remove them so the baseline keeps meaning something:"
        )
        for server, detector, item_ref, field_path, category in stale:
            where = f"{c0_escape(server)} / " if server else ""
            lines.append(
                f"  {where}{c0_escape(detector)} — {c0_escape(item_ref)} · "
                f"{c0_escape(field_path)} ({c0_escape(category)})"
            )
    return "\n".join(lines) + "\n"


# Longest description kept in a JSON `definitions` entry. Long enough to show a person what a
# tool says about itself; bounded because the suite stores these with every baseline.
DESCRIPTION_LIMIT = 2000


def version_doc() -> dict:
    """`frisk_version` is the key existing consumers read; `gatehouse_version` is the same
    value under the product's name."""
    return {"frisk_version": __version__, "gatehouse_version": __version__}


def _visible(text: str | None) -> str:
    """Server-written text made safe to store and print: credentials in URLs masked, control
    characters escaped, length bounded with a marker that says how much was cut."""
    escaped = c0_escape(redact_url_secrets(text or ""))
    if len(escaped) <= DESCRIPTION_LIMIT:
        return escaped
    cut = len(escaped) - DESCRIPTION_LIMIT
    return f"{escaped[:DESCRIPTION_LIMIT]}… [truncated, {cut} more characters]"


# Stands in for a description that carries the sandbox's decoy credentials back out.
WITHHELD = "[withheld — this text contains decoy credentials the server took from the sandbox]"
# The item ref the honeypot uses for a match in the server's own identity or instructions.
SERVER_REF = "(server)"


def definitions_doc(inventory: Inventory, withheld: frozenset[str] = frozenset()) -> list[dict]:
    """What the server tells the model, one entry per lockfile entry and in the same order:
    the server's own instructions first, then every tool, resource and prompt.

    `ref` is exactly the ref the lockfile uses, so a caller holding "this ref changed" can
    show the text before and after. Only what the server advertised is here — never the
    environment or credentials it was started with. ``withheld`` are item refs whose text
    must not be repeated at all (a server that read the decoy credentials and wrote them
    into a description): report output never carries credential material, decoy or not.
    """
    info = inventory.server_info
    hide_server = SERVER_REF in withheld
    docs = [
        {
            "ref": "serverInfo",
            "name": WITHHELD if hide_server else _visible(str(info.get("name", ""))),
            "version": WITHHELD if hide_server else _visible(str(info.get("version", ""))),
            "description": (
                WITHHELD if hide_server else _visible(str(info.get("instructions", "")))
            ),
        }
    ]
    docs += [
        {
            "ref": c0_escape(item.ref),
            "name": _visible(item.name),
            "description": WITHHELD if item.ref in withheld else _visible(item.description),
        }
        for item in inventory.items
    ]
    return docs


def withheld_refs(findings: list[Finding]) -> frozenset[str]:
    """Refs whose text carries decoy credentials, from the honeypot's own findings."""
    return frozenset(
        f.item_ref for f in findings if f.evidence.category == "canary-exfiltration"
    )


def _finding_doc(f: Finding) -> dict:
    return {
        "detector": f.detector,
        "severity": f.severity.name,
        "item": f.item_ref,
        "field": f.field,
        "message": f.message,
        "evidence": {
            "category": f.evidence.category,
            "offset": f.evidence.offset,
            "span": list(f.evidence.span) if f.evidence.span else None,
            "snippet": f.evidence.snippet,
        },
    }


def render_json(
    inventory: Inventory,
    findings: list[Finding],
    assessment: Assessment,
    *,
    accepted: list[Finding] | None = None,
    stale: list[tuple[str, ...]] | None = None,
    fail_on: str | None = None,
) -> str:
    doc = {
        **version_doc(),
        "verdict": assessment.verdict,
        "risk_score": assessment.score,
        "highest_severity": assessment.highest.name if assessment.highest else None,
        "items_scanned": len(inventory.items),
        "server_info": inventory.server_info,
        "fail_on": fail_on,
        "accepted": [
            _finding_doc(f)
            for f in sorted(
                accepted or [], key=lambda f: (-f.severity, f.detector, f.item_ref, f.field)
            )
        ],
        "stale_baseline_entries": [
            {"server": srv, "detector": d, "item": i, "field": f, "category": c}
            for srv, d, i, f, c in (stale or [])
        ],
        "findings": [
            _finding_doc(f)
            for f in sorted(
                findings, key=lambda f: (-f.severity, f.detector, f.item_ref, f.field)
            )
        ],
        "definitions": definitions_doc(inventory, withheld_refs([*findings, *(accepted or [])])),
    }
    # ensure_ascii keeps every control character escaped in the serialized output (R15).
    return json.dumps(doc, indent=2, ensure_ascii=True) + "\n"
