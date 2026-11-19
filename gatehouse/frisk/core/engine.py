"""Detector framework: protocol, error-to-finding wrapping, overlap suppression (R12, N1).

Pure and deterministic — no network, no LLM, no I/O — so it runs identically in the CLI and
under Pyodide (R23).
"""

from __future__ import annotations

import bisect
import logging
from collections import defaultdict
from typing import Protocol, runtime_checkable

from gatehouse.frisk.core.models import Evidence, Finding, Inventory, Severity

log = logging.getLogger(__name__)


@runtime_checkable
class Detector(Protocol):
    """A deterministic rule that inspects an Inventory and emits Findings."""

    id: str  # e.g. "D1"

    def run(self, inventory: Inventory) -> list[Finding]: ...


def run_detectors(inventory: Inventory, detectors: list[Detector] | None = None) -> list[Finding]:
    """Run detectors over an inventory: errors become findings, overlaps are suppressed.

    A detector that raises yields a HIGH "detector errored" finding — never a silent pass
    (R12, Pattern 6). Only the exception *type* is reported: detector input is untrusted, and
    exception reprs can echo it (Pattern 11).
    """
    if detectors is None:
        from gatehouse.frisk.core.detectors import ALL_DETECTORS

        detectors = ALL_DETECTORS
    findings: list[Finding] = []
    for detector in detectors:
        try:
            findings.extend(detector.run(inventory))
        except Exception as exc:  # noqa: BLE001 — boundary: error must become a finding
            findings.append(_error_finding(detector, exc))
    return suppress_overlaps(findings)


def _error_finding(detector: Detector, exc: Exception) -> Finding:
    detector_id = getattr(detector, "id", detector.__class__.__name__)
    # The type goes to the debug log, not the report: a report is read by the person
    # deciding whether to trust a server, and a class name tells them nothing.
    log.debug("detector %s raised %s", detector_id, type(exc).__name__)
    return Finding(
        detector=detector_id,
        severity=Severity.HIGH,
        item_ref="(scan)",
        field="(detector)",
        message=(
            f"check {detector_id} could not run on this server (an internal error); "
            "results for this check are incomplete"
        ),
        evidence=Evidence(category="detector-error"),
    )


def suppress_overlaps(findings: list[Finding]) -> list[Finding]:
    """Most-specific match wins on overlapping spans of the same item field (R12, Pattern 1).

    Precedence: higher severity first (a HIGH must never be hidden by a MEDIUM), then longer
    span (specific patterns capture more context than generic ones), then detector id for
    determinism. A finding whose span overlaps an already-kept finding on the same
    (item_ref, field) is suppressed. Findings without spans never participate.
    """
    spanned = [f for f in findings if f.evidence.span is not None]
    unspanned = [f for f in findings if f.evidence.span is None]

    def precedence(f: Finding) -> tuple:
        # Total order: message/category break ties so the survivor never depends on
        # input order, even for two same-detector patterns matching the same span.
        start, end = f.evidence.span  # type: ignore[misc]
        return (-f.severity, -(end - start), f.detector, start, f.evidence.category, f.message)

    # Two levels of indexing, because an untrusted server chooses BOTH axes. Bucketing by
    # (item_ref, field) alone still left the clash test quadratic inside one bucket, and one
    # 2 MB description puts every finding in one bucket — measured at ~4x per doubling, which
    # is minutes of CPU for a description a server can simply send. Within a bucket the kept
    # spans are disjoint by construction, so they stay sorted by start and a binary search
    # only has to look at the two neighbours.
    kept_starts: dict[tuple[str, str], list[int]] = defaultdict(list)
    kept_ends: dict[tuple[str, str], list[int]] = defaultdict(list)
    kept: list[Finding] = []
    for finding in sorted(spanned, key=precedence):
        span = finding.evidence.span
        assert span is not None
        start, end = span
        key = (finding.item_ref, finding.field)
        starts, ends = kept_starts[key], kept_ends[key]
        index = bisect.bisect_left(starts, start)
        clashes = (index > 0 and ends[index - 1] > start) or (
            index < len(starts) and starts[index] < end
        )
        if not clashes:
            starts.insert(index, start)
            ends.insert(index, end)
            kept.append(finding)

    result = unspanned + kept
    result.sort(key=lambda f: (f.item_ref, f.field, f.evidence.span or (-1, -1), f.detector))
    return result

