"""CLI report formatting for classification results.

The report is now policy-driven: tier display labels and per-tier handling
requirements come from the :class:`~dlpguard.core.config.Policy` passed to
:func:`print_report`. Callers without a policy still get the built-in
defaults via :func:`load_policy`.
"""
from __future__ import annotations

from datetime import UTC, datetime

from gatehouse.dlpguard.core.config import Policy, load_policy
from gatehouse.dlpguard.core.models import ClassificationResult, Tier

# ANSI color codes
COLORS = {
    Tier.RESTRICTED: "\033[91m",    # Red
    Tier.CONFIDENTIAL: "\033[93m",  # Yellow
    Tier.INTERNAL: "\033[94m",      # Blue
    Tier.PUBLIC: "\033[92m",        # Green
}
BOLD = "\033[1m"
RESET = "\033[0m"
DIM = "\033[2m"


def format_size(size_bytes: int) -> str:
    """Format file size in human-readable form."""
    for unit in ("B", "KB", "MB", "GB"):
        if size_bytes < 1024:
            return f"{size_bytes:.1f} {unit}" if unit != "B" else f"{size_bytes} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.1f} TB"


def _get_colors(use_color: bool):
    """Return color strings (real or empty) based on use_color flag."""
    if use_color:
        return COLORS, BOLD, RESET, DIM
    empty = {tier: "" for tier in Tier}
    return empty, "", "", ""



def print_report(
    results: list[ClassificationResult],
    use_color: bool = True,
    policy: Policy | None = None,
):
    """Print the full classification report to stdout.

    ``policy`` drives tier labels and handling-requirement text. When omitted,
    :func:`load_policy` is called so defaults still apply.
    """
    if policy is None:
        policy = load_policy()

    timestamp = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")

    print()
    print(f"{'=' * 66}")
    print("  DATA CLASSIFICATION REPORT")
    print(f"  Generated: {timestamp}")
    print(f"{'=' * 66}")

    colors, bold, reset, dim = _get_colors(use_color)

    for result in results:
        _print_file_result(result, colors, bold, reset, dim, policy)

    if len(results) > 1:
        _print_summary(results, colors, bold, reset, policy)

    print()


def _print_file_result(result: ClassificationResult, colors, b, r, d, policy: Policy):
    """Print classification result for a single file."""
    c = colors.get(result.classification, "")

    print()
    print(f"  File: {result.file_path}")
    print(f"  Size: {format_size(result.file_size)}")
    print(f"  Type: {result.file_type}")
    if result.extraction_method:
        print(f"  Extraction: {result.extraction_method}")

    # Classification box
    tier_label = result.classification.label_for(policy)
    print()
    box_content = f"  CLASSIFICATION: {tier_label.upper()}"
    box_width = max(len(box_content) + 4, 50)
    print(f"  {c}+{'-' * box_width}+{r}")
    padding = ' ' * (box_width - len(box_content) - 2)
    print(f"  {c}|{b}  CLASSIFICATION: {tier_label.upper()}{r}{c}{padding}|{r}")
    print(f"  {c}+{'-' * box_width}+{r}")

    # Findings
    if result.findings:
        print()
        print(f"  Findings ({len(result.findings)}):")
        for finding in sorted(result.findings, key=lambda f: f.tier, reverse=True):
            fc = colors.get(finding.tier, "")
            tier_tag = f"[{finding.tier.label_for(policy).upper()}]"
            detail = f"{finding.description} ({finding.count} occurrences)"
            print(f"    {fc}{tier_tag:<30}{r} {finding.rule_name:<25} {d}{detail}{r}")
            print(f"    {'':30} {'':25} {d}{finding.context}{r}")
    else:
        print()
        print(f"  {d}No specific findings — classified at default tier{r}")

    # Errors
    if result.errors:
        print()
        print("  Errors:")
        for error in result.errors:
            print(f"    - {error}")

    # Handling requirements (from policy)
    requirements = policy.handling_requirements.get(result.classification.name, [])
    if requirements:
        print()
        print(f"  {b}Handling Requirements ({result.classification.label_for(policy)}){r}:")
        for req in requirements:
            print(f"    * {req}")

    print()
    print(f"  {'-' * 66}")


def _print_summary(results: list[ClassificationResult], colors, b, r, policy: Policy):
    """Print summary table for multiple files."""
    tier_counts = {}
    for result in results:
        tier = result.classification
        tier_counts[tier] = tier_counts.get(tier, 0) + 1

    print()
    print(f"  {b}SUMMARY{r}")
    print(f"  {'=' * 50}")

    max_count = max(tier_counts.values()) if tier_counts else 1
    for tier in sorted(tier_counts.keys(), reverse=True):
        count = tier_counts[tier]
        c = colors.get(tier, "")
        bar_len = max(1, int((count / max_count) * 20))
        bar = "#" * bar_len
        files_word = "file" if count == 1 else "files"
        print(f"    {c}{tier.label_for(policy):<30}{r} {bar:<20} {count} {files_word}")

    error_count = sum(1 for r in results if r.errors)
    if error_count:
        print(f"\n  {error_count} file(s) had extraction errors")

    print(f"  {'=' * 50}")


