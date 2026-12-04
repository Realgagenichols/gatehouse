"""What ``gatehouse classify`` prints.

The report says what gatehouse does with a file — whether the read guard asks
before an agent reads it — and why, in the words the read guard itself uses.
Rule ids, policy tiers and extraction details are internals: they appear only
with ``details=True`` (``--details``).
"""
from __future__ import annotations

import os

from gatehouse.dlpguard.core.allow import match_allow
from gatehouse.dlpguard.core.config import Policy, load_policy
from gatehouse.dlpguard.core.models import ClassificationResult, Finding, Tier

# In auto, dontAsk and bypass-permissions modes Claude Code cannot show a question, so the
# read guard blocks there instead (docs/design/claude-code-hooks-facts.md).
ASKS = ("The read guard asks you before an agent reads this file"
        " (where Claude Code can't ask, it blocks).")
MENTIONS_ONLY = "Mentions sensitive data but contains none — the read guard does not ask."
NOTHING_FOUND = "No sensitive data found."
DEFAULT_RESTRICTED = (
    "Nothing recognised, and your policy treats such files as restricted"
    " — the read guard asks."
)

RED = "\033[91m"
GREEN = "\033[92m"
BOLD = "\033[1m"
RESET = "\033[0m"
DIM = "\033[2m"

_BOX_WIDTH = 50


def format_size(size_bytes: int) -> str:
    """Format file size in human-readable form."""
    for unit in ("B", "KB", "MB", "GB"):
        if size_bytes < 1024:
            return f"{size_bytes:.1f} {unit}" if unit != "B" else f"{size_bytes} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.1f} TB"


def display_path(path: str) -> str:
    """``~/…`` for paths under the home directory, unchanged otherwise."""
    home = os.path.expanduser("~")
    if home not in ("", "~", "/") and (path == home or path.startswith(home + os.sep)):
        return "~" + path[len(home):]
    return path


def _finding_line(finding: Finding) -> str:
    line = f"{finding.count}× {finding.human_description or finding.description}"
    if finding.context.startswith("Lines: "):
        lines = finding.context[len("Lines: "):]
        line += f" — {'lines' if ',' in lines else 'line'} {lines}"
    return line


def print_report(
    results: list[ClassificationResult],
    use_color: bool = True,
    policy: Policy | None = None,
    details: bool = False,
):
    """Print one block per file, and a one-line count when there are several.

    ``policy`` supplies tier labels, the allow list and any handling notes the
    user wrote. When omitted, :func:`load_policy` is called.
    """
    if policy is None:
        policy = load_policy()

    asked = 0
    for result in results:
        asked += _print_file_result(result, use_color, policy, details)

    if len(results) > 1:
        print()
        passed = len(results) - asked
        print(f"  {len(results)} files: the read guard steps in for {asked};"
              f" {passed} {'passes' if passed == 1 else 'pass'} without a question.")
    print()


def _print_file_result(
    result: ClassificationResult, use_color: bool, policy: Policy, details: bool,
) -> bool:
    """Print one file's block. Returns True when the read guard would ask about it."""
    b, r, d = (BOLD, RESET, DIM) if use_color else ("", "", "")
    restricted = [f for f in result.findings if f.tier == Tier.RESTRICTED]
    found = [f for f in restricted if not f.is_mention]
    mentioned = [f for f in restricted if f.is_mention]
    allowed_by = match_allow(result.file_path, policy.read_allow)

    asks = result.restricted_by_values
    if asks:
        headline, colour = Tier.RESTRICTED.label_for(policy).upper(), RED
        sentence = ASKS if found else DEFAULT_RESTRICTED
    elif mentioned:
        headline, sentence, colour = "MENTIONS ONLY", MENTIONS_ONLY, GREEN
    else:
        headline, sentence, colour = "NOTHING SENSITIVE", NOTHING_FOUND, GREEN
    if asks and allowed_by is not None:
        sentence = f"On your allow list ({allowed_by}) — the read guard does not ask."
    c = colour if use_color else ""

    print()
    print(f"  {display_path(result.file_path)}  {d}({format_size(result.file_size)}){r}")
    # Padding is computed on the plain text; colour codes go around it.
    inner = f"  {headline}".ljust(max(_BOX_WIDTH, len(headline) + 4))
    edge = f"+{'-' * len(inner)}+"
    print(f"  {c}{edge}{r}")
    print(f"  {c}|{b}{inner}{r}{c}|{r}")
    print(f"  {c}{edge}{r}")
    print(f"  {sentence}")

    if found:
        print()
        print("  Found:")
        for finding in found:
            print(f"    {_finding_line(finding)}")
    if mentioned:
        print()
        print("  Mentioned, not found:")
        for finding in mentioned:
            print(f"    {_finding_line(finding)}")

    if result.errors:
        print()
        print("  Could not read all of this file:")
        for error in result.errors:
            print(f"    - {error}")

    # Handling notes the user wrote into their policy (none by default). They
    # are about Restricted *data*, so a file that only mentions it gets none.
    notes_tier = result.classification
    if notes_tier == Tier.RESTRICTED and not asks:
        notes_tier = None
    notes = policy.handling_requirements.get(notes_tier.name, []) if notes_tier else []
    if notes:
        print()
        print("  From your policy:")
        for note in notes:
            print(f"    * {note}")

    if details:
        _print_details(result, policy, d, r)

    return asks and allowed_by is None


def _print_details(result: ClassificationResult, policy: Policy, d: str, r: str) -> None:
    """The internals: policy tier, file type, extraction, every rule that fired."""
    print()
    print(f"  {d}Details{r}")
    print(f"    Policy tier: {result.classification.label_for(policy)}")
    print(f"    Type: {result.file_type}")
    if result.extraction_method:
        print(f"    Read as: {result.extraction_method}")
    for finding in sorted(result.findings, key=lambda f: f.tier, reverse=True):
        print(
            f"    {finding.rule_name} [{finding.tier.label_for(policy)}, {finding.kind}]"
            f" ×{finding.count} — {finding.context}",
        )
