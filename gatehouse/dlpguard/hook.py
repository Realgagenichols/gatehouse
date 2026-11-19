#!/usr/bin/env python3
"""PreToolUse hook for Claude Code — classifies files before Read operations.

When Claude attempts to read a file, this hook:
1. Checks for a cached classification xattr (fast path)
2. If no cache, runs the full classification engine
3. If the file is classified as RESTRICTED:
   - First attempt: blocks with a visible warning
   - Second attempt (same session): allows it (user was already warned)

This gives the user a visible warning while allowing them to override
by simply telling Claude to proceed.
"""

import hashlib
import json
import logging
import os
import sys
import tempfile

# Add the plugin root to sys.path so we can import the dlpguard package
PLUGIN_ROOT = os.environ.get(
    "CLAUDE_PLUGIN_ROOT",
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
)
sys.path.insert(0, PLUGIN_ROOT)

LOG_FILE = os.path.expanduser("~/.claude/logs/dlpguard.log")
OVERRIDE_DIR = os.path.join(tempfile.gettempdir(), "dlpguard-overrides")


def setup_logging():
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    level = getattr(
        logging,
        os.environ.get("DLPGUARD_LOG_LEVEL", "INFO").upper(),
        logging.INFO,
    )
    logging.basicConfig(
        filename=LOG_FILE,
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )


def _override_key(session_id, file_path):
    """Generate a unique key for session + file override tracking."""
    raw = f"{session_id}:{os.path.realpath(file_path)}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _has_override(session_id, file_path):
    """Check if this file was already warned about in this session."""
    key = _override_key(session_id, file_path)
    return os.path.exists(os.path.join(OVERRIDE_DIR, key))


def _set_override(session_id, file_path):
    """Mark that the user has been warned about this file in this session."""
    os.makedirs(OVERRIDE_DIR, exist_ok=True)
    key = _override_key(session_id, file_path)
    with open(os.path.join(OVERRIDE_DIR, key), "w") as f:
        f.write(file_path)


DETAILS_XATTR = "org.dlpguard.tier.details"


def _finding_description(finding):
    """Resolve the user-facing description for a finding.

    Prefers the rule's ``human_description`` (set in the rule pack) and falls
    back to the more terse ``description`` used internally for logs.
    """
    human = getattr(finding, "human_description", "") or ""
    if human:
        return human
    return finding.description


def _format_findings(findings):
    """Convert findings into human-friendly bullet points and a one-line summary."""
    if not findings:
        return "  - Sensitive data indicators detected", "sensitive data detected"
    descriptions = []
    short_names = []
    seen = set()
    for f in findings:
        desc = _finding_description(f)
        if desc not in seen:
            seen.add(desc)
            short_names.append(desc)
            if f.count > 1:
                descriptions.append(f"{desc} ({f.count} occurrences)")
            else:
                descriptions.append(desc)
    bullets = "\n".join(f"  - {d}" for d in descriptions[:8])
    oneliner = "contains " + ", ".join(short_names[:4])
    if len(short_names) > 4:
        oneliner += ", and more"
    return bullets, oneliner


def _write_details_cache(file_path, details):
    """Cache the human-friendly details string as an xattr."""
    try:
        import xattr
        x = xattr.xattr(file_path)
        x.set(DETAILS_XATTR, details.encode("utf-8"))
    except Exception:
        pass


def _read_details_cache(file_path):
    """Read cached details string from xattr."""
    try:
        import xattr
        x = xattr.xattr(file_path)
        value = x.get(DETAILS_XATTR)
        if value:
            return value.decode("utf-8")
    except Exception:
        pass
    return "  - Sensitive data indicators detected (run `python -m dlpguard.cli` for details)"


def main():
    setup_logging()
    logger = logging.getLogger("classify_hook")

    try:
        raw_input = sys.stdin.read()
        input_data = json.loads(raw_input)
    except (json.JSONDecodeError, Exception) as e:
        logger.error("Failed to parse hook input: %s", e)
        sys.exit(0)

    tool_name = input_data.get("tool_name", "")
    tool_input = input_data.get("tool_input", {})
    file_path = tool_input.get("file_path", "")
    session_id = input_data.get("session_id", "unknown")

    if tool_name != "Read" or not file_path:
        sys.exit(0)

    if not os.path.isfile(file_path):
        sys.exit(0)

    # Skip files inside the plugin/install directories (avoid flagging our own source)
    try:
        real_file = os.path.realpath(file_path)
        skip_dirs = [
            os.path.realpath(PLUGIN_ROOT),
            os.path.realpath(os.path.expanduser("~/.claude/claude-dlp-guard")),
        ]
        for skip_dir in skip_dirs:
            if real_file.startswith(skip_dir + os.sep) or real_file == skip_dir:
                sys.exit(0)
    except Exception:
        pass

    logger.info("Classifying file before read: %s", file_path)

    try:
        from gatehouse.dlpguard.core.config import load_policy
        from gatehouse.dlpguard.core.engine import ClassificationEngine, read_xattr, write_xattr
        from gatehouse.dlpguard.core.models import Tier

        policy = load_policy()

        # Determine classification (xattr cache or full scan)
        cached_tier = read_xattr(file_path)
        if cached_tier is not None:
            tier = cached_tier
            cached = _read_details_cache(file_path)
            if ":::" in cached:
                details, oneliner = cached.rsplit(":::", 1)
            else:
                details = cached
                oneliner = "sensitive data detected"
            logger.info(
                "Cached classification for %s: %s",
                file_path, tier.label_for(policy),
            )
        else:
            engine = ClassificationEngine(policy=policy)
            result = engine.classify_file(file_path)
            write_xattr(file_path, result.classification)
            tier = result.classification
            restricted_findings = [f for f in result.findings if f.tier == Tier.RESTRICTED]
            details, oneliner = _format_findings(restricted_findings)
            if tier == Tier.RESTRICTED:
                _write_details_cache(file_path, details + "\n:::" + oneliner)
            logger.info(
                "Classified %s as %s (%d findings)",
                file_path, tier.label_for(policy), len(result.findings),
            )

        if tier != Tier.RESTRICTED:
            sys.exit(0)

        # RESTRICTED file — check if user was already warned this session
        if _has_override(session_id, file_path):
            logger.info(
                "Override exists for %s in session %s, allowing read",
                file_path, session_id,
            )
            sys.exit(0)

        # First attempt — block with warning, set override for next attempt
        _set_override(session_id, file_path)
        basename = os.path.basename(file_path)
        tier_label = tier.label_for(policy)
        tier_label_upper = tier_label.upper()

        # Pure stderr + exit 2 — this is what works for showing warnings
        warning = (
            f"{tier_label_upper} FILE BLOCKED: {basename}\n"
            "\n"
            "Detected:\n"
            f"{details}\n"
            "\n"
            f"Classified as {tier_label} per your organization's data classification "
            "policy. Files at this tier should not be input into AI tools unless "
            "your organization has specifically approved that workflow.\n"
            "\n"
            "You MUST include the specific findings above when telling the "
            "user why this file was blocked, such as \"likely contains Social "
            "Security Numbers and credit card numbers\". "
            f"For example: \"{basename} — {oneliner}\"\n"
            "In the example the oneliner is a concise summary of the findings,"
            " such as \"likely contains Social Security Numbers and credit "
            "card numbers\"."
            "After listing ALL blocked files with their findings, STOP and "
            "ask the user once: "
            "\"Would you like me to proceed with reading these files?\"\n"
            "WAIT for the user to respond. If confirmed, retry — it will be "
            "allowed on the second attempt."
        )

        print(warning, file=sys.stderr)
        sys.exit(2)

    except ImportError as e:
        logger.error("Import error (dependencies may not be installed): %s", e)
        sys.exit(0)
    except Exception as e:
        logger.error("Classification error for %s: %s", file_path, e)
        sys.exit(0)


if __name__ == "__main__":
    main()
