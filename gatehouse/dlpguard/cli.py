#!/usr/bin/env python3
"""Data classification CLI tool.

Classifies files into a 4-tier data classification policy using rule-based
pattern matching. No AI/LLM is used — all analysis is local and deterministic.

Usage:
    python -m dlpguard.cli <file1> [file2] [file3] ...
    python -m dlpguard.cli --check <file>          # Machine-readable, exit 1 if restricted
    python -m dlpguard.cli --tag <file1> [file2]   # Classify and write xattr tags
    python -m dlpguard.cli --show-tags <file>      # Show existing xattr tags
    python -m dlpguard.cli --clear-tags <file>     # Remove xattr tags

Environment Variables:
    DLPGUARD_MAX_FILE_SIZE - Max file size to analyze in bytes (default: 52428800 = 50MB)
    DLPGUARD_SAMPLE_SIZE   - Max text sample size in chars (default: 1000000 = 1M chars)
    DLPGUARD_LOG_LEVEL     - Logging level: DEBUG, INFO, WARNING, ERROR (default: INFO)
    DLPGUARD_LOG_FILE      - Log file path (default: stderr only)
    DLPGUARD_CONFIG        - Path to policy.toml (default: ~/.config/dlpguard/policy.toml)

The default tier is configured in policy.toml under [engine] default_tier = "...".

Note: legacy ``DC_*`` env vars (``DC_MAX_FILE_SIZE``, ``DC_SAMPLE_SIZE``,
``DC_LOG_LEVEL``, ``DC_LOG_FILE``, ``DC_DEFAULT_TIER``) are deprecated and
silently ignored. Use the ``DLPGUARD_*`` equivalents above.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys

from gatehouse.dlpguard.core.config import load_policy
from gatehouse.dlpguard.core.engine import ClassificationEngine, clear_xattr, read_xattr
from gatehouse.dlpguard.core.models import Tier
from gatehouse.dlpguard.core.report import print_report


def setup_logging():
    """Configure logging from environment variables."""
    level_str = os.environ.get("DLPGUARD_LOG_LEVEL", "INFO").upper()
    level = getattr(logging, level_str, logging.INFO)

    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stderr)]

    log_file = os.environ.get("DLPGUARD_LOG_FILE")
    if log_file:
        handlers.append(logging.FileHandler(log_file))

    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=handlers,
    )


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="gatehouse classify",
        description="Classify files into a 4-tier data classification policy.",
        epilog=(
            "Classification tiers (highest to lowest):\n"
            "  Restricted    - Customer data, PII, NPI, CHD, ePHI, credentials\n"
            "  Confidential  - Internal sensitive comms, legal, employee PII, IP\n"
            "  Internal      - Internal company data, policies, design docs\n"
            "  Public        - Press releases, open source, public reports\n"
            "\n"
            "Tier labels and per-tier handling text are configurable via\n"
            "policy.toml — see DLPGUARD_CONFIG.\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "files",
        nargs="+",
        help="File path(s) to classify",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help=(
            "Machine-readable mode. Output JSON, exit 1 if any file is RESTRICTED,"
            " 0 otherwise. Also writes xattr tag."
        ),
    )
    parser.add_argument(
        "--tag",
        action="store_true",
        help="Classify files and write classification as xattr tag",
    )
    parser.add_argument(
        "--show-tags",
        action="store_true",
        help="Show existing xattr classification tags without re-classifying",
    )
    parser.add_argument(
        "--clear-tags",
        action="store_true",
        help="Remove xattr classification tags from files",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Skip xattr cache, force re-classification",
    )
    return parser.parse_args(argv)


def validate_files(file_paths: list[str]) -> list[str]:
    """Validate file paths and return list of valid absolute paths."""
    logger = logging.getLogger(__name__)
    valid = []
    for file_path in file_paths:
        if not os.path.exists(file_path):
            logger.error("File not found: %s", file_path)
            print(f"Error: File not found: {file_path}", file=sys.stderr)
            continue
        if not os.path.isfile(file_path):
            logger.error("Not a file: %s", file_path)
            print(f"Error: Not a file: {file_path}", file=sys.stderr)
            continue
        if not os.access(file_path, os.R_OK):
            logger.error("Permission denied: %s", file_path)
            print(f"Error: Permission denied: {file_path}", file=sys.stderr)
            continue
        valid.append(os.path.abspath(file_path))
    return valid


def cmd_show_tags(files: list[str], policy):
    """Show existing xattr classification tags."""
    for file_path in files:
        tier = read_xattr(file_path)
        if tier is not None:
            print(f"{file_path}: {tier.label_for(policy)}")
        else:
            print(f"{file_path}: (no tag)")


def cmd_clear_tags(files: list[str]):
    """Remove xattr classification tags."""
    for file_path in files:
        if clear_xattr(file_path):
            print(f"{file_path}: tag removed")
        else:
            print(f"{file_path}: no tag to remove")


def cmd_check(engine: ClassificationEngine, files: list[str], no_cache: bool, policy):
    """Machine-readable check mode. Exit 1 if any file is RESTRICTED."""
    has_restricted = False

    for file_path in files:
        result = engine.classify_file_cached(
            file_path,
            use_cache=not no_cache,
            write_tag=True,
        )
        output = {
            "file": result.file_path,
            "tier": result.classification.label_for(policy),
            "tier_value": int(result.classification),
            "findings_count": len(result.findings),
        }
        print(json.dumps(output))

        if result.classification == Tier.RESTRICTED:
            has_restricted = True

    return has_restricted


def cmd_classify(engine: ClassificationEngine, files: list[str], args, policy):
    """Standard classification with report output."""
    results = []
    for file_path in files:
        if args.tag:
            result = engine.classify_file_cached(
                file_path,
                use_cache=not args.no_cache,
                write_tag=True,
            )
        elif args.no_cache:
            result = engine.classify_file(file_path)
        else:
            result = engine.classify_file_cached(
                file_path,
                use_cache=True,
                write_tag=False,
            )
        results.append(result)

    use_color = not args.no_color and sys.stdout.isatty()
    print_report(results, use_color=use_color, policy=policy)


def main(argv=None):
    args = parse_args(argv)
    setup_logging()

    valid_files = validate_files(args.files)
    if not valid_files:
        print("Error: No valid files to classify.", file=sys.stderr)
        sys.exit(1)

    policy = load_policy()

    # Tag management commands (no engine needed)
    if args.show_tags:
        cmd_show_tags(valid_files, policy)
        return

    if args.clear_tags:
        cmd_clear_tags(valid_files)
        return

    engine = ClassificationEngine(policy=policy)

    if args.check:
        has_restricted = cmd_check(engine, valid_files, args.no_cache, policy)
        sys.exit(1 if has_restricted else 0)

    cmd_classify(engine, valid_files, args, policy)


if __name__ == "__main__":
    main()
