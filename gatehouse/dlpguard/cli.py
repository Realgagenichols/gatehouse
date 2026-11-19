#!/usr/bin/env python3
"""``gatehouse classify`` — what the read guard makes of a file.

Runs the read guard's rules over each file and says whether the guard would
ask before an agent reads it. Rule-based pattern matching only — no AI/LLM;
all analysis is local and deterministic.

Usage:
    gatehouse classify <file1> [file2] ...
    gatehouse classify --details <file>     # also rule ids, policy tier, file type
    gatehouse classify --check <file>       # one JSON line per file, exit 1 if restricted

Every run classifies from the file's current content. The xattr tier cache of
claude-dlp-guard (``--tag`` / ``--show-tags`` / ``--clear-tags``) is gone: a
tag anyone could write was trusted over the content, and a full scan of a
typical file costs a few milliseconds.

Environment variables are listed in ``--help``. Each ``GATEHOUSE_DLP_*`` name
has a pre-suite ``DLPGUARD_*`` spelling that is still read when the new one is
unset. The older ``DC_*`` names are ignored.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys

from gatehouse.dlpguard.core.config import env_setting, load_policy
from gatehouse.dlpguard.core.engine import ClassificationEngine
from gatehouse.dlpguard.core.report import print_report

PROG = "gatehouse classify"

EPILOG = """\
what it prints:
  RESTRICTED         The file holds sensitive data (personal identifiers, card
                     numbers, credentials) or is a secrets file by name. The
                     read guard asks you before an agent reads it.
  MENTIONS ONLY      The file talks about sensitive data ("SSN", "password")
                     but holds none. The read guard does not ask.
  NOTHING SENSITIVE  No sensitive data found. The read guard does not ask.

--check exit codes:
  0  no file holds sensitive data (files that only mention it count as 0)
  1  at least one file is restricted because of data found in it,
     or none of the given paths could be read
  Each JSON line carries "tier" (the policy tier, unchanged by mentions)
  and "restricted_by_values" (what the exit code is based on). The allow
  list is not applied: --check reports what is in the file.

to stop the read guard asking about files you trust, list them in
~/.config/gatehouse/dlp-policy.toml:
  [read_guard]
  allow = ["tests/**", "*.md"]

environment:
  GATEHOUSE_DLP_CONFIG         policy file (default ~/.config/gatehouse/dlp-policy.toml)
  GATEHOUSE_DLP_MAX_FILE_SIZE  largest file to analyse, in bytes (default 52428800)
  GATEHOUSE_DLP_SAMPLE_SIZE    most text to analyse per file, in characters (default 1000000)
  GATEHOUSE_DLP_LOG_LEVEL      DEBUG, INFO, WARNING or ERROR (default WARNING here)
  GATEHOUSE_DLP_LOG_FILE       also write this command's log to a file
"""


def setup_logging():
    """Configure logging from environment variables (warnings and up by default)."""
    level_str = (env_setting("LOG_LEVEL") or "WARNING").upper()
    level = getattr(logging, level_str, logging.WARNING)

    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stderr)]

    log_file = env_setting("LOG_FILE")
    if log_file:
        handlers.append(logging.FileHandler(log_file))

    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=handlers,
    )


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog=PROG,
        description=(
            "Show what the read guard makes of a file: whether it holds sensitive"
            " data, and whether the guard asks you before an agent reads it."
        ),
        epilog=EPILOG,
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
        "--details", "--verbose", "-v",
        action="store_true",
        dest="details",
        help="Also show rule ids, the policy tier and how the file was read",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help=(
            "Machine-readable mode. One JSON line per file; exit 1 if any file"
            " is restricted because of data found in it, 0 otherwise."
        ),
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help=argparse.SUPPRESS,  # accepted for old scripts; there is no cache any more
    )
    return parser.parse_args(argv)


def validate_files(file_paths: list[str]) -> list[str]:
    """Return the readable files as absolute paths; say one line about each other path."""
    valid = []
    for file_path in file_paths:
        if not os.path.exists(file_path):
            problem = "no such file"
        elif not os.path.isfile(file_path):
            problem = "not a file"
        elif not os.access(file_path, os.R_OK):
            problem = "no permission to read"
        else:
            valid.append(os.path.abspath(file_path))
            continue
        print(f"{PROG}: {problem}: {file_path}", file=sys.stderr)
    return valid


def cmd_check(engine: ClassificationEngine, files: list[str], policy):
    """Machine-readable check mode. True if any file is restricted by data found in it."""
    has_restricted = False

    for file_path in files:
        result = engine.classify_file(file_path)
        output = {
            "file": result.file_path,
            "tier": result.classification.label_for(policy),
            "tier_value": int(result.classification),
            "restricted_by_values": result.restricted_by_values,
            "findings_count": len(result.findings),
        }
        print(json.dumps(output))

        if result.restricted_by_values:
            has_restricted = True

    return has_restricted


def cmd_classify(engine: ClassificationEngine, files: list[str], args, policy):
    """Standard classification with report output."""
    results = [engine.classify_file(file_path) for file_path in files]

    use_color = not args.no_color and sys.stdout.isatty()
    print_report(results, use_color=use_color, policy=policy, details=args.details)


def main(argv=None):
    args = parse_args(argv)
    setup_logging()

    valid_files = validate_files(args.files)
    if not valid_files:
        sys.exit(1)

    policy = load_policy()

    engine = ClassificationEngine(policy=policy)

    if args.check:
        has_restricted = cmd_check(engine, valid_files, policy)
        sys.exit(1 if has_restricted else 0)

    cmd_classify(engine, valid_files, args, policy)


if __name__ == "__main__":
    main()
