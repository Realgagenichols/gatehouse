"""Classification engine — orchestrates rule evaluation against file content."""
from __future__ import annotations

import bisect
import contextlib
import csv
import io
import json
import logging
import os
import re
import signal
import threading
import time

from gatehouse.dlpguard.core.config import Policy, load_policy
from gatehouse.dlpguard.core.extractors import extract_text, get_file_type
from gatehouse.dlpguard.core.matching import (
    CODE_EXTENSIONS,
    NOT_SECRET_SUFFIXES,
    count_term,
    filename_matches,
    has_term,
    is_placeholder,
    is_source_code,
    split_identifier,
)
from gatehouse.dlpguard.core.models import ClassificationResult, Finding, Tier
from gatehouse.dlpguard.rules import load_rules

logger = logging.getLogger(__name__)

DEFAULT_TIER_MAP = {
    "PUBLIC": Tier.PUBLIC,
    "INTERNAL": Tier.INTERNAL,
    "CONFIDENTIAL": Tier.CONFIDENTIAL,
    "RESTRICTED": Tier.RESTRICTED,
}

TIER_LABEL_MAP = {v.label.upper(): v for v in Tier}

# How far past a CREATE TABLE / INSERT INTO header to look for the column list.
_SQL_COLUMN_WINDOW = 4000
_SQL_HEADER = re.compile(r"(?:create\s+table|insert\s+into)\s+\w{1,128}\s*\(")


class BudgetExceeded(BaseException):
    """Raised inside classification when the time budget runs out.

    A ``BaseException`` on purpose: extractors and third-party parsers wrap
    their work in ``except Exception``, which must not swallow the deadline.
    It never leaves :meth:`ClassificationEngine.classify_file`.
    """


class _Budget:
    """A wall-clock deadline, checked between rules and enforced by SIGALRM.

    The cooperative :meth:`check` covers every thread. On the main thread of a
    POSIX process (the hook dispatcher) an interval timer also interrupts a
    single long-running step — a pathological user-supplied regex or a slow
    document parser — which no between-steps check could stop.
    """

    def __init__(self, seconds: float | None):
        self.deadline = None if seconds is None else time.monotonic() + max(seconds, 0.0)

    def check(self) -> None:
        if self.deadline is not None and time.monotonic() >= self.deadline:
            raise BudgetExceeded

    @contextlib.contextmanager
    def enforced(self):
        self.check()
        usable = (
            self.deadline is not None
            and hasattr(signal, "setitimer")
            and threading.current_thread() is threading.main_thread()
        )
        if not usable:
            yield
            return

        def _on_alarm(signum, frame):
            raise BudgetExceeded

        previous = signal.signal(signal.SIGALRM, _on_alarm)
        signal.setitimer(signal.ITIMER_REAL, max(self.deadline - time.monotonic(), 0.001))
        try:
            yield
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)


def luhn_check(number: str) -> bool:
    """Validate a number string using the Luhn algorithm."""
    digits = [int(d) for d in number if d.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False

    checksum = 0
    reverse_digits = digits[::-1]
    for i, d in enumerate(reverse_digits):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


class ClassificationEngine:
    """Core engine that classifies files by running detection rules."""

    def __init__(self, policy: Policy | None = None, rules: list | None = None):
        """Initialise the engine.

        Args:
            policy: Optional :class:`Policy` instance. When ``None``, the
                engine calls :func:`load_policy` to discover one from the
                filesystem (or fall back to defaults). The policy drives the
                enabled rule packs, default tier, tier labels, and handling
                requirements used by the report.
            rules: Optional pre-built rule list. When provided it overrides
                the rules that would otherwise come from ``policy``. Useful
                for tests that want a custom rule mix without going through
                the loader.
        """
        if policy is None:
            policy = load_policy()
        self.policy = policy

        if rules is not None:
            self.rules = rules
        else:
            self.rules = load_rules(policy)

        self.default_tier = policy.default_tier

    def classify_file(
        self, file_path: str, budget_seconds: float | None = None,
    ) -> ClassificationResult:
        """Classify a single file from its current content. Never cached.

        ``budget_seconds`` bounds the wall-clock time spent. When it runs out
        the result carries ``budget_exhausted=True`` and whatever was found so
        far; with no budget the scan runs to completion.
        """
        logger.debug("Classifying file: %s", file_path)

        # Rules judge the file the path leads to: a symlink ``notes.txt`` that
        # points at ``.env`` is an env file.
        real_path = os.path.realpath(file_path)

        try:
            file_size = os.path.getsize(real_path)
        except OSError as e:
            return ClassificationResult(
                file_path=file_path,
                file_type="unknown",
                file_size=0,
                classification=self.default_tier,
                errors=[f"Cannot access file: {type(e).__name__}"],
            )

        result = ClassificationResult(
            file_path=file_path,
            file_type="unknown",
            file_size=file_size,
            classification=self.default_tier,
        )
        budget = _Budget(budget_seconds)
        try:
            with budget.enforced():
                self._scan(file_path, real_path, result, budget)
        except BudgetExceeded:
            result.budget_exhausted = True
            result.errors.append("Time budget exhausted — classification incomplete")
            logger.warning("Classification budget exhausted for %s", file_path)

        findings = result.findings
        result.classification = max(f.tier for f in findings) if findings else self.default_tier

        logger.debug(
            "Classification result for %s: %s (%d findings)",
            file_path, result.classification.label, len(findings),
        )
        return result

    def _scan(
        self, file_path: str, real_path: str, result: ClassificationResult, budget: _Budget,
    ) -> None:
        """Run every rule family, appending to ``result`` as it goes."""
        findings = result.findings

        # Metadata rules run first: they need no content and survive extraction failure.
        findings.extend(self._run_metadata_rules(file_path, real_path))
        budget.check()

        result.file_type = get_file_type(real_path)
        text, result.extraction_method = extract_text(real_path)
        budget.check()

        if result.extraction_method.startswith("extraction_error"):
            result.errors.append(f"Text extraction failed: {result.extraction_method}")
        elif result.extraction_method == "unsupported_format":
            result.errors.append("Unsupported file format — classified by metadata only")

        if not text:
            return

        text_lower = text.lower()
        self._run_regex_rules(text, text_lower, is_source_code(real_path), budget, findings)
        self._run_keyword_rules(text_lower, budget, findings)
        ext = os.path.splitext(real_path)[1].lower()
        findings.extend(self._run_structure_rules(text, text_lower, ext))
        budget.check()

    def _run_metadata_rules(self, file_path: str, real_path: str | None = None) -> list[Finding]:
        """Run filename rules against the name as given and the name it resolves to.

        Only the final path component counts — a directory called ``.env`` or
        ``credentials`` says nothing about the files inside it — and keywords
        match whole name parts (see :func:`filename_matches`). Source files and
        templates (``credentials.py``, ``.env.example``, ``id_rsa.pub``) are
        judged by their contents alone.
        """
        findings = []
        candidates = {os.path.basename(file_path).lower()}
        if real_path:
            candidates.add(os.path.basename(real_path).lower())
        basenames = sorted(
            name for name in candidates
            if not is_source_code(name) and not name.endswith(NOT_SECRET_SUFFIXES)
        )

        for rule in self.rules:
            if rule.rule_type != "metadata":
                continue

            if not rule.keywords:
                continue

            matched = next(
                (name for name in basenames
                 if any(filename_matches(name, keyword) for keyword in rule.keywords)),
                None,
            )

            if matched is not None:
                findings.append(Finding(
                    rule_name=rule.name,
                    tier=rule.tier,
                    description=rule.description,
                    count=1,
                    context=f"Filename match: {matched}",
                    human_description=rule.human_description,
                    kind=rule.rule_type,
                ))
                logger.debug("Metadata rule matched: %s on %s", rule.name, matched)

        return findings

    def _run_regex_rules(
        self,
        text: str,
        text_lower: str,
        is_code: bool = False,
        budget: _Budget | None = None,
        findings: list[Finding] | None = None,
    ) -> list[Finding]:
        """Run regex-based rules against extracted text.

        Findings are appended to ``findings`` as each rule completes, so a
        budget interruption keeps what was already found.
        """
        if findings is None:
            findings = []
        newline_offsets: list[int] | None = None

        for rule in self.rules:
            if rule.rule_type != "regex" or not rule.pattern:
                continue

            if budget is not None:
                budget.check()

            flags = 0 if rule.case_sensitive else re.IGNORECASE
            matches = list(re.finditer(rule.pattern, text, flags))

            if not matches:
                continue

            if rule.validator is not None:
                matches = [m for m in matches if rule.validator(m, is_code)]

            # Apply Luhn validation for credit card patterns
            if rule.name.startswith("CREDIT_CARD_"):
                valid_matches = []
                for m in matches:
                    card_digits = re.sub(r"[\s\-]", "", m.group())
                    if luhn_check(card_digits):
                        valid_matches.append(m)
                matches = valid_matches

            if len(matches) < rule.min_matches:
                logger.debug(
                    "Rule %s: %d matches < min_matches %d, skipping",
                    rule.name, len(matches), rule.min_matches,
                )
                continue

            # Check context requirement
            if rule.requires_context and not self._has_context(text_lower, rule.requires_context):
                logger.debug(
                    "Rule %s: %d matches but missing context keywords, skipping",
                    rule.name, len(matches),
                )
                continue

            # Build sanitized context (line numbers only, NO matched content)
            # One pass over the text for all rules; counting newlines before
            # each match was quadratic (1 MB of SSNs took ~15 s).
            if newline_offsets is None:
                newline_offsets = [m.start() for m in re.finditer("\n", text)]
            match_lines = {
                bisect.bisect_left(newline_offsets, m.start()) + 1 for m in matches
            }

            if len(match_lines) <= 5:
                line_info = f"Lines: {', '.join(str(ln) for ln in sorted(match_lines))}"
            else:
                sample = sorted(match_lines)[:3]
                remaining = len(match_lines) - 3
                line_info = (
                    f"Lines: {', '.join(str(ln) for ln in sample)}"
                    f" and {remaining} more"
                )

            findings.append(Finding(
                rule_name=rule.name,
                tier=rule.tier,
                description=rule.description,
                count=len(matches),
                context=line_info,
                human_description=rule.human_description,
                kind=rule.rule_type,
            ))
            logger.debug("Regex rule matched: %s (%d occurrences)", rule.name, len(matches))

        return findings

    def _run_keyword_rules(
        self,
        text_lower: str,
        budget: _Budget | None = None,
        findings: list[Finding] | None = None,
    ) -> list[Finding]:
        """Run keyword-based rules against lowercased text (whole terms only)."""
        if findings is None:
            findings = []

        for rule in self.rules:
            if rule.rule_type != "keyword" or not rule.keywords:
                continue

            if budget is not None:
                budget.check()

            match_count = 0
            matched_keywords = []
            for kw in rule.keywords:
                count = count_term(text_lower, kw)
                if count > 0:
                    match_count += count
                    matched_keywords.append(kw)

            if match_count < rule.min_matches:
                continue

            if not matched_keywords:
                continue

            findings.append(Finding(
                rule_name=rule.name,
                tier=rule.tier,
                description=rule.description,
                count=match_count,
                context=(
                    f"Keywords matched: {len(matched_keywords)}"
                    f" of {len(rule.keywords)} patterns"
                ),
                human_description=rule.human_description,
                kind=rule.rule_type,
            ))
            logger.debug("Keyword rule matched: %s (%d total matches)", rule.name, match_count)

        return findings

    def _run_structure_rules(self, text: str, text_lower: str, ext: str) -> list[Finding]:
        """Run structure-based rules (CSV headers, JSON keys, SQL patterns)."""
        findings = []

        if ext in (".csv", ".tsv"):
            findings.extend(self._check_csv_headers(text, text_lower))
        elif ext == ".json":
            findings.extend(self._check_json_keys(text))
        elif ext in (".yaml", ".yml"):
            findings.extend(self._check_yaml_keys(text))
        elif ext == ".sql":
            findings.extend(self._check_sql_dump(text_lower))

        # Also check for SQL patterns in other data files — but not in source code, where a
        # CREATE TABLE or parameterised INSERT names columns rather than holding anyone's data
        # (live trial, 2026-11-29: an app's team.js was blocked as a "database dump").
        if (ext != ".sql" and ext not in CODE_EXTENSIONS
                and ("insert into" in text_lower or "create table" in text_lower)):
            findings.extend(self._check_sql_dump(text_lower))

        return findings

    def _check_csv_headers(self, text: str, text_lower: str) -> list[Finding]:
        """Check CSV column headers for PII indicators."""
        findings = []
        struct_rules = [r for r in self.rules if r.name == "STRUCT_CSV_PII_HEADERS"]
        if not struct_rules:
            return findings

        rule = struct_rules[0]

        # Parse first line as CSV header
        try:
            first_line = text.split("\n")[0]
            reader = csv.reader(io.StringIO(first_line))
            headers = [h.strip().lower() for h in next(reader)]
        except Exception:
            return findings

        if not rule.keywords:
            return findings

        matched_headers = []
        for header in headers:
            for kw in rule.keywords:
                if has_term(header, kw):
                    matched_headers.append(header)
                    break

        if matched_headers:
            findings.append(Finding(
                rule_name=rule.name,
                tier=rule.tier,
                description=rule.description,
                count=len(matched_headers),
                context=f"PII column headers detected: {len(matched_headers)} columns",
                human_description=rule.human_description,
                kind=rule.rule_type,
            ))

        return findings

    def _check_json_keys(self, text: str) -> list[Finding]:
        """Check JSON keys at any depth for PII indicators."""
        findings = []
        struct_rules = [r for r in self.rules if r.name == "STRUCT_JSON_PII_KEYS"]
        if not struct_rules:
            return findings

        rule = struct_rules[0]

        try:
            data = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            return findings

        all_keys = set()
        self._collect_json_keys(data, all_keys)

        if not rule.keywords:
            return findings

        matched_keys = []
        for key in all_keys:
            key_terms = split_identifier(str(key))
            for kw in rule.keywords:
                if has_term(key_terms, split_identifier(kw)):
                    matched_keys.append(key)
                    break

        if matched_keys:
            findings.append(Finding(
                rule_name=rule.name,
                tier=rule.tier,
                description=rule.description,
                count=len(matched_keys),
                context=f"PII JSON keys detected: {len(matched_keys)} keys",
                human_description=rule.human_description,
                kind=rule.rule_type,
            ))

        return findings

    def _collect_json_keys(self, data, keys: set, depth: int = 0):
        """Recursively collect all keys from a JSON structure."""
        if depth > 20:  # Prevent infinite recursion
            return

        if isinstance(data, dict):
            for key, value in data.items():
                keys.add(key)
                self._collect_json_keys(value, keys, depth + 1)
        elif isinstance(data, list):
            for item in data[:100]:  # Limit list traversal
                self._collect_json_keys(item, keys, depth + 1)

    def _check_yaml_keys(self, text: str) -> list[Finding]:
        """Check YAML keys for secret/credential indicators."""
        findings = []
        struct_rules = [r for r in self.rules if r.name == "STRUCT_YAML_SECRETS"]
        if not struct_rules:
            return findings

        rule = struct_rules[0]

        try:
            import yaml
            data = yaml.safe_load(text)
        except ImportError:
            logger.debug("PyYAML not installed, skipping YAML structure check")
            return findings
        except Exception:
            return findings

        if not isinstance(data, dict):
            return findings

        all_keys = set()
        self._collect_json_keys(data, all_keys)  # Reuse for dicts

        if not rule.keywords:
            return findings

        # Check for secret keys that have non-placeholder values
        matched_keys = []
        for key in all_keys:
            key_lower = str(key).lower()
            for kw in rule.keywords:
                if kw in key_lower:
                    # Get the value if possible
                    val = self._get_nested_value(data, key)
                    if val and isinstance(val, str) and not is_placeholder(val, key=str(key)):
                        matched_keys.append(key)
                    break

        if matched_keys:
            findings.append(Finding(
                rule_name=rule.name,
                tier=rule.tier,
                description=rule.description,
                count=len(matched_keys),
                context=f"Secret keys with values detected: {len(matched_keys)} keys",
                human_description=rule.human_description,
                kind=rule.rule_type,
            ))

        return findings

    def _get_nested_value(self, data, target_key: str):
        """Find a value for a key in a nested dict (first match)."""
        if isinstance(data, dict):
            for key, value in data.items():
                if key == target_key:
                    return value
                result = self._get_nested_value(value, target_key)
                if result is not None:
                    return result
        elif isinstance(data, list):
            for item in data[:50]:
                result = self._get_nested_value(item, target_key)
                if result is not None:
                    return result
        return None

    def _check_sql_dump(self, text_lower: str) -> list[Finding]:
        """Check SQL dump for PII table/column patterns."""
        findings = []
        struct_rules = [r for r in self.rules if r.name == "STRUCT_DB_DUMP"]
        if not struct_rules:
            return findings

        rule = struct_rules[0]

        if not rule.keywords:
            return findings

        # Look for CREATE TABLE or INSERT INTO with PII column names. The
        # column list is sliced out with str.find over a bounded window rather
        # than matched with "[^)]+", which rescans to the end of the text from
        # every unclosed header.
        matched_columns = []
        for header in _SQL_HEADER.finditer(text_lower):
            close = text_lower.find(")", header.end(), header.end() + _SQL_COLUMN_WINDOW)
            if close <= header.end():
                continue
            columns_str = text_lower[header.end():close]
            for kw in rule.keywords:
                if has_term(columns_str, kw):
                    matched_columns.append(kw)

        if matched_columns:
            findings.append(Finding(
                rule_name=rule.name,
                tier=rule.tier,
                description=rule.description,
                count=len(matched_columns),
                context=f"PII columns in SQL structure: {len(matched_columns)} columns",
                human_description=rule.human_description,
                kind=rule.rule_type,
            ))

        return findings

    def _has_context(self, text_lower: str, context_keywords: list[str]) -> bool:
        """Check if any of the context keywords appear in the text."""
        return any(has_term(text_lower, kw) for kw in context_keywords)
