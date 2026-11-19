"""Classification engine — orchestrates rule evaluation against file content."""
from __future__ import annotations

import csv
import io
import json
import logging
import os
import re

from gatehouse.dlpguard.core.config import Policy, load_policy
from gatehouse.dlpguard.core.extractors import extract_text, get_file_type
from gatehouse.dlpguard.core.models import ClassificationResult, Finding, Tier
from gatehouse.dlpguard.rules import load_rules

logger = logging.getLogger(__name__)

XATTR_NAME = "org.dlpguard.tier"

DEFAULT_TIER_MAP = {
    "PUBLIC": Tier.PUBLIC,
    "INTERNAL": Tier.INTERNAL,
    "CONFIDENTIAL": Tier.CONFIDENTIAL,
    "RESTRICTED": Tier.RESTRICTED,
}

TIER_LABEL_MAP = {v.label.upper(): v for v in Tier}

try:
    import xattr as _xattr_mod
    _HAS_XATTR = True
except ImportError:
    _xattr_mod = None
    _HAS_XATTR = False


def read_xattr(file_path: str) -> Tier | None:
    """Read cached classification tier from file xattr. Returns None if not set."""
    if not _HAS_XATTR:
        return None
    try:
        x = _xattr_mod.xattr(file_path)
        value = x.get(XATTR_NAME)
        if value:
            label = value.decode("utf-8").strip().upper()
            return TIER_LABEL_MAP.get(label)
    except Exception:
        pass
    return None


def write_xattr(file_path: str, tier: Tier) -> bool:
    """Write classification tier to file xattr. Returns True on success."""
    if not _HAS_XATTR:
        return False
    try:
        x = _xattr_mod.xattr(file_path)
        x.set(XATTR_NAME, tier.label.encode("utf-8"))
        logger.debug("Wrote xattr %s=%s on %s", XATTR_NAME, tier.label, file_path)
        return True
    except Exception as e:
        logger.debug("Failed to write xattr on %s: %s", file_path, e)
        return False


def clear_xattr(file_path: str) -> bool:
    """Remove classification xattr from a file. Returns True on success."""
    if not _HAS_XATTR:
        return False
    try:
        x = _xattr_mod.xattr(file_path)
        x.remove(XATTR_NAME)
        return True
    except Exception:
        return False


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

    def classify_file_cached(
        self, file_path: str, use_cache: bool = True, write_tag: bool = True,
    ) -> ClassificationResult:
        """Classify a file with xattr caching.

        If use_cache=True, checks xattr first and returns cached result if available.
        If write_tag=True, writes classification result to xattr after analysis.
        """
        if use_cache:
            cached_tier = read_xattr(file_path)
            if cached_tier is not None:
                logger.info("Using cached classification for %s: %s", file_path, cached_tier.label)
                return ClassificationResult(
                    file_path=file_path,
                    file_type="cached",
                    file_size=os.path.getsize(file_path) if os.path.exists(file_path) else 0,
                    classification=cached_tier,
                    extraction_method="xattr_cache",
                )

        result = self.classify_file(file_path)

        if write_tag:
            write_xattr(file_path, result.classification)

        return result

    def classify_file(self, file_path: str) -> ClassificationResult:
        """Classify a single file. Returns a ClassificationResult."""
        logger.info("Classifying file: %s", file_path)

        # Gather file info
        try:
            file_size = os.path.getsize(file_path)
        except OSError as e:
            return ClassificationResult(
                file_path=file_path,
                file_type="unknown",
                file_size=0,
                classification=self.default_tier,
                errors=[f"Cannot access file: {e}"],
            )

        file_type = get_file_type(file_path)

        # Extract text
        text, extraction_method = extract_text(file_path)

        findings: list[Finding] = []
        errors: list[str] = []

        if extraction_method.startswith("extraction_error"):
            errors.append(f"Text extraction failed: {extraction_method}")
        elif extraction_method == "unsupported_format":
            errors.append("Unsupported file format — classified by metadata only")

        # Run metadata rules (always, regardless of text extraction)
        findings.extend(self._run_metadata_rules(file_path))

        if text:
            text_lower = text.lower()

            # Run regex rules
            findings.extend(self._run_regex_rules(text, text_lower))

            # Run keyword rules
            findings.extend(self._run_keyword_rules(text_lower))

            # Run structure rules
            ext = os.path.splitext(file_path)[1].lower()
            findings.extend(self._run_structure_rules(text, text_lower, ext))

        # Determine final classification
        classification = max(f.tier for f in findings) if findings else self.default_tier

        logger.info(
            "Classification result for %s: %s (%d findings)",
            file_path, classification.label, len(findings),
        )

        return ClassificationResult(
            file_path=file_path,
            file_type=file_type,
            file_size=file_size,
            classification=classification,
            findings=findings,
            errors=errors,
            extraction_method=extraction_method,
        )

    def _run_metadata_rules(self, file_path: str) -> list[Finding]:
        """Run metadata-based rules against filename and path."""
        findings = []
        basename = os.path.basename(file_path).lower()
        full_path_lower = file_path.lower()

        for rule in self.rules:
            if rule.rule_type != "metadata":
                continue

            if not rule.keywords:
                continue

            matched = False
            for keyword in rule.keywords:
                if keyword in basename or keyword in full_path_lower:
                    matched = True
                    break

            if matched:
                findings.append(Finding(
                    rule_name=rule.name,
                    tier=rule.tier,
                    description=rule.description,
                    count=1,
                    context=f"Filename match: {basename}",
                    human_description=rule.human_description,
                ))
                logger.debug("Metadata rule matched: %s on %s", rule.name, basename)

        return findings

    def _run_regex_rules(self, text: str, text_lower: str) -> list[Finding]:
        """Run regex-based rules against extracted text."""
        findings = []

        for rule in self.rules:
            if rule.rule_type != "regex" or not rule.pattern:
                continue

            flags = 0 if rule.case_sensitive else re.IGNORECASE
            matches = list(re.finditer(rule.pattern, text, flags))

            if not matches:
                continue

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
            match_lines = set()
            for m in matches:
                line_num = text[:m.start()].count("\n") + 1
                match_lines.add(line_num)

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
            ))
            logger.debug("Regex rule matched: %s (%d occurrences)", rule.name, len(matches))

        return findings

    def _run_keyword_rules(self, text_lower: str) -> list[Finding]:
        """Run keyword-based rules against lowercased text."""
        findings = []

        for rule in self.rules:
            if rule.rule_type != "keyword" or not rule.keywords:
                continue

            match_count = 0
            matched_keywords = []
            for kw in rule.keywords:
                count = text_lower.count(kw.lower())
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

        # Also check for SQL patterns in any file
        if ext != ".sql" and ("insert into" in text_lower or "create table" in text_lower):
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
                if kw in header:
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
            key_lower = key.lower()
            for kw in rule.keywords:
                if kw.lower() in key_lower:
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
        placeholder_patterns = re.compile(
            r"^(\$\{.*\}|<.*>|\{\{.*\}\}|CHANGE_ME|TODO|xxx+|placeholder|your_.*_here)$",
            re.IGNORECASE,
        )

        matched_keys = []
        for key in all_keys:
            key_lower = key.lower()
            for kw in rule.keywords:
                if kw in key_lower:
                    # Get the value if possible
                    val = self._get_nested_value(data, key)
                    if val and isinstance(val, str) and not placeholder_patterns.match(val):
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

        # Look for CREATE TABLE or INSERT INTO with PII column names
        sql_patterns = re.findall(
            r"(?:create\s+table|insert\s+into)\s+\w+\s*\(([^)]+)\)",
            text_lower,
        )

        matched_columns = []
        for columns_str in sql_patterns:
            for kw in rule.keywords:
                if kw in columns_str:
                    matched_columns.append(kw)

        if matched_columns:
            findings.append(Finding(
                rule_name=rule.name,
                tier=rule.tier,
                description=rule.description,
                count=len(matched_columns),
                context=f"PII columns in SQL structure: {len(matched_columns)} columns",
                human_description=rule.human_description,
            ))

        return findings

    def _has_context(self, text_lower: str, context_keywords: list[str]) -> bool:
        """Check if any of the context keywords appear in the text."""
        return any(kw.lower() in text_lower for kw in context_keywords)
