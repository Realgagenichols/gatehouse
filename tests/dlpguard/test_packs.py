"""Tests for the rule-pack loader — R11 scenarios."""
from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from gatehouse.dlpguard.rules import (
    BUILTIN_PACKS,
    CORE_PACKS,
    DEFAULT_ENABLED,
    INDUSTRY_PACKS,
    PackConfig,
    load_rules,
)

# --- R11 scenario: "Default packs loaded" ---

class TestDefaultPacksLoaded:
    def test_default_loads_core_packs_only(self):
        """GIVEN no policy, WHEN engine initialises, THEN core packs load
        AND industry packs do NOT."""
        rules = load_rules()
        rule_names = {r.name for r in rules}

        # A rule from each core pack must be present.
        assert "SSN_DASHED" in rule_names               # pii
        assert "PRIVATE_KEY" in rule_names              # credentials
        assert "CREDIT_CARD_VISA" in rule_names         # payment_cards
        assert "META_LEGAL_FILE" in rule_names          # files
        assert "STRUCT_CSV_PII_HEADERS" in rule_names   # structure

        # Industry packs must NOT be loaded by default.
        assert "MEDICAL_RECORD_NUM" not in rule_names   # healthcare
        assert "KW_HEALTH_DATA" not in rule_names       # healthcare
        assert "KW_FINANCIAL_REGULATION" not in rule_names  # financial

    def test_default_enabled_matches_core_packs(self):
        assert frozenset(CORE_PACKS) == DEFAULT_ENABLED
        assert set(BUILTIN_PACKS) == set(CORE_PACKS) | set(INDUSTRY_PACKS)

    def test_engine_default_init_uses_core_packs(self):
        """ClassificationEngine() (no policy) uses the default core-pack set."""
        from gatehouse.dlpguard.core.engine import ClassificationEngine
        engine = ClassificationEngine()
        rule_names = {r.name for r in engine.rules}
        assert "SSN_DASHED" in rule_names
        assert "MEDICAL_RECORD_NUM" not in rule_names


# --- R11 scenario: "Pack disabled via config" ---

class TestPackDisabledViaPolicy:
    def test_only_pii_pack_enabled(self):
        """GIVEN policy with enabled_packs={"pii"}, WHEN load_rules runs,
        THEN only pii rules are present."""
        policy = PackConfig(enabled_packs={"pii"})
        rules = load_rules(policy)
        rule_names = {r.name for r in rules}

        # pii rules present
        assert "SSN_DASHED" in rule_names
        assert "KW_PII_IDENTIFIERS" in rule_names

        # rules from any other pack absent
        assert "PRIVATE_KEY" not in rule_names           # credentials
        assert "CREDIT_CARD_VISA" not in rule_names      # payment_cards
        assert "META_LEGAL_FILE" not in rule_names       # files
        assert "STRUCT_CSV_PII_HEADERS" not in rule_names  # structure
        assert "MEDICAL_RECORD_NUM" not in rule_names    # healthcare
        assert "KW_FINANCIAL_REGULATION" not in rule_names  # financial

    def test_industry_pack_can_be_opted_in(self):
        """Enabling an industry pack adds its rules without losing core ones."""
        policy = PackConfig(enabled_packs=set(CORE_PACKS) | {"healthcare"})
        rules = load_rules(policy)
        rule_names = {r.name for r in rules}
        assert "MEDICAL_RECORD_NUM" in rule_names
        assert "KW_HEALTH_DATA" in rule_names
        assert "SSN_DASHED" in rule_names               # core still loaded
        assert "KW_FINANCIAL_REGULATION" not in rule_names  # other industry still off

    def test_empty_enabled_packs_yields_no_builtin_rules(self):
        policy = PackConfig(enabled_packs=set())
        rules = load_rules(policy)
        assert rules == []


# --- R11 scenario: "Extra directory pack loaded" ---

class TestExtraRuleDirectory:
    @pytest.fixture
    def custom_pack_dir(self, tmp_path: Path) -> Path:
        """Write a tiny custom rule pack to a temp directory and return the path."""
        pack_dir = tmp_path / "custom-rules"
        pack_dir.mkdir()
        (pack_dir / "my_rules.py").write_text(textwrap.dedent('''
            from gatehouse.dlpguard.core.models import DetectionRule, Tier

            RULES = [
                DetectionRule(
                    name="CUSTOM_TEST_RULE",
                    tier=Tier.RESTRICTED,
                    rule_type="keyword",
                    description="Custom org-specific marker",
                    keywords=["acme-secret-marker"],
                    human_description="Acme custom marker",
                ),
            ]
        '''))
        return pack_dir

    def test_extra_dir_rules_loaded_alongside_builtin(self, custom_pack_dir: Path):
        """GIVEN policy with extra_rule_dirs pointing at a directory
        with my_rules.py, WHEN engine initialises,
        THEN those rules load alongside built-in packs."""
        policy = PackConfig(extra_rule_dirs=[custom_pack_dir])
        rules = load_rules(policy)
        rule_names = {r.name for r in rules}

        assert "CUSTOM_TEST_RULE" in rule_names
        # Built-in core rules still load.
        assert "SSN_DASHED" in rule_names
        assert "PRIVATE_KEY" in rule_names

    def test_missing_extra_dir_does_not_crash(self, tmp_path: Path):
        missing = tmp_path / "does-not-exist"
        policy = PackConfig(extra_rule_dirs=[missing])
        rules = load_rules(policy)
        # Built-in rules still load.
        assert any(r.name == "SSN_DASHED" for r in rules)

    def test_extra_dir_with_no_rules_is_noop(self, tmp_path: Path):
        empty_dir = tmp_path / "empty"
        empty_dir.mkdir()
        policy = PackConfig(extra_rule_dirs=[empty_dir])
        rules = load_rules(policy)
        # Built-in rules still load.
        assert any(r.name == "SSN_DASHED" for r in rules)

    def test_malformed_extra_pack_skipped(self, tmp_path: Path):
        """A pack file with a syntax error or missing RULES export should be
        skipped without crashing the loader; built-in rules still load."""
        bad_dir = tmp_path / "bad-rules"
        bad_dir.mkdir()
        # Syntax error
        (bad_dir / "broken.py").write_text("this is not valid python !!!\n")
        # Missing RULES export
        (bad_dir / "no_rules.py").write_text("X = 1\n")
        policy = PackConfig(extra_rule_dirs=[bad_dir])
        rules = load_rules(policy)
        assert any(r.name == "SSN_DASHED" for r in rules)


# --- R11 robustness: typo in enabled_packs ---

class TestUnknownPackName:
    def test_unknown_pack_logs_warning(self, caplog):
        """A typo in enabled_packs should produce a warning, not silent skip."""
        import logging
        with caplog.at_level(logging.WARNING, logger="gatehouse.dlpguard.rules"):
            policy = PackConfig(enabled_packs={"pii", "healthcaree"})
            load_rules(policy)
        assert any("healthcaree" in r.message for r in caplog.records)
