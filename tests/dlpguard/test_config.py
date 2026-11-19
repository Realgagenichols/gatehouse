"""Tests for the policy config loader — R12 scenarios."""
from __future__ import annotations

import logging
import textwrap
from pathlib import Path

from gatehouse.dlpguard.core.config import (
    DEFAULT_HANDLING_REQUIREMENTS,
    DEFAULT_TIER_LABELS,
    Policy,
    _default_policy,
    load_policy,
)
from gatehouse.dlpguard.core.engine import ClassificationEngine
from gatehouse.dlpguard.core.models import Tier
from gatehouse.dlpguard.core.report import print_report

# --- R12 scenario: "No config file" ---

class TestNoConfigFile:
    def test_missing_path_returns_defaults(self, tmp_path: Path):
        """GIVEN no config file at path, WHEN load_policy runs,
        THEN defaults apply and no error is raised."""
        missing = tmp_path / "nope.toml"
        policy = load_policy(missing)
        defaults = _default_policy()
        assert policy.tier_labels == defaults.tier_labels
        assert policy.handling_requirements == defaults.handling_requirements
        assert policy.default_tier == defaults.default_tier
        assert policy.enabled_packs == defaults.enabled_packs
        assert policy.extra_rule_dirs == defaults.extra_rule_dirs

    def test_engine_with_no_args_still_works(self):
        """Backward compat: ClassificationEngine() with no args MUST work."""
        engine = ClassificationEngine()
        # Default tier from default policy.
        assert engine.default_tier == Tier.CONFIDENTIAL
        # Core rules loaded.
        assert any(r.name == "SSN_DASHED" for r in engine.rules)

    def test_default_policy_factory_independent(self):
        """Mutating one default Policy must not affect the next call."""
        a = _default_policy()
        a.tier_labels["RESTRICTED"] = "MUTATED"
        a.handling_requirements["RESTRICTED"].append("EXTRA")
        a.enabled_packs.add("financial")
        b = _default_policy()
        assert b.tier_labels["RESTRICTED"] == DEFAULT_TIER_LABELS["RESTRICTED"]
        assert "EXTRA" not in b.handling_requirements["RESTRICTED"]
        assert "financial" not in b.enabled_packs


# --- R12 scenario: "Override tier label" ---

class TestTierLabelOverride:
    def test_label_override_loads_into_policy(self, tmp_path: Path):
        """A [tiers] entry sets a custom label on the loaded Policy."""
        cfg = tmp_path / "policy.toml"
        cfg.write_text(textwrap.dedent('''
            [tiers]
            RESTRICTED = "Top Secret"
        ''').strip() + "\n")
        policy = load_policy(cfg)
        assert policy.tier_labels["RESTRICTED"] == "Top Secret"
        # Other tiers untouched.
        assert policy.tier_labels["PUBLIC"] == DEFAULT_TIER_LABELS["PUBLIC"]

    def test_tier_label_for_uses_policy(self):
        policy = Policy(tier_labels={**DEFAULT_TIER_LABELS, "RESTRICTED": "Top Secret"})
        assert Tier.RESTRICTED.label_for(policy) == "Top Secret"
        # Default property unchanged.
        assert Tier.RESTRICTED.label == "Restricted"

    def test_report_renders_custom_label(self, tmp_path: Path, capsys):
        """End-to-end: classify a sensitive file, render report with override,
        verify custom label appears in output."""
        cfg = tmp_path / "policy.toml"
        cfg.write_text(textwrap.dedent('''
            [tiers]
            RESTRICTED = "Top Secret"
        ''').strip() + "\n")
        policy = load_policy(cfg)

        # Build a sensitive file and classify it.
        target = tmp_path / "leak.txt"
        target.write_text("John Doe SSN: 123-45-6789\nJane SSN: 987-65-4321\n")
        engine = ClassificationEngine(policy=policy)
        result = engine.classify_file(str(target))
        assert result.classification == Tier.RESTRICTED

        print_report([result], use_color=False, policy=policy)
        out = capsys.readouterr().out
        assert "TOP SECRET" in out
        # Default label must NOT appear in classification box.
        assert "CLASSIFICATION: RESTRICTED" not in out

    def test_unknown_tier_logs_warning(self, tmp_path: Path, caplog):
        cfg = tmp_path / "policy.toml"
        cfg.write_text('[tiers]\nFAKE_TIER = "Nope"\n')
        with caplog.at_level(logging.WARNING, logger="gatehouse.dlpguard.core.config"):
            policy = load_policy(cfg)
        assert any("FAKE_TIER" in r.message for r in caplog.records)
        # Defaults intact.
        assert policy.tier_labels["RESTRICTED"] == DEFAULT_TIER_LABELS["RESTRICTED"]


# --- R12 scenario: "Override handling messages" ---

class TestHandlingMessagesOverride:
    def test_handling_warnings_override_loads(self, tmp_path: Path):
        cfg = tmp_path / "policy.toml"
        cfg.write_text(textwrap.dedent('''
            [tiers.handling.RESTRICTED]
            warnings = ["Custom warning A", "Custom warning B"]
        ''').strip() + "\n")
        policy = load_policy(cfg)
        assert policy.handling_requirements["RESTRICTED"] == [
            "Custom warning A",
            "Custom warning B",
        ]
        # Other tiers' handling intact.
        assert policy.handling_requirements["PUBLIC"] == \
            DEFAULT_HANDLING_REQUIREMENTS["PUBLIC"]

    def test_report_renders_custom_handling(self, tmp_path: Path, capsys):
        cfg = tmp_path / "policy.toml"
        cfg.write_text(textwrap.dedent('''
            [tiers.handling.RESTRICTED]
            warnings = ["Custom sensitive warning text 12345"]
        ''').strip() + "\n")
        policy = load_policy(cfg)

        target = tmp_path / "leak.txt"
        target.write_text("SSN: 123-45-6789\nSSN: 987-65-4321\n")
        engine = ClassificationEngine(policy=policy)
        result = engine.classify_file(str(target))

        print_report([result], use_color=False, policy=policy)
        out = capsys.readouterr().out
        assert "Custom sensitive warning text 12345" in out
        # The original default handling text MUST NOT leak through.
        assert "Must NOT be input into any AI tool under any circumstances" not in out


# --- R12 scenario: "Malformed config" ---

class TestMalformedConfig:
    def test_malformed_toml_falls_back_to_defaults(self, tmp_path: Path, caplog):
        cfg = tmp_path / "policy.toml"
        cfg.write_text("not valid toml ===\n[broken\n")
        with caplog.at_level(logging.WARNING, logger="gatehouse.dlpguard.core.config"):
            policy = load_policy(cfg)
        # Defaults applied
        defaults = _default_policy()
        assert policy.tier_labels == defaults.tier_labels
        assert policy.handling_requirements == defaults.handling_requirements
        assert policy.enabled_packs == defaults.enabled_packs
        # Warning logged
        assert any(
            "Failed to parse policy config" in r.message
            for r in caplog.records
        )


# --- R12: env var DLPGUARD_CONFIG resolution ---

class TestEnvVarConfig:
    def test_dlpguard_config_env_var_used(self, tmp_path: Path, monkeypatch):
        cfg = tmp_path / "policy.toml"
        cfg.write_text('[tiers]\nRESTRICTED = "Env Override"\n')
        monkeypatch.setenv("DLPGUARD_CONFIG", str(cfg))
        policy = load_policy()
        assert policy.tier_labels["RESTRICTED"] == "Env Override"

    def test_missing_env_path_falls_back(self, tmp_path: Path, monkeypatch):
        monkeypatch.setenv("DLPGUARD_CONFIG", str(tmp_path / "missing.toml"))
        policy = load_policy()
        assert policy.tier_labels == _default_policy().tier_labels


# --- R12: rules table integration ---

class TestRulesTable:
    def test_enabled_packs_override(self, tmp_path: Path):
        cfg = tmp_path / "policy.toml"
        cfg.write_text(textwrap.dedent('''
            [rules]
            enabled = ["pii"]
        ''').strip() + "\n")
        policy = load_policy(cfg)
        assert policy.enabled_packs == {"pii"}

        engine = ClassificationEngine(policy=policy)
        rule_names = {r.name for r in engine.rules}
        assert "SSN_DASHED" in rule_names
        assert "PRIVATE_KEY" not in rule_names

    def test_default_tier_override(self, tmp_path: Path):
        cfg = tmp_path / "policy.toml"
        cfg.write_text(textwrap.dedent('''
            [engine]
            default_tier = "PUBLIC"
        ''').strip() + "\n")
        policy = load_policy(cfg)
        assert policy.default_tier == Tier.PUBLIC

    def test_unknown_default_tier_logs_warning(self, tmp_path: Path, caplog):
        cfg = tmp_path / "policy.toml"
        cfg.write_text('[engine]\ndefault_tier = "BOGUS"\n')
        with caplog.at_level(logging.WARNING, logger="gatehouse.dlpguard.core.config"):
            policy = load_policy(cfg)
        assert any("BOGUS" in r.message for r in caplog.records)
        # Default kept.
        assert policy.default_tier == _default_policy().default_tier


# --- Env var rename: deprecated DC_* vars are silently ignored ---

class TestDeprecatedEnvVarsIgnored:
    """Old DC_* env vars MUST be silently ignored after the env-var rename.

    This guards against silent misinterpretation — for example,
    `DC_DEFAULT_TIER=CONFIDENTIAL` would have meant value=2 under the old
    naming but means value=3 under the new naming. Honoring the old var
    after the rename would change the effective default tier.
    """

    def test_dc_default_tier_is_ignored(self, monkeypatch):
        """GIVEN DC_DEFAULT_TIER=PUBLIC in env, WHEN load_policy runs,
        THEN the default tier is the policy default, NOT Public."""
        monkeypatch.setenv("DC_DEFAULT_TIER", "PUBLIC")
        # Point DLPGUARD_CONFIG at a non-existent file so the loader uses
        # built-in defaults (no user policy.toml interferes).
        monkeypatch.setenv("DLPGUARD_CONFIG", "/nonexistent/dlpguard-test.toml")
        policy = load_policy()
        # Default policy tier — NOT Tier.PUBLIC, which the old var would force.
        assert policy.default_tier == _default_policy().default_tier
        assert policy.default_tier != Tier.PUBLIC

    def test_dc_log_level_does_not_break_loader(self, monkeypatch):
        """Setting DC_LOG_LEVEL must not cause load_policy to misbehave."""
        monkeypatch.setenv("DC_LOG_LEVEL", "DEBUG")
        monkeypatch.setenv("DLPGUARD_CONFIG", "/nonexistent/dlpguard-test.toml")
        policy = load_policy()
        assert policy.tier_labels == _default_policy().tier_labels


# --- Smoke: imports do not regress on Python 3.11+ (tomllib path) ---

def test_tomllib_or_tomli_importable():
    """Sanity: at least one of tomllib/tomli is importable."""
    try:
        import tomllib  # noqa: F401
    except ModuleNotFoundError:
        import tomli  # noqa: F401


