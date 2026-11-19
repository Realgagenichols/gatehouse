"""R19 — detection gaps, symlinks, regex cost and the classification budget."""
from __future__ import annotations

import os
import time

import pytest

from gatehouse.dlpguard.core.config import Policy
from gatehouse.dlpguard.core.engine import ClassificationEngine
from gatehouse.dlpguard.core.models import DetectionRule, Tier
from gatehouse.dlpguard.rules import load_rules
from tests.dlpguard.conftest import restricted_rules

# Decoy credentials, assembled so no scanner mistakes this file for a leak.
GHP = "ghp_" + "A1b2C3d4E5f6" * 3
GH_PAT = "github_pat_" + "11ABCDEFG0" + "a1B2c3D4e5F6" * 6
SK_ANT = "sk-ant-" + "api03-" + "Zx9Yw8Vu7T" * 4
SK_PROJ = "sk-proj-" + "Qw3Er5Ty7Ui9" * 4
SK_LEGACY = "sk-" + "a1B2c3D4e5F6g7H8" * 3
KEY_BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n"

DETECTED = [
    pytest.param('{"password": "hunter2-hunter2"}\n', ".json", "PASSWORD_ASSIGNMENT",
                 id="json-password"),
    pytest.param('{"db": {"api_key": "a1b2c3d4e5f6a7b8c9d0e1f2"}}\n', ".json",
                 "API_KEY_ASSIGNMENT", id="json-api-key"),
    pytest.param('{"token": "9f8e7d6c5b4a39281706f5e4d3c2"}\n', ".json", "GENERIC_SECRET",
                 id="json-token"),
    pytest.param(f"remote uses {GHP} for pushes\n", ".txt", "GITHUB_TOKEN", id="bare-ghp"),
    pytest.param(f"{GH_PAT}\n", ".txt", "GITHUB_TOKEN", id="bare-github-pat"),
    pytest.param(f"key is {SK_ANT}\n", ".txt", "ANTHROPIC_API_KEY", id="bare-sk-ant"),
    pytest.param(f"{SK_PROJ}\n", ".txt", "OPENAI_API_KEY", id="bare-sk-proj"),
    pytest.param(f"{SK_LEGACY}\n", ".txt", "OPENAI_API_KEY", id="bare-sk"),
    pytest.param("machine api.github.com login octocat password s3cr3t-Pa55\n", ".txt",
                 "NETRC_PASSWORD", id="netrc-one-line"),
    pytest.param("machine example.org\n  login me\n  password s3cr3t-Pa55\n", ".txt",
                 "NETRC_PASSWORD", id="netrc-multi-line"),
    pytest.param(f"-----BEGIN ENCRYPTED PRIVATE KEY-----\n{KEY_BODY}", ".txt", "PRIVATE_KEY",
                 id="encrypted-private-key"),
    pytest.param(
        "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n"
        f"DEK-Info: AES-128-CBC,0123456789ABCDEF\n\n{KEY_BODY}",
        ".txt", "PRIVATE_KEY", id="legacy-encrypted-rsa-key"),
    pytest.param(f"-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n{KEY_BODY}", ".asc", "PRIVATE_KEY",
                 id="pgp-private-key-block"),
    pytest.param('{"private_key": "-----BEGIN PRIVATE KEY-----\\n' + KEY_BODY.strip() + '\\n"}',
                 ".json", "PRIVATE_KEY", id="json-escaped-private-key"),
]

NOT_DETECTED = [
    # Each is the near miss of a row above: loosen the rule and it fires.
    pytest.param("see task-forceAlphaBravoCharlieDelta1234567890abcd for details\n",
                 "OPENAI_API_KEY", id="sk-inside-a-word"),
    pytest.param("sk-" + "spinner-fade-in-" * 3 + "\n", "OPENAI_API_KEY",
                 id="sk-css-class-no-digits"),
    pytest.param(f"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{KEY_BODY}", "PRIVATE_KEY",
                 id="pgp-public-key"),
    pytest.param('_START = b"-----BEGIN OPENSSH PRIVATE KEY-----"\n', "PRIVATE_KEY",
                 id="key-header-constant-without-a-key"),
    pytest.param("ghp_short\n", "GITHUB_TOKEN", id="ghp-too-short"),
    pytest.param("machine example.org login me password <password>\n", "NETRC_PASSWORD",
                 id="netrc-placeholder"),
]


@pytest.mark.regression
@pytest.mark.parametrize(("content", "suffix", "rule"), DETECTED)
def test_secret_is_restricted(engine, tmp_file, content, suffix, rule):
    result = engine.classify_file(tmp_file(content, suffix=suffix))
    assert rule in restricted_rules(result)
    assert result.classification == Tier.RESTRICTED


@pytest.mark.parametrize(("content", "rule"), NOT_DETECTED)
def test_near_miss_does_not_fire(engine, tmp_file, content, rule):
    result = engine.classify_file(tmp_file(content))
    assert rule not in restricted_rules(result)


def test_specific_token_rule_suppresses_the_general_one(engine, tmp_file):
    """An Anthropic key also starts with ``sk-``; it is counted once, as Anthropic."""
    result = engine.classify_file(tmp_file(f"{SK_ANT}\n"))
    assert "ANTHROPIC_API_KEY" in restricted_rules(result)
    assert "OPENAI_API_KEY" not in restricted_rules(result)


class TestSymlinks:
    @pytest.mark.regression
    def test_symlink_to_env_file_is_judged_as_env(self, engine, tmp_path):
        target = tmp_path / ".env"
        target.write_text("COLOR=blue\n")
        link = tmp_path / "notes.txt"
        link.symlink_to(target)

        result = engine.classify_file(str(link))

        assert "META_ENV_FILE" in restricted_rules(result)
        assert result.classification == Tier.RESTRICTED

    def test_regular_file_with_same_content_is_not(self, engine, tmp_path):
        plain = tmp_path / "notes.txt"
        plain.write_text("COLOR=blue\n")
        assert engine.classify_file(str(plain)).classification != Tier.RESTRICTED

    def test_env_named_symlink_to_plain_file_is_still_judged_by_its_name(self, engine, tmp_path):
        target = tmp_path / "plain.txt"
        target.write_text("COLOR=blue\n")
        link = tmp_path / ".env"
        link.symlink_to(target)
        assert "META_ENV_FILE" in restricted_rules(engine.classify_file(str(link)))

    @pytest.mark.regression
    def test_symlink_target_extension_selects_the_structure_rules(self, engine, tmp_path):
        target = tmp_path / "people.csv"
        target.write_text("name,ssn,date_of_birth\nJ,x,x\n")
        link = tmp_path / "notes.txt"
        link.symlink_to(target)
        assert "STRUCT_CSV_PII_HEADERS" in restricted_rules(engine.classify_file(str(link)))


# --- regex cost -----------------------------------------------------------

# Measured on an M-series laptop after the fix: every input below classifies in
# under 0.1 s, so the 1 s bound has 10x headroom. Before the fix "a.a.a."
# alone ran for more than 90 s.
ADVERSARIAL = {
    "a.a.a.": "a." * 100_000,
    "a@a@a@": "a@" * 100_000,
    "dashes": "1-" * 100_000,
    "digits": "1" * 200_000,
    "digit-groups": "123 " * 50_000,
    "spaces": "password" + " " * 200_000,
    "begin-headers": "-----BEGIN " * 20_000,
    "open-parens": "insert into t (" * 15_000,
    "machine": "machine " * 25_000,
    "url": "postgres://" + "a:" * 100_000,
    "sk": "sk-" * 70_000,
    "quotes": 'token="' * 30_000,
}


@pytest.mark.regression
@pytest.mark.parametrize("name", sorted(ADVERSARIAL))
def test_no_super_linear_regex(name, tmp_path):
    path = tmp_path / "blob.txt"
    path.write_text(ADVERSARIAL[name])
    eng = ClassificationEngine(policy=Policy(enabled_packs={
        "pii", "credentials", "payment_cards", "files", "structure", "healthcare", "financial",
    }))

    start = time.perf_counter()
    result = eng.classify_file(str(path))
    elapsed = time.perf_counter() - start

    assert not result.budget_exhausted
    assert elapsed < 1.0, f"{name}: {elapsed:.2f}s"


@pytest.mark.regression
def test_one_megabyte_of_ssns_classifies_quickly(engine, tmp_path):
    """The review measured 14.7 s here (per-match line counting was quadratic)."""
    path = tmp_path / "ssns.txt"
    line = "123-45-6789\n"
    path.write_text(line * (1_000_000 // len(line)))

    start = time.perf_counter()
    result = engine.classify_file(str(path))
    elapsed = time.perf_counter() - start

    ssn = next(f for f in result.findings if f.rule_name == "SSN_DASHED")
    assert ssn.count == 1_000_000 // len(line)
    assert ssn.context == "Lines: 1, 2, 3 and 83330 more"
    assert elapsed < 2.0, f"{elapsed:.2f}s"  # measured 0.25 s


# --- budget ---------------------------------------------------------------

CATASTROPHIC = DetectionRule(
    name="SLOW_EXTRA_RULE",
    tier=Tier.INTERNAL,
    rule_type="regex",
    description="deliberately exponential",
    pattern=r"(a+)+$",
)


class TestBudget:
    def test_exhausted_budget_is_reported_not_guessed(self, tmp_path):
        """A zero budget stops before the first rule: the tier is not a verdict."""
        path = tmp_path / "plain.txt"
        path.write_text("hello\n")
        eng = ClassificationEngine(policy=Policy())

        result = eng.classify_file(str(path), budget_seconds=0)

        assert result.budget_exhausted
        assert result.findings == []

    def test_generous_budget_changes_nothing(self, tmp_path):
        path = tmp_path / "plain.txt"
        path.write_text("ssn 123-45-6789\n")
        eng = ClassificationEngine(policy=Policy())
        result = eng.classify_file(str(path), budget_seconds=30)
        assert not result.budget_exhausted
        assert result.classification == Tier.RESTRICTED

    @pytest.mark.regression
    def test_runaway_regex_is_cut_off_at_the_budget(self, tmp_path):
        """A user-supplied rule can still be exponential; the budget is a hard stop."""
        path = tmp_path / "blob.txt"
        path.write_text("a" * 64 + "b")
        eng = ClassificationEngine(policy=Policy(), rules=[*load_rules(), CATASTROPHIC])

        start = time.perf_counter()
        result = eng.classify_file(str(path), budget_seconds=0.3)
        elapsed = time.perf_counter() - start

        assert result.budget_exhausted
        assert elapsed < 2.0, f"{elapsed:.2f}s"

    def test_restricted_evidence_found_before_exhaustion_is_kept(self, tmp_path):
        """Tiers only go up, so Restricted evidence already in hand is still true."""
        path = tmp_path / "blob.txt"
        path.write_text("123-45-6789 " + "a" * 64 + "b")
        eng = ClassificationEngine(policy=Policy(), rules=[*load_rules(), CATASTROPHIC])

        result = eng.classify_file(str(path), budget_seconds=0.3)

        assert result.budget_exhausted
        assert result.classification == Tier.RESTRICTED


def test_symlink_loop_does_not_raise(engine, tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.symlink_to(b)
    b.symlink_to(a)
    result = engine.classify_file(str(a))
    assert result.errors
    assert not os.path.exists(a)
