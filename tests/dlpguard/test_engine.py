"""Tests for classifier.engine — R2, R3 (Luhn), R8 (xattr), S1 (no PII in output)."""
from __future__ import annotations

from gatehouse.dlpguard.core.engine import clear_xattr, luhn_check, read_xattr, write_xattr
from gatehouse.dlpguard.core.models import Tier

# --- R3: Luhn validation ---

class TestLuhnCheck:
    def test_valid_visa(self):
        assert luhn_check("4111111111111111") is True

    def test_valid_mastercard(self):
        assert luhn_check("5500000000000004") is True

    def test_valid_amex(self):
        assert luhn_check("340000000000009") is True

    def test_invalid_number(self):
        assert luhn_check("4111111111111112") is False

    def test_too_short(self):
        assert luhn_check("123456") is False

    def test_non_numeric_stripped(self):
        assert luhn_check("4111-1111-1111-1111") is True


# --- R2: Tier classification ---

class TestClassification:
    def test_sensitive_ssn(self, engine, tmp_file):
        """R3 scenario: Valid SSN detected."""
        path = tmp_file("John Doe SSN: 123-45-6789\nJane SSN: 987-65-4321\n")
        result = engine.classify_file(path)
        assert result.classification == Tier.RESTRICTED

    def test_sensitive_credit_card(self, engine, tmp_file):
        """R3 scenario: Valid credit card (Luhn) detected."""
        path = tmp_file("Card: 4111 1111 1111 1111\n")
        result = engine.classify_file(path)
        assert result.classification == Tier.RESTRICTED

    def test_invalid_credit_card_ignored(self, engine, tmp_file):
        """R3 scenario: Invalid credit card (fails Luhn) ignored."""
        path = tmp_file("Number: 4111 1111 1111 1112\n")
        result = engine.classify_file(path)
        # Should not classify as sensitive from credit card rule alone
        card_findings = [f for f in result.findings if f.rule_name.startswith("CREDIT_CARD")]
        assert len(card_findings) == 0

    def test_default_tier_confidential(self, engine, tmp_file):
        """R2 scenario: No rules match -> defaults to Confidential."""
        path = tmp_file("This is a plain text file with nothing special.\n")
        result = engine.classify_file(path)
        assert result.classification == Tier.CONFIDENTIAL

    def test_max_tier_wins(self, engine, tmp_file):
        """R2 scenario: Multiple tiers triggered -> highest wins."""
        content = (
            "internal only\n"  # Confidential keyword
            "trade secret\n"   # Proprietary keyword
            "SSN: 123-45-6789\n"  # Sensitive regex
        )
        path = tmp_file(content)
        result = engine.classify_file(path)
        assert result.classification == Tier.RESTRICTED

    def test_public_press_release(self, engine, tmp_file):
        """R2: Public keywords detected."""
        content = "FOR IMMEDIATE RELEASE\nThis is a press release about our product.\n"
        path = tmp_file(content)
        result = engine.classify_file(path)
        assert result.classification == Tier.PUBLIC


# --- R3: Context-sensitive rules ---

class TestContextSensitive:
    def test_ssn_nodash_without_context_ignored(self, engine, tmp_file):
        """R3 scenario: Bare 9-digit numbers without SSN keywords don't fire."""
        path = tmp_file("ID: 123456789\nRef: 987654321\nCode: 111222333\n")
        result = engine.classify_file(path)
        ssn_findings = [f for f in result.findings if f.rule_name == "SSN_NODASH"]
        assert len(ssn_findings) == 0

    def test_phone_without_context_ignored(self, engine, tmp_file):
        """R3: Phone numbers without phone-related keywords don't fire."""
        path = tmp_file("Value: 555-123-4567\nValue: 555-987-6543\nValue: 555-111-2222\n")
        result = engine.classify_file(path)
        phone_findings = [f for f in result.findings if f.rule_name == "PHONE_US"]
        assert len(phone_findings) == 0


# --- S1: No PII in findings ---

class TestNoPiiInOutput:
    def test_findings_contain_no_ssn_values(self, engine, tmp_file):
        """S1 scenario: Findings never contain actual SSN values."""
        path = tmp_file("SSN: 123-45-6789\nSSN: 987-65-4321\n")
        result = engine.classify_file(path)
        for finding in result.findings:
            assert "123-45-6789" not in finding.context
            assert "987-65-4321" not in finding.context
            assert "123-45-6789" not in finding.description

    def test_findings_contain_no_card_numbers(self, engine, tmp_file):
        """S1: Findings never contain actual card numbers."""
        path = tmp_file("Card: 4111 1111 1111 1111\n")
        result = engine.classify_file(path)
        for finding in result.findings:
            assert "4111" not in finding.context


# --- R8: xattr caching ---

class TestXattrCaching:
    def test_write_and_read_xattr(self, tmp_file):
        """R8 scenario: Cache hit — write then read returns same tier."""
        path = tmp_file("test")
        write_xattr(path, Tier.RESTRICTED)
        cached = read_xattr(path)
        assert cached == Tier.RESTRICTED

    def test_read_xattr_missing(self, tmp_file):
        """R8: No xattr returns None."""
        path = tmp_file("test")
        assert read_xattr(path) is None

    def test_clear_xattr(self, tmp_file):
        """R8: Clear removes the cached tier."""
        path = tmp_file("test")
        write_xattr(path, Tier.CONFIDENTIAL)
        clear_xattr(path)
        assert read_xattr(path) is None

    def test_classify_file_cached_uses_cache(self, engine, tmp_file):
        """R8 scenario: classify_file_cached returns cached tier without re-running rules."""
        path = tmp_file("This is a plain text file.\n")
        write_xattr(path, Tier.RESTRICTED)
        result = engine.classify_file_cached(path, use_cache=True)
        assert result.classification == Tier.RESTRICTED
        assert result.extraction_method == "xattr_cache"

    def test_classify_file_cached_no_cache(self, engine, tmp_file):
        """R8 scenario: --no-cache bypasses xattr."""
        path = tmp_file("This is a plain text file.\n")
        write_xattr(path, Tier.RESTRICTED)
        result = engine.classify_file_cached(path, use_cache=False)
        # Should re-classify (plain text -> Confidential), not use cached Sensitive
        assert result.classification == Tier.CONFIDENTIAL
        assert result.extraction_method != "xattr_cache"
