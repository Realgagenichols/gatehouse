"""Tests for classifier.rules — R3, R4, R5, R6 detection rules."""
from __future__ import annotations

import pytest

from gatehouse.dlpguard.core.models import Tier

# --- R4: Keyword detection with thresholds ---

class TestKeywordThresholds:
    def test_below_threshold_no_match(self, engine, tmp_file):
        """R4 scenario: Below min_matches threshold -> rule doesn't fire."""
        path = tmp_file("This document mentions social security once.\n")
        result = engine.classify_file(path)
        kw_findings = [f for f in result.findings if f.rule_name == "KW_PII_IDENTIFIERS"]
        assert len(kw_findings) == 0

    def test_at_threshold_matches(self, engine, tmp_file):
        """R4 scenario: At min_matches threshold -> rule fires."""
        content = (
            "social security number policy\n"
            "ssn handling procedures\n"
            "social security administration\n"
        )
        path = tmp_file(content)
        result = engine.classify_file(path)
        kw_findings = [f for f in result.findings if f.rule_name == "KW_PII_IDENTIFIERS"]
        assert len(kw_findings) == 1


# --- R5: Metadata detection ---

class TestMetadataRules:
    def test_env_file_detected(self, engine, tmp_file):
        """R5 scenario: .env file detected by filename."""
        path = tmp_file("DB_HOST=localhost\n", suffix=".env")
        result = engine.classify_file(path)
        meta_findings = [f for f in result.findings if f.rule_name == "META_ENV_FILE"]
        assert len(meta_findings) == 1
        assert meta_findings[0].tier == Tier.RESTRICTED

    def test_private_key_file_detected(self, engine, tmp_file):
        """R5: Private key file detected by extension."""
        path = tmp_file("not a real key\n", suffix=".pem")
        result = engine.classify_file(path)
        meta_findings = [f for f in result.findings if f.rule_name == "META_PRIVATE_KEY_FILE"]
        assert len(meta_findings) == 1


# --- R6: Structure detection ---

class TestStructureRules:
    def test_csv_pii_headers(self, engine, tmp_file):
        """R6 scenario: CSV with PII headers detected."""
        content = "name,ssn,date_of_birth,email\nJohn,xxx,xxx,xxx\n"
        path = tmp_file(content, suffix=".csv")
        result = engine.classify_file(path)
        struct_findings = [f for f in result.findings if f.rule_name == "STRUCT_CSV_PII_HEADERS"]
        assert len(struct_findings) == 1

    def test_csv_clean_headers(self, engine, tmp_file):
        """R6: CSV without PII headers doesn't trigger."""
        content = "product,price,quantity\nWidget,9.99,100\n"
        path = tmp_file(content, suffix=".csv")
        result = engine.classify_file(path)
        struct_findings = [f for f in result.findings if f.rule_name == "STRUCT_CSV_PII_HEADERS"]
        assert len(struct_findings) == 0

    def test_json_pii_keys(self, engine, tmp_file):
        """R6: JSON with PII keys detected."""
        content = '{"users": [{"name": "John", "socialSecurityNumber": "xxx"}]}'
        path = tmp_file(content, suffix=".json")
        result = engine.classify_file(path)
        json_findings = [f for f in result.findings if f.rule_name == "STRUCT_JSON_PII_KEYS"]
        assert len(json_findings) == 1

    def test_yaml_placeholder_not_flagged(self, engine, tmp_file):
        """R6 scenario: YAML with placeholder values not flagged."""
        content = "database:\n  password: ${DB_PASSWORD}\n  secret: CHANGE_ME\n"
        path = tmp_file(content, suffix=".yaml")
        result = engine.classify_file(path)
        yaml_findings = [f for f in result.findings if f.rule_name == "STRUCT_YAML_SECRETS"]
        assert len(yaml_findings) == 0

    def test_yaml_real_secret_flagged(self, engine, tmp_file):
        """R6: YAML with real secret values flagged."""
        content = "database:\n  password: hunter2_super_secret\n"
        path = tmp_file(content, suffix=".yaml")
        result = engine.classify_file(path)
        yaml_findings = [f for f in result.findings if f.rule_name == "STRUCT_YAML_SECRETS"]
        assert len(yaml_findings) == 1


# --- R3: Regex false positive resistance ---

class TestRegexFalsePositives:
    @pytest.mark.regression
    def test_source_code_not_flagged_as_sensitive(self, engine, tmp_file):
        """Regression: Source code discussing PII terms shouldn't trigger regex rules."""
        content = (
            'RULES = {\n'
            '    "SSN_PATTERN": r"\\b\\d{3}-\\d{2}-\\d{4}\\b",\n'
            '    "description": "Social Security Number",\n'
            '}\n'
        )
        path = tmp_file(content, suffix=".py")
        result = engine.classify_file(path)
        regex_findings = [f for f in result.findings if f.rule_name == "SSN_DASHED"]
        assert len(regex_findings) == 0

    def test_private_key_header(self, engine, tmp_file):
        """R3: Private key header detected."""
        content = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEpAIBAAKCAQEA...\n"
            "-----END RSA PRIVATE KEY-----\n"
        )
        path = tmp_file(content)
        result = engine.classify_file(path)
        key_findings = [f for f in result.findings if f.rule_name == "PRIVATE_KEY"]
        assert len(key_findings) == 1

    def test_aws_access_key(self, engine, tmp_file):
        """R3: AWS access key detected."""
        content = "AWS_KEY=AKIAIOSFODNN7REALKEY\n"  # not the documented EXAMPLE key
        path = tmp_file(content)
        result = engine.classify_file(path)
        aws_findings = [f for f in result.findings if f.rule_name == "AWS_ACCESS_KEY"]
        assert len(aws_findings) == 1

    def test_connection_string(self, engine, tmp_file):
        """R3: Database connection string detected."""
        content = "DATABASE_URL=postgresql://user:pass@host:5432/db\n"
        path = tmp_file(content)
        result = engine.classify_file(path)
        conn_findings = [f for f in result.findings if f.rule_name == "CONNECTION_STRING"]
        assert len(conn_findings) == 1
