"""Cold security review (2026-11-19): real secrets that slipped through R17's reference
exemptions. Each bypass has a control showing the legitimate reference still passes."""

import pytest

from gatehouse.tollbooth.dlp import scan


def ids(text):
    return {f.pattern_id for f in scan(text)}


@pytest.mark.regression
@pytest.mark.parametrize("text", [
    "password=${DB_PASS:-Sup3rS3cret99}",
    "password=${DB_PASS-Sup3rS3cret99}",
    "password=${DB_PASS:=Sup3rS3cret99}",
    "password=$(echo Sup3rS3cret99)",
    "password=$(printf Sup3rS3cret99)",
    "password=Summer(2024)Pass",
    "password=Hunter[2024]x!",
    'password = os.environ.get("DB_PASSWORD", "Sup3rS3cret99")',
    "password = os.getenv('DB_PASSWORD', 'Sup3rS3cret99')",
])
def test_a_literal_hidden_in_a_reference_is_still_a_secret(text):
    assert scan(text), f"real secret passed: {text!r}"


@pytest.mark.regression
@pytest.mark.parametrize("text", [
    "password=${DB_PASS}",
    "password=${DB_PASS:-}",
    "password=$(cat /run/secrets/db)",
    "password=$(vault kv get -field=pw secret/db)",
    'password = os.environ["DB_PASSWORD"]',
    'password = os.environ.get("DB_PASSWORD")',
    'password = os.getenv("DB_PASSWORD", "")',
    "password = getenv(KEY)",
])
def test_a_genuine_reference_still_passes(text):
    assert not scan(text), f"reference flagged: {text!r} -> {ids(text)}"
