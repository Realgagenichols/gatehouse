"""Structure-based detection rules — CSV headers, JSON/YAML keys, SQL dumps."""
from __future__ import annotations

from gatehouse.dlpguard.core.models import DetectionRule, Tier

RULES: list[DetectionRule] = [
    DetectionRule(
        name="STRUCT_CSV_PII_HEADERS",
        tier=Tier.RESTRICTED,
        rule_type="structure",
        description="CSV with PII column headers",
        keywords=[
            "ssn", "social_security", "social security",
            "date_of_birth", "dob", "birth_date",
            "card_number", "credit_card", "account_number",
            "routing_number", "tax_id", "taxpayer_id",
            "drivers_license", "passport_number",
        ],
        human_description="CSV columns with PII headers (e.g. ssn, dob, account_number)",
    ),
    DetectionRule(
        name="STRUCT_JSON_PII_KEYS",
        tier=Tier.RESTRICTED,
        rule_type="structure",
        description="JSON/YAML with PII field keys",
        keywords=[
            "ssn", "socialSecurityNumber", "social_security_number",
            "dateOfBirth", "date_of_birth",
            "cardNumber", "card_number", "creditCard",
            "accountNumber", "account_number",
            "routingNumber", "routing_number",
            "taxId", "tax_id",
            "driversLicense", "drivers_license",
            "passportNumber", "passport_number",
        ],
        human_description="JSON fields with PII keys",
    ),
    DetectionRule(
        name="STRUCT_YAML_SECRETS",
        tier=Tier.RESTRICTED,
        rule_type="structure",
        description="YAML/config with secret values",
        keywords=[
            "password", "passwd", "secret", "api_key",
            "apikey", "api_secret", "private_key",
            "access_token", "auth_token", "encryption_key",
            "db_password", "database_password",
        ],
        human_description="YAML/config files with secrets",
    ),
    DetectionRule(
        name="STRUCT_DB_DUMP",
        tier=Tier.RESTRICTED,
        rule_type="structure",
        description="SQL dump with PII table structures",
        keywords=[
            "ssn", "social_security", "date_of_birth",
            "card_number", "account_number", "password_hash",
            "email", "phone_number", "address",
        ],
        human_description="Database dump with PII columns",
    ),
]
