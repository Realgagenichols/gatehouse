"""Credential and secret detection rules."""
from __future__ import annotations

from gatehouse.dlpguard.core.models import DetectionRule, Tier

RULES: list[DetectionRule] = [
    DetectionRule(
        name="PRIVATE_KEY",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="Private key header",
        pattern=r"-----BEGIN\s+(?:RSA\s+|DSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----",
        human_description="Private cryptographic keys",
    ),
    DetectionRule(
        name="AWS_ACCESS_KEY",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="AWS access key ID",
        pattern=r"\bAKIA[0-9A-Z]{16}\b",
        human_description="AWS access keys",
    ),
    DetectionRule(
        name="AWS_SECRET_KEY",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="AWS secret access key",
        pattern=r"(?i)(?:aws_secret_access_key|aws_secret)\s*[=:]\s*['\"]?[A-Za-z0-9/+=]{40}",
        human_description="AWS secret keys",
    ),
    DetectionRule(
        name="API_KEY_ASSIGNMENT",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="API key assignment in code/config",
        pattern=r"(?i)(?:api[_\-]?key|apikey|api[_\-]?secret|api[_\-]?token)\s*[=:]\s*['\"]?[A-Za-z0-9_\-]{20,}",
        human_description="API keys",
    ),
    DetectionRule(
        name="PASSWORD_ASSIGNMENT",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="Password assignment in code/config",
        pattern=r"(?i)(?:password|passwd|pwd)\s*[=:]\s*['\"]?[^\s'\"]{8,}",
        human_description="Passwords or credentials",
    ),
    DetectionRule(
        name="CONNECTION_STRING",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="Database connection string with credentials",
        pattern=r"(?i)(?:jdbc|mongodb|mysql|postgres|postgresql|redis|amqp|mssql):\/\/[^\s]+",
        human_description="Database connection strings with credentials",
    ),
    DetectionRule(
        name="GENERIC_SECRET",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="Generic secret/token assignment",
        pattern=r"(?i)(?:secret|token|auth_token|access_token|bearer)\s*[=:]\s*['\"]?[A-Za-z0-9_\-/.+=]{20,}",
        human_description="Secrets or tokens",
    ),
    DetectionRule(
        name="META_PRIVATE_KEY_FILE",
        tier=Tier.RESTRICTED,
        rule_type="metadata",
        description="Private key file",
        keywords=[
            "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
            ".pem", ".key", ".p12", ".pfx", ".keystore", ".jks",
        ],
        human_description="Private key file",
    ),
    DetectionRule(
        name="META_ENV_FILE",
        tier=Tier.RESTRICTED,
        rule_type="metadata",
        description="Environment/secrets file",
        keywords=[
            ".env", ".env.local", ".env.production", ".env.staging",
            "credentials", "secrets.yml", "secrets.yaml",
            "secrets.json", "vault.yml",
        ],
        human_description="Environment/secrets file",
    ),
]
