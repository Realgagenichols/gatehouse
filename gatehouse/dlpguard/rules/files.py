"""Filename and document-classification keyword rules.

Covers proprietary documents (legal, HR, trade secrets, contracts), internal-use
documents, and positive public-release indicators.
"""
from __future__ import annotations

from gatehouse.dlpguard.core.models import DetectionRule, Tier

RULES: list[DetectionRule] = [
    # === Metadata: file-name patterns ===
    DetectionRule(
        name="META_LEGAL_FILE",
        tier=Tier.CONFIDENTIAL,
        rule_type="metadata",
        description="Legal document file",
        keywords=[
            "nda", "contract", "agreement", "legal",
            "terms_of_service", "privacy_policy",
        ],
        human_description="Legal document file",
    ),
    DetectionRule(
        name="META_HR_FILE",
        tier=Tier.CONFIDENTIAL,
        rule_type="metadata",
        description="HR-related file",
        keywords=[
            "compensation", "salary", "performance_review",
            "employee_record", "payroll", "benefits",
        ],
        human_description="HR-related file",
    ),
    DetectionRule(
        name="META_DB_DUMP",
        tier=Tier.RESTRICTED,
        rule_type="metadata",
        description="Database dump or backup file",
        keywords=[
            "dump.sql", "backup.sql", "export.sql",
            "database_backup", "db_dump", "db_backup",
        ],
        human_description="Database dump file",
    ),

    # === Proprietary keywords ===
    DetectionRule(
        name="KW_LEGAL",
        tier=Tier.CONFIDENTIAL,
        rule_type="keyword",
        description="Legal and privileged communication keywords",
        keywords=[
            "attorney-client", "attorney client privilege",
            "legal privilege", "privileged and confidential",
            "work product doctrine", "litigation hold",
        ],
        human_description="Legal/privileged communication references",
    ),
    DetectionRule(
        name="KW_HR_RECORDS",
        tier=Tier.CONFIDENTIAL,
        rule_type="keyword",
        description="HR and employee record keywords",
        keywords=[
            "employee record", "performance review",
            "compensation detail", "salary",
            "stock option", "bonus structure",
            "disciplinary action", "termination",
        ],
        min_matches=2,
        human_description="HR/employee record references",
    ),
    DetectionRule(
        name="KW_TRADE_SECRET",
        tier=Tier.CONFIDENTIAL,
        rule_type="keyword",
        description="Trade secret and IP keywords",
        keywords=[
            "trade secret", "intellectual property",
            "do not distribute", "restricted distribution",
            "confidential and proprietary",
        ],
        human_description="Trade secret/IP references",
    ),
    DetectionRule(
        name="KW_CONTRACTUAL",
        tier=Tier.CONFIDENTIAL,
        rule_type="keyword",
        description="Contractual agreement keywords",
        keywords=[
            "non-disclosure agreement", "nda",
            "master service agreement", "msa",
            "statement of work", "sow",
            "contractual obligation",
        ],
        min_matches=2,
        human_description="Contractual agreement references",
    ),

    # === Internal-use keywords ===
    DetectionRule(
        name="KW_INTERNAL",
        tier=Tier.INTERNAL,
        rule_type="keyword",
        description="Internal use keywords",
        keywords=[
            "internal only", "internal use only",
            "company confidential", "not for external",
            "do not share externally",
        ],
        human_description="Internal-use markings",
    ),
    DetectionRule(
        name="KW_INTERNAL_COMMS",
        tier=Tier.INTERNAL,
        rule_type="keyword",
        description="Internal communications keywords",
        keywords=[
            "all-hands", "all hands meeting", "town hall",
            "quarterly business review", "qbr",
            "design document", "architecture document",
            "engineering spec", "product roadmap",
        ],
        human_description="Internal communications references",
    ),

    # === Public indicators ===
    DetectionRule(
        name="KW_PUBLIC_RELEASE",
        tier=Tier.PUBLIC,
        rule_type="keyword",
        description="Public release keywords",
        keywords=[
            "press release", "for immediate release",
            "public report", "annual report",
        ],
        human_description="Public release indicators",
    ),
    DetectionRule(
        name="KW_OPEN_SOURCE",
        tier=Tier.PUBLIC,
        rule_type="keyword",
        description="Open source license keywords",
        keywords=[
            "open source", "apache license", "mit license",
            "gpl", "bsd license", "mozilla public license",
            "creative commons",
        ],
        human_description="Open source license references",
    ),
]
