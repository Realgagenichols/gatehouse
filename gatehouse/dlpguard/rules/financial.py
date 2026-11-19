"""Financial-services regulation keyword rules (industry pack — opt-in)."""
from __future__ import annotations

from gatehouse.dlpguard.core.models import DetectionRule, Tier

RULES: list[DetectionRule] = [
    DetectionRule(
        name="KW_FINANCIAL_REGULATION",
        tier=Tier.RESTRICTED,
        rule_type="keyword",
        description="Financial regulation keywords",
        keywords=[
            "gramm-leach-bliley", "glba", "ffiec",
            "nonpublic personal information", "npi",
            "bank account number", "routing number",
            "cardholder data environment",
        ],
        min_matches=3,
        human_description="Financial regulation data (GLBA/FFIEC)",
    ),
]
