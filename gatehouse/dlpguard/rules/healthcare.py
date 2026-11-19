"""Healthcare/PHI detection rules (industry pack — opt-in)."""
from __future__ import annotations

from gatehouse.dlpguard.core.models import DetectionRule, Tier

RULES: list[DetectionRule] = [
    DetectionRule(
        name="MEDICAL_RECORD_NUM",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="Medical record number pattern",
        pattern=r"(?i)(?:medical\s*record|mrn|patient\s*id)\s*[#:=]\s*[A-Z0-9\-]{5,}",
        human_description="Medical record numbers",
    ),
    DetectionRule(
        name="KW_HEALTH_DATA",
        tier=Tier.RESTRICTED,
        rule_type="keyword",
        description="Protected health information keywords",
        keywords=[
            "protected health information", "ephi",
            "hipaa", "medical record", "diagnosis",
            "patient", "health insurance",
            "electronic personal health",
        ],
        min_matches=3,
        human_description="Protected health information (PHI) references",
    ),
]
