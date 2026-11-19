"""Payment card and bank account detection rules."""
from __future__ import annotations

from gatehouse.dlpguard.core.models import DetectionRule, Tier

RULES: list[DetectionRule] = [
    DetectionRule(
        name="CREDIT_CARD_VISA",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="Visa credit card number",
        pattern=r"\b4\d{3}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b",
        human_description="Visa credit card numbers",
    ),
    DetectionRule(
        name="CREDIT_CARD_MC",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="Mastercard credit card number",
        pattern=r"\b5[1-5]\d{2}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b",
        human_description="Mastercard credit card numbers",
    ),
    DetectionRule(
        name="CREDIT_CARD_AMEX",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="American Express credit card number",
        pattern=r"\b3[47]\d{2}[\s-]?\d{6}[\s-]?\d{5}\b",
        human_description="American Express credit card numbers",
    ),
    DetectionRule(
        name="CREDIT_CARD_DISCOVER",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="Discover credit card number",
        pattern=r"\b6(?:011|5\d{2})[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b",
        human_description="Discover credit card numbers",
    ),
    DetectionRule(
        name="IBAN",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="International Bank Account Number",
        pattern=r"\b[A-Z]{2}\d{2}[A-Z0-9]{4}\d{7}[A-Z0-9]{0,16}\b",
        min_matches=1,
        human_description="International Bank Account Numbers (IBAN)",
    ),
    DetectionRule(
        name="ROUTING_NUMBER",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="ABA routing number",
        pattern=r"\b\d{9}\b",
        min_matches=2,
        requires_context=["routing", "aba", "routing number", "bank"],
        human_description="Bank routing numbers",
    ),
    DetectionRule(
        name="KW_PAYMENT_CARD",
        tier=Tier.RESTRICTED,
        rule_type="keyword",
        description="Payment card data keywords",
        keywords=[
            "credit card number", "card number", "cardholder",
            "cvv", "cvc", "card verification",
            "primary account number", "pan ",
            "payment card industry", "pci dss", "pci compliance",
        ],
        min_matches=3,
        human_description="Payment card data references",
    ),
]
