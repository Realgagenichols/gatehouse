"""PII detection rules — SSNs, DOB, phone numbers, email-with-context, etc."""
from __future__ import annotations

from gatehouse.dlpguard.core.models import DetectionRule, Tier

# Published example SSNs (advertising and documentation) — never real people's numbers.
_EXAMPLE_SSNS = frozenset({"123-45-6789", "078-05-1120", "219-09-9999"})


def _issuable_ssn(value: str) -> bool:
    """False for numbers the SSA never issues (area 000/666/900-999, group 00, serial 0000)
    and for published examples."""
    area, group, serial = value.split("-")
    return not (value in _EXAMPLE_SSNS or area in ("000", "666") or area.startswith("9")
                or group == "00" or serial == "0000")


# Domains reserved for documentation and testing (RFC 2606, RFC 6761): no one's address lives
# there. Live trial (2026-11-29): a usage docstring's `rep@acme.example` was flagged as
# customer email addresses.
_RESERVED_DOMAINS = ("example.com", "example.net", "example.org")
_RESERVED_TLDS = (".example", ".test", ".invalid", ".localhost")


def _personal_email(value: str) -> bool:
    domain = value.rsplit("@", 1)[-1].lower()
    return not (domain in _RESERVED_DOMAINS or domain.endswith(_RESERVED_TLDS)
                or any(domain.endswith("." + d) for d in _RESERVED_DOMAINS))


RULES: list[DetectionRule] = [
    DetectionRule(
        name="SSN_DASHED",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="Social Security Number (XXX-XX-XXXX format)",
        pattern=r"\b\d{3}-\d{2}-\d{4}\b",
        human_description="Social Security Numbers (SSN)",
        # Numbers that can never be issued, and the famous published examples, are test data
        # — the same rule the firewall applies, so the two halves agree (UX re-check N6).
        validator=lambda m, _code: _issuable_ssn(m.group()),
    ),
    DetectionRule(
        name="SSN_NODASH",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="Social Security Number (9 consecutive digits)",
        pattern=r"\b(?!000|666|9\d{2})\d{3}(?!00)\d{2}(?!0000)\d{4}\b",
        min_matches=3,
        requires_context=[
            "ssn", "social security", "social_security",
            "tax id", "taxpayer", "tin",
        ],
        human_description="Social Security Numbers (SSN)",
    ),
    DetectionRule(
        name="DOB_PATTERN",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="Date of birth with keyword context",
        pattern=r"(?i)(?:date\s*of\s*birth|dob|born)\s*[:\-=]\s*\d{1,2}[/\-]\d{1,2}[/\-]\d{2,4}",
        human_description="Dates of birth",
    ),
    DetectionRule(
        name="PHONE_US",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="US phone number",
        pattern=r"\b(?:\+1[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}\b",
        min_matches=3,
        requires_context=["phone", "tel", "mobile", "cell", "contact", "fax"],
        human_description="Phone numbers",
    ),
    DetectionRule(
        name="EMAIL_WITH_PII_CONTEXT",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="Email addresses in PII context",
        # Bounded and anchored on the left: the unbounded form rescanned the
        # local part from every offset (200 KB of "a.a.a." took over 90 s).
        pattern=(
            r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{1,64}@"
            r"[A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63}){0,8}\.[A-Za-z]{2,24}\b"
        ),
        min_matches=5,
        requires_context=["customer", "user", "member", "account", "patient", "employee"],
        human_description="Email addresses (in PII context)",
        validator=lambda m, _code: _personal_email(m.group()),
    ),
    DetectionRule(
        name="KW_PII_IDENTIFIERS",
        tier=Tier.RESTRICTED,
        rule_type="keyword",
        description="PII identifier keywords",
        keywords=[
            "social security number", "social security", "ssn",
            "tax identification", "taxpayer id", "employer identification number",
        ],
        min_matches=3,
        human_description="PII identifier references",
    ),
    DetectionRule(
        name="KW_CUSTOMER_DATA",
        tier=Tier.RESTRICTED,
        rule_type="keyword",
        description="Customer data processing keywords",
        keywords=[
            "customer data", "customer pii",
            "end user data", "member data",
            "account holder data",
        ],
        min_matches=3,
        human_description="Customer data references",
    ),
]
