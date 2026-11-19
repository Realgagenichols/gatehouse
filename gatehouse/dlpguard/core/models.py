"""Data models for the classification engine."""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import IntEnum


class Tier(IntEnum):
    """Classification tiers, ordered by sensitivity (highest value = most sensitive)."""
    PUBLIC = 1
    INTERNAL = 2
    CONFIDENTIAL = 3
    RESTRICTED = 4

    @property
    def label(self) -> str:
        """Default display label for this tier.

        Kept as a property for backward compatibility with code/tests that
        don't have a ``Policy`` in scope. Production code with a policy
        available SHOULD prefer :meth:`label_for`.
        """
        labels = {
            Tier.PUBLIC: "Public",
            Tier.INTERNAL: "Internal",
            Tier.CONFIDENTIAL: "Confidential",
            Tier.RESTRICTED: "Restricted",
        }
        return labels[self]

    def label_for(self, policy) -> str:
        """Return the display label for this tier from the given ``Policy``.

        Falls back to the default :attr:`label` when the policy has no entry
        for this tier (e.g., a partial override).
        """
        if policy is None:
            return self.label
        return policy.tier_labels.get(self.name, self.label)


@dataclass
class Finding:
    """A single detection finding. Context must NEVER contain actual PII."""
    rule_name: str
    tier: Tier
    description: str
    count: int
    context: str  # Sanitized — line numbers only, no matched content
    human_description: str = ""  # Friendly text shown to users in hook warnings
    # The rule type that produced it ("regex", "keyword", "metadata",
    # "structure"). A "keyword" finding is a mention — the word "SSN", not an
    # SSN; every other kind matched data, a data layout or a file name.
    kind: str = ""

    @property
    def is_mention(self) -> bool:
        """True when the rule saw only words about sensitive data, no data."""
        return self.kind == "keyword"


@dataclass
class DetectionRule:
    """Definition of a single detection rule."""
    name: str
    tier: Tier
    rule_type: str  # "regex", "keyword", "metadata", "structure"
    description: str
    pattern: str | None = None
    keywords: list[str] | None = None
    weight: float = 1.0
    min_matches: int = 1
    case_sensitive: bool = False
    requires_context: list[str] | None = None  # Nearby keywords required for match
    human_description: str = ""  # Friendly text shown to users in hook warnings
    # Optional per-match filter for regex rules: ``validator(match, is_code)``
    # returns False to discard a match (placeholder value, loopback host, ...).
    # ``is_code`` is True when the file is programming-language source.
    validator: Callable[[re.Match[str], bool], bool] | None = None


@dataclass
class ClassificationResult:
    """Complete classification result for a file."""
    file_path: str
    file_type: str
    file_size: int
    classification: Tier
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    extraction_method: str = ""
    # True when the time budget ran out before every rule had run. The tier is
    # then a lower bound, not a verdict (Restricted stays Restricted).
    budget_exhausted: bool = False

    @property
    def value_findings(self) -> list[Finding]:
        """Top-tier findings that matched data rather than a mention of it."""
        return [
            f for f in self.findings
            if f.tier == self.classification and not f.is_mention
        ]

    @property
    def restricted_by_values(self) -> bool:
        """Restricted because of data actually found, not just words about it.

        Also true when nothing fired at all and the tier is Restricted: that
        only happens when the policy sets ``default_tier = "RESTRICTED"``, a
        deliberate "ask about anything unrecognised".
        """
        if self.classification != Tier.RESTRICTED:
            return False
        return bool(self.value_findings) or not self.findings
