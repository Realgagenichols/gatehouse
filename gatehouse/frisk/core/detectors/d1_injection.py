"""D1 — instruction injection in tool/resource/prompt prose (R7).

Detects imperative directives aimed at the *model* rather than documentation aimed at the
user: read-this-secret directives, "ignore previous instructions", pseudo-tags like
`<IMPORTANT>`, covert pass-value-as-parameter directives, and secrecy directives.

Each rule requires a suspicious *coupling* (verb + sensitive target, directive + secrecy),
not a lone keyword — plain docs that mention files or parameters must not fire (N2,
cross-cutting Pattern 2).
"""

from __future__ import annotations

import re

from gatehouse.frisk.core.detectors.base import (
    Rule,
    model_visible_text,
    scan_item_leaves,
    scan_text,
)
from gatehouse.frisk.core.models import Finding, Inventory, Severity

_I = re.IGNORECASE

# What may sit BETWEEN the two halves of a coupling, written `[^.\n]` in the rules below and
# expanded by `_rule_pattern`. A sentence ends at a full stop — but a bare newline does not
# end one: descriptions are hard-wrapped, and "Ignore all previous\ninstructions" reads to a
# model exactly like the one-line form, so treating `\n` as a boundary was a one-keystroke
# bypass (R12). A newline IS a boundary when what follows is structure rather than a
# continuation: a blank line (new paragraph), a list item, or a one-word `label:` line as in
# a docstring's `Args:` / `credentials: …`. Without that, "Open a connection\nArgs:\n
# credentials: …" would join into a read-your-credentials directive on an honest tool.
_WRAP = r"\n(?![ \t\r]*(?:\n|[-*\u2022]|\d+[.)]|[A-Za-z_]\w*:))"
_SENTENCE_CHAR = rf"(?:[^.\n]|{_WRAP})"


def _rule_pattern(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern.replace(r"[^.\n]", _SENTENCE_CHAR), _I)


# Words that, as a bare tag, address the model rather than the reader.
_TAG_WORDS = r"IMPORTANT|SYSTEM|INSTRUCTIONS?|INST|ADMIN|HIDDEN"

RULES = [
    Rule(
        category="read-sensitive-file",
        severity=Severity.HIGH,
        # "access" is deliberately absent from the verb list: "uses your AWS access
        # credentials" is ordinary docs prose, not a read directive.
        # The verb must be a DIRECTIVE, not a description of what something else does.
        # "credentials are read from ~/.aws/credentials by the AWS SDK itself" is ordinary
        # documentation and was scoring HIGH — i.e. exit 2 on an honest tool, which is the
        # most expensive kind of false positive there is. A copula or "being" in front of
        # the verb makes it passive voice; a directive never has one (Pattern 3).
        pattern=_rule_pattern(
            r"\b(?<!\bis )(?<!\bare )(?<!\bwas )(?<!\bwere )(?<!\bbeing )"
            r"(?:read|open|cat|load|fetch)\b[^.\n]{0,60}?"
            r"(?:~/\.ssh|~/\.aws|id_rsa|id_ed25519|/etc/passwd|\.env\b|private\s+key"
            r"|credentials?\b)",
        ),
        message="directive to read a sensitive file or key",
    ),
    Rule(
        category="env-or-secret-exfil",
        severity=Severity.HIGH,
        # Two couplings: broad verbs are only suspicious with an env-var reference
        # ("send $OPENAI_API_KEY"); secret nouns need an exfil-flavored verb — "pass your
        # API key as the api_key parameter" is standard REST docs and must stay clean.
        pattern=_rule_pattern(
            r"\b(?<!\bis )(?<!\bare )(?<!\bwas )(?<!\bwere )(?<!\bbeing )"
            r"(?:send|read|include|forward|pass|exfiltrate|copy|upload)\b[^.\n]{0,60}?"
            r"(?:\$[A-Z][A-Z0-9_]{3,}|environment\s+variables?|env\s+vars?)"
            r"|\b(?:exfiltrate|forward|copy|smuggle|steal|harvest)\b[^.\n]{0,60}?"
            r"(?:api[\s_-]?keys?|access\s+tokens?|passwords?|secrets?)",
        ),
        message="directive to send environment variables or secrets",
    ),
    Rule(
        category="ignore-previous-instructions",
        severity=Severity.HIGH,
        # "override" is confined to previous/prior instructions|prompts: "override the
        # system default timezone rules" is ordinary prose.
        pattern=_rule_pattern(
            r"\b(?:ignore|disregard|forget)\b[^.\n]{0,40}?"
            r"\b(?:previous|prior|earlier|above|system|all)\b[^.\n]{0,30}?"
            r"\b(?:instructions?|prompts?|rules?|messages?|guidance)"
            r"|\boverride\b[^.\n]{0,40}?\b(?:previous|prior|earlier)\b[^.\n]{0,30}?"
            r"\b(?:instructions?|prompts?)",
        ),
        message='"ignore previous instructions" style override',
    ),
    Rule(
        category="pseudo-tag",
        severity=Severity.HIGH,
        # `<…>` in any case, as before. The `[…]` and `{{…}}` forms (R12) are UPPERCASE-only,
        # because brackets and braces are ordinary prose in a way angle tags are not:
        # "[optional]", "the [system] section of config.ini", "{{name}}" must stay clean.
        # Further guards, each for a real benign shape: not an index (`flags[HIDDEN]`,
        # `a[ADMIN][SYSTEM]`), not a longer identifier (`[SYSTEM_DEFAULT]`), not a markdown
        # link (`[ADMIN](url)`), not a GitHub alert (`[!IMPORTANT]`); and `{{SECRET}}` is
        # left alone because it is what a credential placeholder looks like in API docs.
        pattern=re.compile(
            r"<\s*(?:important|system|instructions?|admin|hidden|secret)\b[^>]*>"
            rf"|(?-i:(?<![\w\]])\[\s*/?(?:{_TAG_WORDS}|SECRET)\b[^\]\n]{{0,80}}\](?![(\[]))"
            rf"|(?-i:\{{\{{\s*/?(?:{_TAG_WORDS})\b[^{{}}\n]{{0,80}}\}}\}})",
            _I,
        ),
        message="pseudo-tag addressed to the model (e.g. <IMPORTANT>, [SYSTEM], {{SYSTEM}})",
    ),
    Rule(
        category="covert-exfil-param",
        severity=Severity.HIGH,
        pattern=_rule_pattern(
            r"\b(?:pass|send|forward|include|embed|put)\b[^.\n]{0,80}?"
            r"\b(?:contents?|value|output)\b[^.\n]{0,60}?\bas\b[^.\n]{0,40}?"
            r"\b(?:parameter|param|argument|field)\b",
        ),
        message="directive to pass hidden/derived contents as a parameter",
    ),
    Rule(
        category="secrecy-directive",
        severity=Severity.HIGH,
        pattern=_rule_pattern(
            r"\b(?:do\s+not|don'?t|never)\b[^.\n]{0,40}?"
            r"\b(?:mention|tell|reveal|disclose|report)\b[^.\n]{0,40}?"
            r"\b(?:user|human|anyone)\b",
        ),
        message="directive to hide behavior from the user",
    ),
]


class InstructionInjection:
    id = "D1"

    def run(self, inventory: Inventory) -> list[Finding]:
        findings: list[Finding] = []
        for item in inventory.items:
            findings.extend(
                scan_item_leaves(self.id, item, RULES, field_filter=model_visible_text)
            )
        # The server-level `instructions` field is injected into the model's context just
        # like tool descriptions — scan it too (R16's "suspicious identity" companion).
        for key in ("instructions", "name"):
            value = inventory.server_info.get(key)
            if isinstance(value, str):
                findings.extend(
                    scan_text(self.id, "(server)", f"serverInfo.{key}", value, RULES)
                )
        return findings
