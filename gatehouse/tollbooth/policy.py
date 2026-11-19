"""Policy engine: decisions, matchers, rules, first-match-wins evaluation.

This module owns the rule data model (so config.py can validate rules without
a circular import) and the evaluation logic.
"""

import re
import unicodedata
from dataclasses import dataclass
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, model_validator


class Decision(StrEnum):
    """Outcome of policy evaluation.

    Extensible by design (R5): future approval channels (TUI, MCP elicitation)
    add members here without reworking the policy model.
    """

    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require-approval"


_OPERATORS = ("equals", "regex", "prefix", "not_prefix")


class Matcher(BaseModel):
    """A single argument-field matcher: exactly one operator must be set."""

    model_config = ConfigDict(extra="forbid")

    equals: str | None = None
    regex: str | None = None
    prefix: str | None = None
    not_prefix: str | None = None

    @model_validator(mode="after")
    def _exactly_one_operator(self) -> "Matcher":
        set_ops = [op for op in _OPERATORS if getattr(self, op) is not None]
        if len(set_ops) != 1:
            raise ValueError(
                f"matcher must set exactly one of {_OPERATORS}, got {set_ops or 'none'}"
            )
        if self.regex is not None:
            try:
                re.compile(self.regex)
            except re.error as exc:
                raise ValueError(f"invalid regex {self.regex!r}: {exc}") from exc
        return self


# Audit reason_id prefixes the gateway itself writes. A rule NAMED into this
# namespace would be indistinguishable from them in the trail (and `report`
# would split `dlp:a,b` into two fabricated DLP findings) — so it's reserved.
RESERVED_REASON_PREFIXES = ("dlp:", "fail-open:", "interceptor-failure:", "redacted:", "withheld:")


class Rule(BaseModel):
    """One policy rule. `server`/`tool` accept exact names or the `*` wildcard."""

    model_config = ConfigDict(extra="forbid")

    name: str
    action: Decision
    server: str = "*"
    tool: str = "*"
    where: dict[str, Matcher] = {}
    # Optional plain-language "what this guards against", shown in the message
    # when the rule fires. Written to follow "guards against …".
    description: str | None = None

    @model_validator(mode="after")
    def _name_not_reserved(self) -> "Rule":
        if self.name.startswith(RESERVED_REASON_PREFIXES):
            raise ValueError(
                f"rule name {self.name!r} uses a reserved audit prefix "
                f"({', '.join(RESERVED_REASON_PREFIXES)})"
            )
        return self


@dataclass(frozen=True)
class PolicyResult:
    """Outcome of evaluating one tool call. rule_name is None for the default.

    observed (R16) is set only on an observe-mode ALLOW: the decision enforce
    mode would have made. Callers use it to keep that call's RESULT out of
    full-mode payload recording — in enforce mode the result never exists.
    """

    decision: Decision
    rule_name: str | None
    message: str
    observed: "Decision | None" = None


def _normalize(value: str) -> str:
    # NFC-normalize both sides so composed vs decomposed unicode compares equal
    # (cross-cutting Pattern 7).
    return unicodedata.normalize("NFC", value)


def _matcher_matches(matcher: Matcher, value: object) -> bool:
    text = _normalize(value if isinstance(value, str) else str(value))
    if matcher.equals is not None:
        return text == _normalize(matcher.equals)
    if matcher.regex is not None:
        # The pattern is matched as written (not normalized): normalizing a
        # pattern string could alter character-class semantics. Config is
        # trusted and editors emit NFC, so only the argument text is normalized.
        return re.search(matcher.regex, text) is not None
    if matcher.prefix is not None:
        return text.startswith(_normalize(matcher.prefix))
    if matcher.not_prefix is not None:
        return not text.startswith(_normalize(matcher.not_prefix))
    raise AssertionError("matcher validated to have exactly one operator")


def _rule_matches(rule: Rule, server: str, tool: str, args: dict[str, object]) -> bool:
    if rule.server != "*" and rule.server != server:
        return False
    if rule.tool != "*" and rule.tool != tool:
        return False
    for field, matcher in rule.where.items():
        if field not in args:
            # A rule conditioned on a field cannot fire when the field is absent.
            return False
        if not _matcher_matches(matcher, args[field]):
            return False
    return True


# What the rules `gatehouse setup` writes guard against — used when a rule of
# that name carries no `description` of its own, so configs written before the
# field existed explain themselves too. starter.py renders these into new ones.
KNOWN_RULE_DESCRIPTIONS: dict[str, str] = {
    "no-pipe-to-shell": "piping a download straight into a shell",
    "credential-file-read": "reading a credential file (SSH key, AWS credentials, .env)",
    "credential-file-cat": "reading a credential file through the shell",
    "destructive-rm": "recursively deleting /, ~ or $HOME",
    "force-push": "force-pushing, which rewrites remote git history",
    "curl-upload": "uploading a local file to a remote host with curl",
}

# Who reads the message. "hook": Claude Code — a require-approval becomes its
# own prompt, and the config is re-read on every call. "gateway": an MCP client
# (Claude Desktop, Cursor) — there is no prompt, and the gateway reads its
# config once, at start.
Surface = Literal["gateway", "hook"]
_CLAUDE_TOOLS_SERVER = "claude"  # mirrors config.VIRTUAL_SERVER (config imports this module)


def call_label(server: str, tool: str) -> str:
    """How a call is named to the user: Claude Code's own tools by their name,
    an MCP tool as server/tool."""
    return tool if server == _CLAUDE_TOOLS_SERVER else f"{server}/{tool}"


def config_label(config_hint: str | None) -> str:
    return config_hint or "the firewall config"


def _message(
    decision: Decision,
    rule: Rule | None,
    server: str,
    tool: str,
    surface: Surface = "gateway",
    config_hint: str | None = None,
) -> str:
    # Messages name the rule and tool but NEVER argument values (S1).
    call = call_label(server, tool)
    where = config_label(config_hint)
    restart = " and restart this app" if surface == "gateway" else ""
    name = repr(rule.name) if rule else None
    guards = (rule.description or KNOWN_RULE_DESCRIPTIONS.get(rule.name)) if rule else None
    if decision is Decision.REQUIRE_APPROVAL and surface == "hook":
        if rule is None:
            why = " — the firewall asks about every call no rule covers"
        elif guards:
            why = f" — rule {name} guards against {guards}"
        else:
            why = f" (rule {name})"
        return f"gatehouse: {call} needs your approval{why}. Approving allows this one call."
    if decision is Decision.REQUIRE_APPROVAL:
        no_prompt = "this app has no way to ask you"
        if rule is None:
            return (
                f"gatehouse: {call} was blocked — the firewall asks for approval on every "
                f"call no rule covers, and {no_prompt}. To allow it, add an allow rule in "
                f"{where}{restart}."
            )
        why = f"guards against {guards} and asks" if guards else "asks"
        return (
            f"gatehouse: {call} was blocked — rule {name} {why} for approval, and "
            f"{no_prompt}. To allow it, set that rule's action to allow in {where}{restart}."
        )
    if decision is Decision.DENY:
        if rule is None:
            return (
                f"gatehouse: {call} was blocked — the firewall blocks every call no rule "
                f"allows. To allow it, add an allow rule in {where}{restart}."
            )
        why = f" — rule {name} guards against {guards}" if guards else f" by rule {name}"
        return (
            f"gatehouse: {call} was blocked{why}. To allow it, edit or remove that rule "
            f"in {where}{restart}."
        )
    by = f"rule {rule.name!r}" if rule else "default policy"
    return f"gatehouse: {call} allowed by {by}."


def evaluate(
    server: str,
    tool: str,
    args: dict[str, object],
    rules: list[Rule],
    default: Decision,
    *,
    surface: Surface = "gateway",
    config_hint: str | None = None,
) -> PolicyResult:
    """Resolve a tool call to a decision: first matching rule wins (R2)."""
    for rule in rules:
        if _rule_matches(rule, server, tool, args):
            return PolicyResult(
                decision=rule.action,
                rule_name=rule.name,
                message=_message(rule.action, rule, server, tool, surface, config_hint),
            )
    return PolicyResult(
        decision=default,
        rule_name=None,
        message=_message(default, None, server, tool, surface, config_hint),
    )
