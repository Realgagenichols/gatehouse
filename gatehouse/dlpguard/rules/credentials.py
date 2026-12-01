"""Credential and secret detection rules."""
from __future__ import annotations

import re

from gatehouse.dlpguard.core.matching import is_placeholder
from gatehouse.dlpguard.core.models import DetectionRule, Tier

_PEM_HEADER_LINE = re.compile(r"[A-Za-z0-9\-]{1,32}: .{0,200}")
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/=]{16,}")
_LOOPBACK_V4 = re.compile(r"127(?:\.\d{1,3}){3}")
_LOOPBACK_HOSTS = frozenset({"localhost", "0.0.0.0", "::1", "ip6-localhost"})


def _full_key(match: re.Match[str]) -> str:
    """The whole identifier the matched key ends: ``db_password`` for ``password``."""
    text, start = match.string, match.start("k")
    floor = max(0, start - 64)
    while start > floor and (text[start - 1].isalnum() or text[start - 1] in "_-."):
        start -= 1
    return text[start:match.end("k")]


def _literal_secret(match: re.Match[str], is_code: bool) -> bool:
    """A ``key = value`` assignment whose value is an actual literal secret.

    In source code an unquoted right-hand side is an expression
    (``password=password``, ``token=self.token``) and a quoted string that
    runs on past the first word is prose (``"Incorrect password error"``), so
    only a complete quoted literal counts there. Placeholders never count.
    """
    if is_code and not (match.group("q") and match.group("c") == match.group("q")):
        return False
    value = match.group("v")
    # A backtick INSIDE the value is markdown code-span syntax: `password:`/`pwd=` in a doc
    # table names the key, it does not assign one (gatehouse's own docs, 2026-11-30). The
    # closing backtick of `password=S3cr3t` is just the span ending.
    if "`" in value.rstrip("`"):
        return False
    return not (is_placeholder(value, key=match.group("k"))
                or is_placeholder(value, key=_full_key(match)))


def _not_placeholder(match: re.Match[str], is_code: bool) -> bool:
    return not is_placeholder(match.group("v"))


def _key_material_follows(match: re.Match[str], is_code: bool) -> bool:
    """A private-key header only counts when key material follows it.

    Skips the armor headers of encrypted PEM / PGP blocks (``Proc-Type:``,
    ``DEK-Info:``, ``Version:``) and accepts JSON-escaped newlines. A bare
    header string in parser source code has no body and is not a key.
    """
    tail = match.string[match.end():match.end() + 600]
    tail = tail.replace("\\r", "").replace("\\n", "\n")
    for line in tail.splitlines()[:12]:
        line = line.strip()
        if not line or _PEM_HEADER_LINE.fullmatch(line):
            continue
        return _BASE64_RUN.match(line) is not None
    return False


def _remote_with_credentials(match: re.Match[str], is_code: bool) -> bool:
    """A connection URL is a secret when it carries a real password to a real host."""
    host = match.group("host").lower().strip("[]")
    if not any(c.isalnum() for c in host):
        return False  # `user:pass@...` in documentation: no host, so no one's database
    if host in _LOOPBACK_HOSTS or host.endswith(".localhost") or _LOOPBACK_V4.fullmatch(host):
        return False
    return not is_placeholder(match.group("v"))


def _mixed_alphanumeric(match: re.Match[str], is_code: bool) -> bool:
    """Random keys mix letters and digits; hyphenated words (CSS classes) do not."""
    token = match.group()
    return any(c.isdigit() for c in token) and any(c.isalpha() for c in token)


# `=`, `:` (YAML/JSON), Go's `:=`, and a type annotation before `=` (`x: str = …`,
# `const x: string = …`, `val x: String = …`) — every common way source code binds a value.
_ASSIGN = r"\s*(?::\s*[A-Za-z_][\w.\[\]<>, ]{0,40}?\s*=|:=|[=:])\s*"


RULES: list[DetectionRule] = [
    DetectionRule(
        name="PRIVATE_KEY",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="Private key header",
        # RSA/DSA/EC/OPENSSH/ENCRYPTED PRIVATE KEY and PGP PRIVATE KEY BLOCK.
        pattern=r"-----BEGIN\s+(?:[A-Z0-9]{1,12}\s+){0,2}PRIVATE\s+KEY(?:\s+BLOCK)?-----",
        human_description="Private cryptographic keys",
        validator=_key_material_follows,
    ),
    DetectionRule(
        name="AWS_ACCESS_KEY",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="AWS access key ID",
        pattern=r"\bAKIA[0-9A-Z]{16}\b",
        human_description="AWS access keys",
        # AWS's documentation keys all end in EXAMPLE (AKIAIOSFODNN7EXAMPLE) — the same
        # family the firewall never blocks; a README quoting one is not holding a secret.
        validator=lambda m, _code: not m.group().endswith("EXAMPLE"),
    ),
    DetectionRule(
        name="AWS_SECRET_KEY",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="AWS secret access key",
        pattern=r"(?i)(?:aws_secret_access_key|aws_secret)\s*[=:]\s*['\"]?[A-Za-z0-9/+=]{40}",
        validator=lambda m, _code: not m.group().endswith("EXAMPLEKEY"),
        human_description="AWS secret keys",
    ),
    DetectionRule(
        name="API_KEY_ASSIGNMENT",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="API key assignment in code/config",
        pattern=(
            r"(?i)(?P<k>api[_\-]?key|api[_\-]?secret|api[_\-]?token)['\"]?" + _ASSIGN
            + r"(?P<q>['\"]?)(?P<v>[A-Za-z0-9_\-]{20,256})(?P<c>['\"]?)"
        ),
        human_description="API keys",
        validator=_literal_secret,
    ),
    DetectionRule(
        name="PASSWORD_ASSIGNMENT",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="Password assignment in code/config",
        pattern=(
            r"(?i)(?P<k>password|passwd|pwd)['\"]?" + _ASSIGN
            + r"(?P<q>['\"]?)(?P<v>[^\s'\"]{8,256})(?P<c>['\"]?)"
        ),
        human_description="Passwords or credentials",
        validator=_literal_secret,
    ),
    DetectionRule(
        name="CONNECTION_STRING",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="Database connection string with credentials",
        # scheme://user:password@host — a URL with no password, or one that
        # points at loopback, is an address rather than a secret.
        pattern=(
            r"(?i)(?:jdbc:[a-z0-9]{1,16}|mongodb(?:\+srv)?|mysql|mariadb|postgres(?:ql)?"
            r"|rediss?|amqps?|mssql|sqlserver)://"
            r"(?P<user>[^\s:@/]{0,128}):(?P<v>[^\s@/]{1,256})@"
            r"(?P<host>\[[0-9a-f:.]{2,45}\]|[^\s/:?,@\[\]`'\"<>(){}]{1,255})"
        ),
        human_description="Database connection strings with credentials",
        validator=_remote_with_credentials,
    ),
    DetectionRule(
        name="GENERIC_SECRET",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="Generic secret/token assignment",
        pattern=(
            r"(?i)(?P<k>secret|token|bearer)['\"]?\s*[=:]\s*"
            r"(?P<q>['\"]?)(?P<v>[A-Za-z0-9_\-/.+=]{20,256})(?P<c>['\"]?)"
        ),
        human_description="Secrets or tokens",
        validator=_literal_secret,
    ),
    DetectionRule(
        name="GITHUB_TOKEN",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="GitHub access token",
        pattern=(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{36,255})"
            r"(?![A-Za-z0-9_])"
        ),
        case_sensitive=True,
        human_description="GitHub access tokens",
    ),
    DetectionRule(
        name="ANTHROPIC_API_KEY",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="Anthropic API key",
        pattern=r"\bsk-ant-[A-Za-z0-9_\-]{24,255}",
        case_sensitive=True,
        human_description="Anthropic API keys",
    ),
    DetectionRule(
        name="OPENAI_API_KEY",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="OpenAI-style API key (sk-, sk-proj-)",
        # Anthropic keys (sk-ant-...) never match: the bare form allows no hyphens.
        pattern=(
            r"\bsk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{32,255}"
            r"|[A-Za-z0-9]{32,255})"
        ),
        case_sensitive=True,
        human_description="OpenAI-style API keys",
        validator=_mixed_alphanumeric,
    ),
    DetectionRule(
        name="NETRC_PASSWORD",
        tier=Tier.RESTRICTED,
        rule_type="regex",
        description="netrc machine/login/password entry",
        pattern=(
            r"(?i)\b(?:machine\s+\S{1,255}|default)\s+login\s+\S{1,255}"
            r"\s+password\s+(?P<v>\S{1,255})"
        ),
        human_description="netrc passwords",
        validator=_not_placeholder,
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
            "secrets.json", "vault.yml", ".netrc",
        ],
        human_description="Environment/secrets file",
    ),
]
