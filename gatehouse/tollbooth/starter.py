"""The starter config `gatehouse setup` writes (R17).

Rendered as commented YAML — not hidden in code — so the user can see and own
every rule. The rules are TRIPWIRES for the risky things agents actually do,
not a boundary: a shell can compose around any regex (limitation L7). They
target the virtual `claude` server, i.e. Claude Code's built-in tools via the
hook adapter, so only Claude Code's config carries them: a gateway (Claude
Desktop, Cursor) config starts with secret detection only.
Every rule is proven to fire on a realistic event and to stay silent on a
benign near-miss (tests/test_starter.py).
"""

from pathlib import Path

import yaml

from gatehouse.tollbooth.config import StdioUpstreamConfig, UpstreamConfig
from gatehouse.tollbooth.policy import KNOWN_RULE_DESCRIPTIONS

# (name, action, tool, field, regex). Regexes are YAML single-quoted below
# (backslashes literal; a ' is escaped as '' by the renderer). What each rule
# guards against is its `description` — policy.KNOWN_RULE_DESCRIPTIONS, shown
# to the user when the rule fires.
_RULES: tuple[tuple[str, str, str, str, str], ...] = (
    (
        "no-pipe-to-shell", "deny", "Bash", "command",
        r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(\S*/)?(ba|z|da)?sh\b"
        r"|\b(ba|z|da)?sh\s+-c\s+[\"']?\$\(\s*(curl|wget)\b"
        r"|\b(ba|z|da)?sh\s+<\(\s*(curl|wget)\b",
    ),
    (
        "credential-file-read", "require-approval", "Read", "file_path",
        # (?i): macOS filesystems are case-insensitive — /.AWS/Credentials is
        # the same file.
        r"(?i)(/\.ssh/id_[a-z0-9_]+$|/\.aws/credentials$"
        r"|(^|/)\.env(\.(?!example$|sample$|template$)[A-Za-z0-9_-]+)?$"
        r"|/\.netrc$|/\.pgpass$|/\.docker/config\.json$|/\.kube/config$)",
    ),
    (
        "credential-file-cat", "require-approval", "Bash", "command",
        r"(?i)\b(cat|less|more|head|tail|bat|cp|scp)\b[^|;&]*"
        r"(\.ssh/id_[a-z0-9_]+\b(?!\.pub)|\.aws/credentials|\.env\b(?!\.(example|sample|template))"
        r"|\.netrc|\.pgpass|\.kube/config)",
    ),
    (
        "destructive-rm", "require-approval", "Bash", "command",
        r"\brm\s+(-[a-zA-Z]*[rR][a-zA-Z]*\s+|--recursive\s+)(-{1,2}[a-zA-Z-]+\s+)*"
        r"[\"']?(/|~|\$HOME)[\"']?(/\*?)?(\s|$)",
    ),
    (
        "force-push", "require-approval", "Bash", "command",
        r"\bgit\s+(-\S+(\s+[^-\s]\S*)?\s+)*push\b.*(\s--force\b|\s-f\b|\s\+\S)",
    ),
    (
        "curl-upload", "require-approval", "Bash", "command",
        # Loopback targets are excluded: posting a fixture to a local dev server
        # is everyday testing, and a noisy first report gets gatehouse removed.
        # The exclusion applies only when nothing after `curl` names another
        # host by URL: "localhost" before the command, in a URL path, or beside
        # a remote URL does not silence the rule, and `localhost:x@evil.com`
        # is not loopback. (A remote host written WITHOUT a scheme next to a
        # quoted "localhost" still slips through — a tripwire, not a boundary.)
        # (?s): continuations and multi-line scripts are one command string.
        r"(?is)\bcurl\b(?=.*(\s(-d|--data(-binary|-raw|-urlencode)?)\s*@|\s-F\s*\S*=@"
        r"|\s(-T|--upload-file)\s))"
        r"((?=.*https?://(?!(localhost|127\.0\.0\.1|\[::1\])(:\d+)?([/?#'\"\s]|$)))"
        r"|(?!.*[\s'\"](https?://)?(localhost|127\.0\.0\.1|\[::1\])(:\d+)?([/?#'\"\s]|$)))",
    ),
)

STARTER_RULE_NAMES: tuple[str, ...] = tuple(rule[0] for rule in _RULES)


def _servers_block(servers: dict[str, UpstreamConfig]) -> str:
    if not servers:
        return "servers: {}\n"
    data: dict[str, dict] = {}
    for name, spec in servers.items():
        if isinstance(spec, StdioUpstreamConfig):
            entry: dict[str, object] = {"command": spec.command}
            if spec.args:
                entry["args"] = spec.args
            if spec.env:
                entry["env"] = spec.env
        else:
            entry = {"url": spec.url}
            if spec.headers:
                entry["headers"] = spec.headers
        data[name] = entry
    return yaml.safe_dump({"servers": data}, sort_keys=False, default_flow_style=False)


def _yaml_str(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def _rules_block() -> str:
    rules = []
    for name, action, tool, field, regex in _RULES:
        rules.append(
            f"    - name: {name}\n"
            f"      description: {_yaml_str(KNOWN_RULE_DESCRIPTIONS[name])}\n"
            f"      action: {action}\n"
            f"      server: claude\n"
            f"      tool: {tool}\n"
            f"      where:\n"
            f"        {field}:\n"
            f"          regex: {_yaml_str(regex)}\n"
        )
    return "".join(rules)


_HEADER = (
    "# gatehouse firewall config — written by `gatehouse setup`.\n"
    "#\n"
    "# Mode is set by `mode:` below; switch with `gatehouse mode enforce|observe`.\n"
    "#   observe  every tool call and result is checked and recorded; nothing is\n"
    "#            blocked or changed. See what would have happened: `gatehouse report`.\n"
    "#   enforce  rules block or ask, and secrets are stopped or masked.\n"
)

_CLAUDE_CODE_POLICY = (
    "# Rules, checked top to bottom; the first one that matches decides.\n"
    "#   action: deny              the call is blocked\n"
    "#   action: require-approval  you are asked, and can allow that one call\n"
    "#   `server: claude`          means Claude Code's own tools (Bash, Read, Write, …);\n"
    "#                             an MCP server's tools go by that server's name\n"
    "#   description               what the rule guards against, shown when it fires\n"
    "# These are tripwires for risky agent behavior, not a sandbox: a shell command\n"
    "# can always be written to slip past a pattern. Edit freely.\n"
)

_GATEWAY_POLICY = (
    "# Rules, checked top to bottom; the first one that matches decides. None to\n"
    "# start with: add them once you know what these servers' tools do, e.g.\n"
    "#   - name: no-deletes\n"
    "#     description: deleting files\n"
    "#     action: deny            # this app has no way to ask you, so use deny or allow\n"
    "#     server: <a name under `servers` above>\n"
    "#     tool: delete_file\n"
    "# This app reads the file when it starts: restart it after a change.\n"
)

_POLICY_KEYS = (
    "policy:\n"
    "  default: allow          # what happens to a call no rule matches\n"
    "  # failure_mode: if a check itself cannot run, `closed` blocks the call and\n"
    "  # `open` lets it through.\n"
    "  failure_mode: closed\n"
)

_DLP = (
    "# Secret detection: API keys, passwords, private keys, card numbers and Social\n"
    "# Security numbers are stopped when a tool call would send them out, and masked\n"
    "# in results before the AI sees them (the data itself is never changed).\n"
    "# Well-known test values (AWS's example keys, test card numbers) are ignored.\n"
    "# To skip your own test data, list its files or folders under dlp.exempt_paths:\n"
    "#   exempt_paths: ['~/code/myapp/tests/fixtures', '*.sample']\n"
    "dlp:\n"
    "  enabled: true\n"
)

_AUDIT_NOTE = (
    "# The audit log. `record: metadata` saves which tool ran and what was decided,\n"
    "# never the content; `record: full` also saves what was allowed through.\n"
)


def render_starter_config(
    *, servers: dict[str, UpstreamConfig], audit_log: Path, claude_code: bool = True
) -> str:
    """claude_code=False: a gateway client's config (Claude Desktop, Cursor) —
    the starter rules match Claude Code's own tools and could never fire there."""
    audit = yaml.safe_dump(
        {"audit": {"log": str(audit_log), "record": "metadata"}},
        sort_keys=False, default_flow_style=False,
    )
    if claude_code:
        policy = _CLAUDE_CODE_POLICY + _POLICY_KEYS + "  rules:\n" + _rules_block()
    else:
        policy = _GATEWAY_POLICY + _POLICY_KEYS + "  rules: []\n"
    return (
        _HEADER
        + "mode: observe\n\n"
        + _servers_block(servers)
        + "\n"
        + policy
        + "\n"
        + _DLP
        + "\n"
        + _AUDIT_NOTE
        + audit
    )
