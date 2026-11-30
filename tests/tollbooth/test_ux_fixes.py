"""UX fixes (suite R40, R43–R45, R48, R49, R54, R56, R58) in the firewall.

Messages are asserted WHOLE: a wording requirement is only pinned by the
sentence the user reads (P108).
"""

import io
import json
import re

import pytest
import yaml

from gatehouse.tollbooth.audit import AuditLogger, audit_key_from_env, verify_chain
from gatehouse.tollbooth.config import (
    ConfigError,
    config_digest,
    config_health,
    last_good_path,
    load_config,
)
from gatehouse.tollbooth.dlp import scan
from gatehouse.tollbooth.hook import record_suite_decision, run_hook
from gatehouse.tollbooth.main import main
from gatehouse.tollbooth.pipeline import Pipeline
from gatehouse.tollbooth.policy import Decision, Rule, evaluate
from gatehouse.tollbooth.proxy import Gateway
from gatehouse.tollbooth.report import Integrity, render_json, render_text, summarize
from gatehouse.tollbooth.starter import STARTER_RULE_NAMES, render_starter_config
from gatehouse.tollbooth.upstream import UpstreamError

REAL_AWS_KEY = "AKIAIOSFODNN7REALKEY"
REAL_CARD = "4539578763621486"
REAL_SSN = "123-45-6780"

RULES = """
policy:
  default: allow
  rules:
    - name: force-push
      action: require-approval
      server: claude
      tool: Bash
      where: {command: {regex: 'push --force'}}
    - name: no-pipe-to-shell
      action: deny
      server: claude
      tool: Bash
      where: {command: {regex: 'curl.*\\|\\s*sh'}}
    - name: house-rule
      action: deny
      server: claude
      tool: Bash
      description: touching the production database
      where: {command: {regex: 'psql prod'}}
    - name: bare
      action: deny
      server: claude
      tool: Bash
      where: {command: {regex: 'bare-deny'}}
"""


@pytest.fixture
def home(tmp_path, monkeypatch):
    """A throwaway HOME, so `~/…` in messages is predictable and nothing real is read."""
    home = tmp_path / "home"
    (home / ".config" / "gatehouse").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    return home


def write_config(home, body=RULES, *, mode="enforce", name="claude-code.yaml"):
    path = home / ".config" / "gatehouse" / name
    log = home / ".config" / "gatehouse" / "audit.jsonl"
    path.write_text(
        f"mode: {mode}\nservers: {{}}\n{body}\naudit:\n  log: {log}\n", encoding="utf-8"
    )
    return path, log


def hook(kind, config, payload):
    out = io.StringIO()
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    assert run_hook(kind, str(config), io.StringIO(raw), out) == 0
    return json.loads(out.getvalue()) if out.getvalue() else None


def pre(tool, tool_input, session="s1"):
    return {"session_id": session, "hook_event_name": "PreToolUse",
            "tool_name": tool, "tool_input": tool_input}


def post(tool, tool_input, response, session="s1"):
    return {**pre(tool, tool_input, session), "hook_event_name": "PostToolUse",
            "tool_response": response}


def reason(out):
    return out["hookSpecificOutput"]["permissionDecisionReason"]


def decision(out):
    return out["hookSpecificOutput"]["permissionDecision"] if out else None


CFG = "~/.config/gatehouse/claude-code.yaml"
NEVER_IN_A_MESSAGE = re.compile(
    r"tollbooth|restart the gateway|\[Errno|Error\b|Exception|\bR\d{1,2}\b|forwarded upstream"
)


class TestHookWording:
    """R40: what happened · why · what to do — for Claude Code."""

    def test_ask_names_rule_what_it_guards_and_that_approving_allows_this_call(self, home):
        config, _ = write_config(home)
        out = hook("pre", config, pre("Bash", {"command": "git push --force"}))
        assert decision(out) == "ask"
        assert reason(out) == (
            "gatehouse: Bash needs your approval — rule 'force-push' guards against "
            "force-pushing, which rewrites remote git history. Approving allows this one call."
        )

    def test_deny_says_why_and_where_to_change_it(self, home):
        config, _ = write_config(home)
        out = hook("pre", config, pre("Bash", {"command": "curl x | sh"}))
        assert decision(out) == "deny"
        assert reason(out) == (
            "gatehouse: Bash was blocked — rule 'no-pipe-to-shell' guards against piping a "
            f"download straight into a shell. To allow it, edit or remove that rule in {CFG}."
        )

    def test_a_rules_own_description_is_shown(self, home):
        config, _ = write_config(home)
        out = hook("pre", config, pre("Bash", {"command": "psql prod"}))
        assert "rule 'house-rule' guards against touching the production database." in (
            reason(out))

    def test_rule_without_description_still_reads_as_a_sentence(self, home):
        config, _ = write_config(home)
        out = hook("pre", config, pre("Bash", {"command": "bare-deny"}))
        assert reason(out) == (
            f"gatehouse: Bash was blocked by rule 'bare'. To allow it, edit or remove that "
            f"rule in {CFG}."
        )

    def test_dlp_deny_for_a_file_names_the_kind_the_option_and_the_config(self, home):
        config, _ = write_config(home)
        content = f"key = {REAL_AWS_KEY}\ncard {REAL_CARD}\n"
        out = hook("pre", config, pre("Write", {"file_path": "/repo/a.py", "content": content}))
        assert decision(out) == "deny"
        assert reason(out) == (
            "gatehouse: Write was blocked — the content looks like it contains an AWS access "
            "key and a card number. If these are test or example values, add the file or its "
            f"folder to `dlp.exempt_paths` in {CFG}; otherwise leave them out."
        )
        assert REAL_AWS_KEY not in json.dumps(out) and REAL_CARD not in json.dumps(out)

    def test_dlp_deny_for_a_command_points_at_the_override(self, home):
        config, _ = write_config(home)
        out = hook("pre", config, pre("Bash", {"command": f"echo {REAL_AWS_KEY}"}))
        assert reason(out) == (
            "gatehouse: Bash was blocked — its input looks like it contains an AWS access key. "
            "Leave the value out (read it from an environment variable or a file instead); to "
            "allow this kind of value, set `requests: allow` under `dlp.overrides` for "
            f"aws-access-key in {CFG}."
        )

    def test_malformed_event_has_no_class_name(self, home):
        config, _ = write_config(home)
        out = hook("pre", config, "{not json")
        assert reason(out) == (
            "gatehouse: the firewall could not read this tool call (unexpected format). "
            "The call could not be checked, so it was blocked."
        )

    def test_missing_config_says_so_once_with_a_home_relative_path(self, home):
        missing = home / ".config" / "gatehouse" / "claude-code.yaml"
        out = hook("pre", missing, pre("Bash", {"command": "ls"}))
        assert reason(out) == (
            f"gatehouse: the config file {CFG} does not exist. Check it with `gatehouse "
            f"gateway validate -c {CFG}`. The call could not be checked, so it was blocked."
        )

    def test_broken_yaml_in_observe_mode_is_a_notice_not_a_block(self, home):
        config, _ = write_config(home, mode="observe")
        config.write_text("mode: observe\nservers: {}\npolicy: 7\n", encoding="utf-8")
        out = hook("pre", config, pre("Bash", {"command": "ls"}))
        assert "hookSpecificOutput" not in out
        assert out["systemMessage"].startswith(f"gatehouse: the config file {CFG} is not valid: ")
        assert out["systemMessage"].endswith(
            f"Check it with `gatehouse gateway validate -c {CFG}`. Observe mode: this call "
            "went ahead unchecked."
        )

    @pytest.mark.parametrize("payload", [
        pre("Bash", {"command": "git push --force"}),
        pre("Bash", {"command": "curl x | sh"}),
        pre("Bash", {"command": f"echo {REAL_AWS_KEY}"}),
        pre("Write", {"file_path": "/x", "content": REAL_SSN}),
        "{not json",
    ])
    def test_no_jargon_in_any_hook_message(self, home, payload):
        config, _ = write_config(home)
        text = reason(hook("pre", config, payload))
        assert not NEVER_IN_A_MESSAGE.search(text), text
        assert str(home) not in text  # the path is written once, as ~/…

    def test_path_with_a_space_is_quoted_in_the_command(self, tmp_path, monkeypatch):
        monkeypatch.setenv("HOME", str(tmp_path))
        missing = tmp_path / "my configs" / "fw.yaml"
        out = hook("pre", missing, pre("Bash", {"command": "ls"}))
        assert f"validate -c '{missing}'`" in reason(out)


class TestGatewayWording:
    """R40 for MCP clients: no prompt exists, and the gateway reads its config at start."""

    RULES = [
        Rule(name="needs-ok", action="require-approval", server="shell"),
        Rule(name="no-rm", action="deny", server="fs", description="deleting files"),
    ]

    def test_require_approval_explains_there_is_no_prompt(self):
        result = evaluate("shell", "exec", {}, self.RULES, Decision.ALLOW,
                          config_hint="~/.config/gatehouse/cursor.yaml")
        assert result.message == (
            "gatehouse: shell/exec was blocked — rule 'needs-ok' asks for approval, and this "
            "app has no way to ask you. To allow it, set that rule's action to allow in "
            "~/.config/gatehouse/cursor.yaml and restart this app."
        )

    def test_deny_names_what_the_rule_guards(self):
        result = evaluate("fs", "rm", {}, self.RULES, Decision.ALLOW)
        assert result.message == (
            "gatehouse: fs/rm was blocked — rule 'no-rm' guards against deleting files. To "
            "allow it, edit or remove that rule in the firewall config and restart this app."
        )

    def test_default_deny(self):
        result = evaluate("fs", "rm", {}, [], Decision.DENY)
        assert result.message == (
            "gatehouse: fs/rm was blocked — the firewall blocks every call no rule allows. "
            "To allow it, add an allow rule in the firewall config and restart this app."
        )

    def test_dlp_block_says_nothing_was_sent(self):
        from gatehouse.tollbooth.dlp import DlpRequestInterceptor
        from gatehouse.tollbooth.pipeline import ToolCall

        dlp = DlpRequestInterceptor(config_hint="~/x.yaml")
        result = dlp.check_request(ToolCall("github", "create_issue", {"body": REAL_AWS_KEY}))
        assert result.message == (
            "gatehouse: github/create_issue was blocked — its arguments look like they "
            "contain an AWS access key, so nothing was sent to github. Remove the value and "
            "try again; to allow this kind of value, set `requests: allow` under "
            "`dlp.overrides` for aws-access-key in ~/x.yaml and restart this app."
        )

    def test_description_is_optional_and_does_not_move_an_old_configs_digest(self, home):
        config, _ = write_config(home)
        loaded = load_config(config)
        assert [r.description for r in loaded.policy.rules] == [
            None, None, "touching the production database", None]
        old = "policy:\n  rules:\n    - {name: r, action: deny, server: claude, tool: Bash}\n"
        bare = load_config(write_config(home, old, name="b.yaml")[0])
        dumped = bare.model_dump(mode="json", exclude={"mode"})
        del dumped["dlp"]["exempt_paths"]  # the shape before these fields existed
        (rule,) = dumped["policy"]["rules"]
        del rule["description"]
        import hashlib

        legacy = hashlib.sha256(json.dumps(dumped, sort_keys=True).encode()).hexdigest()
        assert config_digest(bare) == legacy


class TestExampleValues:
    """R43: values everyone knows are fake never deny — a real one beside them still does."""

    @pytest.mark.parametrize("text", [
        "AKIAIOSFODNN7EXAMPLE",
        "AKIAI44QH8DHBEXAMPLE",
        "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        'AWS_SECRET_ACCESS_KEY="je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY"',
        "4111111111111111", "4111 1111 1111 1111", "4111-1111-1111-1111",
        "4242424242424242", "4242 4242 4242 4242", "5555555555554444",
        "378282246310005", "3782 822463 10005", "6011111111111117",
        "4000056655665556", "5200828282828210", "5105105105105100",
        "4012888888881881", "371449635398431", "4000000000000002",
        "000-12-3456", "666-12-3456", "900-12-3456", "999-99-9999",
        "123-00-4567", "123-45-0000", "123-45-6789",
        "postgres://user:password@localhost:5432/app",
        "postgresql://app:hunter2hunter2@127.0.0.1/app",
        "mysql://root:rootpassword@[::1]:3306/x",
        '"redis://default:devpassword@localhost"',
        "mongodb://admin:adminpass@localhost/?authSource=admin",
    ])
    def test_example_value_is_not_a_finding(self, text):
        assert scan(text) == []

    @pytest.mark.parametrize(("text", "found"), [
        (REAL_AWS_KEY, "aws-access-key"),
        ("AKIAIOSFODNN7EXAMPLF", "aws-access-key"),  # one letter off the documented key
        ("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEZ", "aws-secret-key"),
        (REAL_CARD, "pan"),
        ("4111111111111129", "pan"),  # Luhn-valid neighbour of the test number
        (REAL_SSN, "ssn"),
        ("123-45-6788", "ssn"),
        ("postgres://user:password@db.internal:5432/app", "connection-string"),
        ("postgres://user:password@localhost.evil.com/app", "connection-string"),
        ("postgres://user:password@localhost@db.evil.com/app", "connection-string"),
        ("postgres://user:password@127.0.0.1.evil.com/app", "connection-string"),
        ("postgres://user:password@localhost:5432@db.evil.com/app", "connection-string"),
        # a host list or a host= parameter can name a remote server after localhost
        ("postgres://u:realpassw0rd@localhost:5432,db.prod.example.com:5432/app",
         "connection-string"),
        ("mongodb://u:realpassw0rd@localhost:27017,prod.example.com/?replicaSet=rs0",
         "connection-string"),
        ("postgresql://u:realpassw0rd@localhost/app?host=db.prod.example.com",
         "connection-string"),
        ("postgresql://u:realpassw0rd@localhost/app?x=1&hostaddr=10.0.0.5", "connection-string"),
    ])
    def test_near_miss_is_still_found(self, text, found):
        assert [d.pattern_id for d in scan(text)] == [found]

    def test_real_value_next_to_examples_still_denies(self, home):
        config, _ = write_config(home)
        content = (
            "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\ncard: 4242424242424242\n"
            f"ssn: 123-45-6789\nreal: {REAL_SSN}\n"
        )
        out = hook("pre", config, pre("Write", {"file_path": "/repo/t.py", "content": content}))
        assert decision(out) == "deny"
        assert "contains a Social Security number. " in reason(out)

    def test_examples_alone_pass_in_enforce_mode(self, home):
        config, _ = write_config(home)
        content = (
            "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
            "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
            "card: 4111 1111 1111 1111\nssn: 123-45-6789\n"
            "DATABASE_URL=postgres://user:password@localhost/app\n"
        )
        assert hook("pre", config, pre("Write", {"file_path": "/r/README.md",
                                                 "content": content})) is None
        assert hook("post", config, post("Read", {"file_path": "/r/README.md"}, content)) is None


class TestExemptPaths:
    """R44: `dlp.exempt_paths` — file tools on those paths skip DLP."""

    BODY = ("dlp:\n  exempt_paths:\n    - ~/proj/tests/fixtures\n    - '*.sample'\n"
            "    - docs/examples/*\n")
    SECRET = f"ssn {REAL_SSN} card {REAL_CARD}"

    @pytest.mark.parametrize(("tool", "arg"), [
        ("Write", "file_path"), ("Edit", "file_path"), ("MultiEdit", "file_path"),
        ("NotebookEdit", "notebook_path"), ("Read", "file_path"),
    ])
    def test_file_tools_on_an_exempt_path_are_not_scanned(self, home, tool, arg):
        config, _ = write_config(home, self.BODY)
        inside = {arg: str(home / "proj/tests/fixtures/people.csv"), "content": self.SECRET}
        outside = {arg: str(home / "proj/src/people.csv"), "content": self.SECRET}
        assert hook("pre", config, pre(tool, inside)) is None
        assert decision(hook("pre", config, pre(tool, outside))) == "deny"

    @pytest.mark.regression
    def test_an_exempt_path_never_launders_a_read(self, home):
        """Orchestrator review: exempting Read results let `cp secret tests/fixtures/x`
        followed by a Read return the secret unmasked. Exempt paths cover writes only."""
        config, _ = write_config(home, self.BODY)
        inside = {"file_path": str(home / "proj/tests/fixtures/people.csv")}
        out = hook("post", config, post("Read", inside, self.SECRET))
        assert REAL_SSN not in out["hookSpecificOutput"]["updatedToolOutput"]

    @pytest.mark.parametrize(("path", "exempt"), [
        ("~/proj/tests/fixtures/deep/er/x.json", True),   # everything beneath a folder
        ("~/proj/tests/fixtures", True),
        ("~/proj/tests/fixtures-real/x.json", False),     # a sibling that shares the prefix
        ("~/proj/tests/fixtures/../../secrets.env", False),  # normalized before matching
        ("/srv/app/config.sample", True),                 # *.sample anywhere
        ("/srv/app/config.sample.real", False),
        ("/srv/app/docs/examples/a.md", True),            # relative pattern, any depth
        ("/srv/app/docs/examples-old/a.md", False),
    ])
    def test_matching(self, home, path, exempt):
        config, _ = write_config(home, self.BODY)
        path = path.replace("~", str(home))
        out = hook("pre", config, pre("Write", {"file_path": path, "content": self.SECRET}))
        assert (out is None) is exempt

    def test_no_tool_result_is_exempt(self, home):
        config, _ = write_config(home, self.BODY)
        inside = {"file_path": str(home / "proj/tests/fixtures/people.csv")}
        out = hook("post", config, post("Edit", inside, self.SECRET))
        assert REAL_SSN not in out["hookSpecificOutput"]["updatedToolOutput"]

    def test_root_pattern_covers_everything(self, home):
        config, _ = write_config(home, "dlp:\n  exempt_paths: ['/']\n")
        call = pre("Write", {"file_path": "/srv/a.py", "content": self.SECRET})
        assert hook("pre", config, call) is None

    def test_only_file_tools_are_exempted(self, home):
        config, _ = write_config(home, self.BODY)
        cmd = {"command": f"echo {REAL_SSN}", "file_path": str(home / "proj/tests/fixtures/x")}
        assert decision(hook("pre", config, pre("Bash", cmd))) == "deny"
        mcp = pre("mcp__fs__Write", {"file_path": str(home / "proj/tests/fixtures/x"),
                                     "content": self.SECRET})
        assert decision(hook("pre", config, mcp)) == "deny"

    def test_exempt_paths_must_be_a_list_of_strings(self, home):
        config, _ = write_config(home, "dlp:\n  exempt_paths: yes\n")
        with pytest.raises(ConfigError, match="dlp.exempt_paths"):
            load_config(config)


class TestRedactionContext:
    """R45: the model is told what was masked, and that the file itself is unchanged."""

    def test_read_redaction_counts_kinds_and_says_the_file_is_unchanged(self, home):
        config, _ = write_config(home)
        text = f"a {REAL_SSN}\nb 987-65-4321\nb2 234-56-7890\ncard {REAL_CARD}\n"
        out = hook("post", config, post("Read", {"file_path": "/repo/t.csv"}, text))
        out = out["hookSpecificOutput"]
        assert out["updatedToolOutput"] == (
            "a [REDACTED-IN-TRANSIT:ssn]\nb 987-65-4321\nb2 [REDACTED-IN-TRANSIT:ssn]\n"
            "card [REDACTED-IN-TRANSIT:pan]\n"
        )
        assert out["additionalContext"] == (
            "gatehouse masked 2 Social Security numbers and 1 card number in this result "
            "before you saw it (shown as [REDACTED-IN-TRANSIT:…]). The file on disk is "
            "unchanged and still holds the real values: never write a marker into a file, "
            "and an edit that quotes a masked line will not match. If that stops your task, "
            "tell the user which file and line: they can make that edit themselves."
        )

    def test_bash_redaction_keeps_the_output_shape_and_adds_context(self, home):
        config, _ = write_config(home)
        response = {"stdout": f"key {REAL_AWS_KEY}", "stderr": "", "interrupted": False,
                    "isImage": False}
        out = hook("post", config, post("Bash", {"command": "env"}, response))["hookSpecificOutput"]
        assert out["updatedToolOutput"] == {**response,
                                            "stdout": "key [REDACTED-IN-TRANSIT:aws-access-key]"}
        assert out["additionalContext"] == (
            "gatehouse masked 1 AWS access key in this result before you saw it (shown as "
            "[REDACTED-IN-TRANSIT:…]). Only your view changed — the data itself is "
            "untouched. Never copy a marker into a file or a command."
        )

    def test_a_marker_already_in_the_file_is_not_counted(self, home):
        config, _ = write_config(home)
        text = f"old [REDACTED-IN-TRANSIT:ssn] new {REAL_SSN}"
        out = hook("post", config, post("Read", {"file_path": "/r/x"}, text))["hookSpecificOutput"]
        assert out["additionalContext"].startswith("gatehouse masked 1 Social Security number in")

    def test_nothing_redacted_means_no_output_at_all(self, home):
        config, _ = write_config(home)
        assert hook("post", config, post("Read", {"file_path": "/r/x"}, "plain text")) is None

    def test_observe_mode_redacts_nothing_and_says_nothing(self, home):
        config, _ = write_config(home, mode="observe")
        assert hook("post", config, post("Read", {"file_path": "/r/x"}, REAL_SSN)) is None


class FakeUpstream:
    def __init__(self, name, tools=(), error=None):
        self.name, self._tools, self._error = name, tools, error
        self.started = self.closed = False

    async def start(self):
        if self._error is not None:
            raise self._error
        self.started = True

    async def list_tools(self):
        import mcp.types as types

        return [types.Tool(name=t, inputSchema={"type": "object"}) for t in self._tools]

    async def call_tool(self, tool, args):
        import mcp.types as types

        return types.CallToolResult(content=[types.TextContent(type="text", text="ok")])

    async def aclose(self):
        self.closed = True


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
class TestDegradedStart:
    """R48: the gateway serves the upstreams that work."""

    def gateway(self, upstreams, stream=None):
        audit = AuditLogger(stream) if stream is not None else None
        return Gateway(upstreams={u.name: u for u in upstreams}, pipeline=Pipeline(audit=audit))

    async def test_failed_upstream_is_skipped_logged_and_audited(self, caplog):
        stream = io.StringIO()
        good, after = FakeUpstream("notes", ["read"]), FakeUpstream("files", ["list"])
        bad = FakeUpstream("broken", ["x"], UpstreamError("server 'broken' did not start: "
                                                          "command not found (nope)"))
        gateway = self.gateway([good, bad, after], stream)
        await gateway.start_upstreams()
        assert good.started and after.started and not good.closed
        tools = await gateway._refresh_tools()
        assert sorted(t.name for t in tools) == ["files_list", "notes_read"]
        assert gateway.failed == {
            "broken": "server 'broken' did not start: command not found (nope)"}
        assert "server 'broken' did not start: command not found (nope)" in caplog.text
        (event,) = [json.loads(line) for line in stream.getvalue().splitlines()]
        assert (event["event"], event["server"], event["reason"]) == (
            "upstream-failed", "broken", "server 'broken' did not start: command not found (nope)")

    async def test_all_failing_serves_an_empty_tool_list(self):
        gateway = self.gateway([FakeUpstream("a", ["x"], UpstreamError("no a")),
                                FakeUpstream("b", ["y"], RuntimeError("secret-arg"))])
        await gateway.start_upstreams()
        assert await gateway._refresh_tools() == []
        assert gateway.failed["b"] == "server 'b' did not start (unexpected error)"

    async def test_calling_a_tool_of_a_failed_server_says_why(self):
        gateway = self.gateway([FakeUpstream("notes", ["read"]),
                                FakeUpstream("broken", ["x"], UpstreamError("server 'broken' "
                                                                            "did not start"))])
        await gateway.start_upstreams()
        result = await gateway._handle_call("broken_x", {})
        assert result.isError and result.content[0].text == (
            "gatehouse: broken_x is unavailable — server 'broken' did not start. "
            "Run `gatehouse status` for details."
        )

    async def test_real_missing_command_is_named_plainly(self, make_upstream_config):
        from gatehouse.tollbooth.upstream import StdioUpstream

        upstream = StdioUpstream("ghost", make_upstream_config(command="/nonexistent/ghost-mcp"))
        with pytest.raises(UpstreamError) as excinfo:
            await upstream.start()
        assert str(excinfo.value) == (
            "server 'ghost' did not start: command not found (/nonexistent/ghost-mcp)")

    async def test_cancellation_is_not_swallowed(self):
        import anyio

        class Hung(FakeUpstream):
            async def start(self):
                await anyio.sleep(30)

        gateway = self.gateway([Hung("slow")])
        with anyio.move_on_after(0.05) as scope:
            await gateway.start_upstreams()
        assert scope.cancelled_caught and gateway.failed == {}


class TestLastGood:
    """R49: a config that stops loading falls back to the last version that loaded."""

    BROKEN = "mode: enforce\nservers: {}\npolicy: [oops\n"

    def test_good_load_keeps_a_private_copy_and_rewrites_only_on_change(self, home):
        config, _ = write_config(home)
        copy = last_good_path(config)
        assert copy.name == "claude-code.yaml.last-good" and not copy.exists()
        hook("pre", config, pre("Bash", {"command": "ls"}))
        assert copy.read_bytes() == config.read_bytes()
        assert copy.stat().st_mode & 0o777 == 0o600
        stamp = copy.stat().st_mtime_ns, copy.stat().st_ino
        hook("pre", config, pre("Bash", {"command": "ls"}))
        assert (copy.stat().st_mtime_ns, copy.stat().st_ino) == stamp  # untouched
        config.write_text(config.read_text() + "# edited\n", encoding="utf-8")
        hook("pre", config, pre("Bash", {"command": "ls"}))
        assert copy.read_bytes() == config.read_bytes()
        assert [p.name for p in config.parent.iterdir() if "tmp" in p.name] == []

    def test_broken_config_uses_the_copy_and_says_so(self, home):
        config, _ = write_config(home)
        hook("pre", config, pre("Bash", {"command": "ls"}))
        good = config.read_bytes()
        config.write_text(self.BROKEN, encoding="utf-8")
        out = hook("pre", config, pre("Bash", {"command": "curl x | sh"}))
        assert decision(out) == "deny" and "no-pipe-to-shell" in reason(out)  # still enforced
        assert out["systemMessage"] == (
            f"gatehouse: the config file {CFG} is not valid YAML: while parsing a flow "
            "sequence expected ',' or ']', but got '<stream end>' (line 4, column 1), so the "
            "last version that worked is in use. Check it with `gatehouse gateway validate "
            f"-c {CFG}`."
        )
        assert last_good_path(config).read_bytes() == good  # a broken file never replaces it
        allowed = hook("pre", config, pre("Bash", {"command": "ls"}))
        assert set(allowed) == {"systemMessage"}  # the call itself is untouched

    def test_copy_is_the_bytes_that_were_validated_not_a_second_read(self, home, monkeypatch):
        from gatehouse.tollbooth import config as config_module

        config, _ = write_config(home)
        good = config.read_bytes()
        real = config_module._load_config_bytes

        def load_then_editor_saves_garbage(path):
            loaded = real(path)
            config.write_text("half-saved: [", encoding="utf-8")
            return loaded

        monkeypatch.setattr(config_module, "_load_config_bytes", load_then_editor_saves_garbage)
        hook("pre", config, pre("Bash", {"command": "ls"}))
        assert last_good_path(config).read_bytes() == good

    def test_stale_notice_does_not_swallow_a_failure_notice(self, home):
        config, _ = write_config(home, mode="observe")
        hook("pre", config, pre("Bash", {"command": "ls"}))
        config.write_text(self.BROKEN, encoding="utf-8")
        message = hook("pre", config, "{not json")["systemMessage"]
        assert "so the last version that worked is in use." in message
        assert message.endswith("Observe mode: this call went ahead unchecked.")

    def test_post_hook_uses_the_copy_without_repeating_the_notice(self, home):
        config, _ = write_config(home)
        hook("pre", config, pre("Bash", {"command": "ls"}))
        config.write_text(self.BROKEN, encoding="utf-8")
        out = hook("post", config, post("Read", {"file_path": "/r/x"}, REAL_SSN))
        assert "systemMessage" not in out
        assert out["hookSpecificOutput"]["updatedToolOutput"] == "[REDACTED-IN-TRANSIT:ssn]"

    def test_deleted_config_also_falls_back(self, home):
        config, _ = write_config(home)
        hook("pre", config, pre("Bash", {"command": "ls"}))
        config.unlink()
        out = hook("pre", config, pre("Bash", {"command": "curl x | sh"}))
        assert decision(out) == "deny"
        assert out["systemMessage"].startswith(
            f"gatehouse: the config file {CFG} does not exist, so")

    def test_without_a_copy_enforce_denies_and_observe_allows_with_a_notice(self, home):
        config, _ = write_config(home)
        config.write_text(self.BROKEN, encoding="utf-8")
        assert decision(hook("pre", config, pre("Bash", {"command": "ls"}))) == "deny"
        config.write_text("mode: observe\nservers: {}\npolicy: 7\n", encoding="utf-8")
        out = hook("pre", config, pre("Bash", {"command": "ls"}))
        assert set(out) == {"systemMessage"} and "went ahead unchecked" in out["systemMessage"]

    def test_config_health(self, home):
        config, _ = write_config(home)
        assert config_health(config) == ("ok", "")
        assert not last_good_path(config).exists()  # asking never writes
        config.write_text(self.BROKEN, encoding="utf-8")
        status, why = config_health(config)
        assert status == "broken" and why.startswith(f"the config file {CFG} is not valid YAML")
        write_config(home)
        hook("pre", config, pre("Bash", {"command": "ls"}))
        config.write_text(self.BROKEN, encoding="utf-8")
        assert config_health(config) == ("using-last-good", why)
        last_good_path(config).write_text("not: [valid", encoding="utf-8")
        assert config_health(config)[0] == "broken"


def events(log):
    return [json.loads(line) for line in log.read_text().splitlines()]


class TestSuiteDecisions:
    """R54a: read-guard asks and self-protection denials reach the audit log and the report."""

    EVENT = {"session_id": "sess-9", "tool_name": "Read",
             "tool_input": {"file_path": "/Users/x/secret-customers.csv"}}

    def test_recorded_as_a_chained_event_without_paths_or_values(self, home):
        config, log = write_config(home)
        hook("pre", config, pre("Bash", {"command": "ls"}))
        record_suite_decision(str(config), self.EVENT, stage="read-guard", decision="ask",
                              reason_id="restricted")
        record_suite_decision(str(config), {**self.EVENT, "tool_name": "Edit"},
                              stage="self-protection", decision="deny", reason_id="settings")
        recorded = [e for e in events(log) if e["event"] == "suite-decision"]
        assert [(e["stage"], e["decision"], e["reason_id"], e["tool"], e["session"])
                for e in recorded] == [
            ("read-guard", "ask", "restricted", "Read", "sess-9"),
            ("self-protection", "deny", "settings", "Edit", "sess-9"),
        ]
        assert "secret-customers" not in log.read_text()
        assert verify_chain(log).events == len(events(log))  # links into the same chain

    @pytest.mark.parametrize("bad", [
        {"stage": "nonsense", "decision": "ask"},
        {"stage": "read-guard", "decision": "maybe"},
    ])
    def test_unknown_stage_or_decision_is_dropped_not_raised(self, home, bad):
        config, log = write_config(home)
        record_suite_decision(str(config), self.EVENT, reason_id="x", **bad)
        assert not log.exists()

    @pytest.mark.parametrize("event", [None, [], {"tool_name": 7, "session_id": ["x"]}])
    def test_never_raises(self, home, event):
        config, _ = write_config(home)
        record_suite_decision(str(config), event, stage="read-guard", decision="ask", reason_id="r")
        record_suite_decision(str(home / "absent.yaml"), self.EVENT, stage="read-guard",
                              decision="ask", reason_id="r")
        (home / "ro").mkdir()
        unwritable = home / "ro" / "c.yaml"
        unwritable.write_text("servers: {}\naudit:\n  log: /nonexistent-dir/x/y/audit.jsonl\n")
        record_suite_decision(str(unwritable), self.EVENT, stage="read-guard", decision="ask",
                              reason_id="r")

    def test_report_counts_them(self):
        def suite(stage, decision, tool="Read"):
            return {"event": "suite-decision", "stage": stage, "decision": decision,
                    "reason_id": "r", "tool": tool, "session": "s",
                    "ts": "2026-11-19T10:00:00+00:00"}

        summary = summarize([suite("read-guard", "ask")] * 3
                            + [suite("self-protection", "deny", "Edit")] * 2
                            + [suite("self-protection", "ask", "Edit")])
        text = render_text(summary, Integrity(ok=True, detail="6 events"), None)
        assert "Read guard asked ×3\n" in text
        assert "Self-protection blocked ×2\n" in text
        assert "Self-protection asked ×1\n" in text
        assert "Nothing recorded yet" not in text
        data = json.loads(render_json(summary, Integrity(ok=True, detail=""), None))
        assert {"stage": "read-guard", "decision": "ask", "count": 3} in data["suite"]


def cli(monkeypatch, capsys, *argv):
    with pytest.raises(SystemExit) as excinfo:
        main(list(argv))
    captured = capsys.readouterr()
    return excinfo.value.code, captured.out, captured.err


def write_log(log, decisions):
    with open(log, "a", encoding="utf-8") as stream:
        audit = AuditLogger(stream, path=log, session_id="s1")
        for fields in decisions:
            audit.decision(path="request", server="claude", tool="Bash", call_id="c", **fields)


class TestReport:
    def test_before_any_activity_exits_zero(self, home, monkeypatch, capsys):
        code, out, err = cli(monkeypatch, capsys, "report")
        assert (code, out, err) == (
            0, "Nothing recorded yet — use your agent, then run this again.\n", "")

    def test_empty_log_says_the_same(self, home, monkeypatch, capsys):
        _, log = write_config(home)
        log.write_text("")
        code, out, _ = cli(monkeypatch, capsys, "report")
        assert code == 0 and "Nothing recorded yet — use your agent, then run this again." in out

    def test_an_explicit_log_that_does_not_exist_is_still_an_error(self, home, monkeypatch, capsys):
        code, _, err = cli(monkeypatch, capsys, "report", "--log", str(home / "typo.jsonl"))
        assert code == 2 and "typo.jsonl" in err

    def test_hint_is_the_mode_command_not_a_yaml_edit(self, home, monkeypatch, capsys):
        config, log = write_config(home, mode="observe")
        hook("pre", config, pre("Bash", {"command": "curl x | sh"}))
        code, out, _ = cli(monkeypatch, capsys, "report")
        assert code == 0
        assert out.rstrip().endswith("To start blocking these, run `gatehouse mode enforce`.")
        assert "mode: enforce" not in out and "restart" not in out.lower()
        assert "Observe mode — these were recorded, not stopped:" in out

    def test_hint_mentions_a_restart_only_for_gateway_apps(self, home, monkeypatch, capsys):
        config, log = write_config(home, mode="observe")
        hook("pre", config, pre("Bash", {"command": "curl x | sh"}))
        desktop = home / ".config/gatehouse/claude-desktop.yaml"
        desktop.write_text(f"mode: observe\nservers:\n  notes: {{command: notes-mcp}}\n"
                           f"audit:\n  log: {log}\n")
        _, out, _ = cli(monkeypatch, capsys, "report")
        assert out.rstrip().endswith(
            "To start blocking these, run `gatehouse mode enforce`. Claude Code follows at "
            "once; restart Claude Desktop or Cursor for it to apply there."
        )

    def test_in_enforce_mode_observe_history_reads_as_history(self, home, monkeypatch, capsys):
        config, log = write_config(home, mode="observe")
        hook("pre", config, pre("Bash", {"command": "curl x | sh"}))
        write_config(home, mode="enforce")
        _, out, _ = cli(monkeypatch, capsys, "report")
        assert "Earlier, in observe mode — recorded at the time, not stopped:" in out
        assert "Observe mode — these" not in out and "gatehouse mode enforce" not in out

    def test_json_hint_carries_the_command(self, home, monkeypatch, capsys):
        config, _ = write_config(home, mode="observe")
        hook("pre", config, pre("Bash", {"command": "curl x | sh"}))
        _, out, _ = cli(monkeypatch, capsys, "report", "--json")
        assert json.loads(out)["enforce_hint"]["command"] == "gatehouse mode enforce"

    def test_recovered_log_is_a_gap_not_broken(self):
        text = render_text(summarize([]), Integrity(ok=False, detail="x", recovered_lines=2), None)
        assert text.splitlines()[0] == (
            "⚠ Audit log has a gap: 2 damaged line(s) were skipped and logging carried on. "
            "Anything recorded in them is lost."
        )
        assert "BROKEN" not in text

    def test_upstream_failures_are_listed(self):
        failed = {"event": "upstream-failed", "server": "notes", "reason": "x", "session": "g",
                  "ts": "2026-11-19T10:00:00+00:00"}
        text = render_text(summarize([failed, failed]), Integrity(ok=True, detail=""), None)
        assert "Servers that did not start (their tools were unavailable):\n  notes  ×2\n" in text


class TestAuditCommands:
    """R54d: `--log` defaults to the suite's log; verify speaks plainly."""

    def test_verify_defaults_to_the_suite_log(self, home, monkeypatch, capsys):
        config, log = write_config(home)
        hook("pre", config, pre("Bash", {"command": "ls"}))
        code, out, _ = cli(monkeypatch, capsys, "audit", "verify")
        assert code == 0
        assert out.splitlines()[0] == (
            "Audit log intact: 2 events (~/.config/gatehouse/audit.jsonl).")

    def test_verify_of_a_damaged_log_says_what_that_means(self, home, monkeypatch, capsys):
        config, log = write_config(home)
        hook("pre", config, pre("Bash", {"command": "ls"}))
        hook("pre", config, pre("Bash", {"command": "ls"}))
        lines = log.read_text().splitlines()
        log.write_text("\n".join([lines[0], *lines[2:]]) + "\n")
        code, out, err = cli(monkeypatch, capsys, "audit", "verify")
        assert code == 1 and out == ""
        assert err == (
            "Audit log damaged: line 2 of ~/.config/gatehouse/audit.jsonl is out of order "
            "(an event before it was removed or moved).\n"
            "The log can no longer prove what happened: events were changed, removed or "
            "reordered after they were written.\n"
        )

    def test_verify_before_any_activity(self, home, monkeypatch, capsys):
        code, out, err = cli(monkeypatch, capsys, "audit", "verify")
        assert (code, out) == (0, "Nothing recorded yet — there is no audit log at "
                                  "~/.config/gatehouse/audit.jsonl.\n")

    def test_query_and_replay_default_to_the_suite_log(self, home, monkeypatch, capsys):
        config, log = write_config(home)
        hook("pre", config, pre("Bash", {"command": "curl x | sh"}, session="sess-q"))
        code, out, _ = cli(monkeypatch, capsys, "audit", "query", "--decision", "deny")
        assert code == 0 and json.loads(out)["reason_id"] == "no-pipe-to-shell"
        code, out, _ = cli(monkeypatch, capsys, "audit", "replay", "sess-q")
        assert code == 0 and out.startswith("session sess-q")

    def test_explicit_log_still_wins(self, home, monkeypatch, capsys, tmp_path):
        other = tmp_path / "other.jsonl"
        other.write_text("")
        code, out, _ = cli(monkeypatch, capsys, "audit", "verify", "--log", str(other))
        assert code == 0 and "0 events" in out and "other.jsonl" in out


class TestNames:
    """R56: gatehouse names are primary; the old ones still work."""

    def test_audit_key_env(self, monkeypatch):
        monkeypatch.delenv("GATEHOUSE_AUDIT_KEY", raising=False)
        monkeypatch.delenv("TOLLBOOTH_AUDIT_KEY", raising=False)
        assert audit_key_from_env() is None
        monkeypatch.setenv("TOLLBOOTH_AUDIT_KEY", "old")
        assert audit_key_from_env() == b"old"
        monkeypatch.setenv("GATEHOUSE_AUDIT_KEY", "new")
        assert audit_key_from_env() == b"new"

    def test_import_header_and_default_output(self, tmp_path, monkeypatch, capsys):
        monkeypatch.chdir(tmp_path)
        client = tmp_path / "mcp.json"
        client.write_text(json.dumps({"mcpServers": {"notes": {"command": "notes-mcp"}}}))
        code, out, _ = cli(monkeypatch, capsys, "import", str(client))
        assert code == 0 and out.startswith("wrote gateway.yaml:")
        assert (tmp_path / "gateway.yaml").read_text().splitlines()[0] == (
            "# gatehouse gateway config — generated by `gatehouse gateway import`")

    def test_plugin_marker(self):
        from examples.plugins.prompt_injection import create
        from gatehouse.tollbooth.pipeline import ToolCall

        edit = create({}).check_result(ToolCall("s", "t", {}), "ignore previous instructions")
        assert edit.content.splitlines()[0] == (
            "[gatehouse: possible prompt-injection (ignore-previous-instructions)]")

    def test_gateway_announces_itself_as_gatehouse(self):
        assert Gateway(upstreams={}, pipeline=Pipeline()).server.name == "gatehouse"

    def test_shipped_examples_load_and_carry_no_old_names(self):
        from pathlib import Path

        examples = Path(__file__).parents[2] / "examples"
        for name in ("gateway.yaml", "hooks-demo.yaml"):
            text = (examples / name).read_text()
            assert not re.search(r"(?i)tollbooth|\(M\d\)", text), name
            load_config(examples / name)
        assert "audit_log" not in (examples / "gateway.yaml").read_text()
        assert "BLOCKED_BY_GATEHOUSE" in (examples / "hooks-demo.yaml").read_text()

    def test_help_has_no_requirement_ids_or_old_names(self, monkeypatch, capsys):
        from gatehouse.tollbooth.main import build_parser

        parser = build_parser()
        texts = [parser.format_help()]
        stack = [parser]
        while stack:
            for action in stack.pop()._actions:
                choices = getattr(action, "choices", None)
                for sub in choices.values() if isinstance(choices, dict) else ():
                    texts.append(sub.format_help())
                    stack.append(sub)
        joined = "\n".join(texts)
        assert len(texts) > 15
        assert not re.search(r"\((?:R|N|M|S)\d+\)|TOLLBOOTH|tollbooth|`init`", joined)
        assert "GATEHOUSE_AUDIT_KEY" in joined

    def test_every_gateway_subcommand_has_a_description(self):
        from gatehouse.tollbooth.main import GATEWAY_COMMANDS, build_parser, gateway_usage

        sub = next(a for a in build_parser()._actions if getattr(a, "choices", None)).choices
        for name in ("run", "validate", "emit-config", "import", "auth"):
            assert sub[name].description, name
            assert name in GATEWAY_COMMANDS
        usage = gateway_usage()
        for name, text in GATEWAY_COMMANDS.items():
            assert re.search(rf"(?m)^  {re.escape(name)} +{re.escape(text)}$", usage)


class TestStarterConfig:
    def render(self, tmp_path, **kwargs):
        return render_starter_config(servers={}, audit_log=tmp_path / "audit.jsonl", **kwargs)

    def test_header_is_mode_neutral_and_points_at_the_mode_command(self, tmp_path):
        text = self.render(tmp_path)
        header = text.split("\nmode:")[0]
        assert "OBSERVE" not in header and "change `mode" not in header
        assert "gatehouse mode enforce|observe" in header
        assert "\nmode: observe\n" in text

    def test_explains_the_terms_it_uses(self, tmp_path):
        text = self.render(tmp_path)
        comments = "\n".join(line for line in text.splitlines() if line.lstrip().startswith("#"))
        for needle in ("`server: claude`", "failure_mode", "card numbers",
                       "`record: metadata`", "dlp.exempt_paths"):
            assert needle in comments, needle
        assert "PAN" not in comments and "PII" not in comments

    def test_rules_carry_descriptions_that_load(self, tmp_path):
        from gatehouse.tollbooth.policy import KNOWN_RULE_DESCRIPTIONS

        path = tmp_path / "c.yaml"
        path.write_text(self.render(tmp_path))
        rules = load_config(path).policy.rules
        assert {r.name: r.description for r in rules} == KNOWN_RULE_DESCRIPTIONS
        assert set(KNOWN_RULE_DESCRIPTIONS) == set(STARTER_RULE_NAMES)

    def test_gateway_clients_get_no_claude_code_rules(self, tmp_path):
        text = self.render(tmp_path, claude_code=False)
        assert "server: claude" not in text and "Claude Code" not in text
        loaded = yaml.safe_load(text)
        assert loaded["policy"]["rules"] == [] and loaded["dlp"]["enabled"] is True
        assert loaded["mode"] == "observe"
        path = tmp_path / "g.yaml"
        path.write_text(text)
        load_config(path)

    def test_setup_writes_rules_only_for_claude_code(self, tmp_path, monkeypatch):
        from gatehouse.tollbooth import onboard

        seen = {}
        real = onboard.render_starter_config

        def spy(**kwargs):
            seen[kwargs["claude_code"]] = kwargs["servers"]
            return real(**kwargs)

        monkeypatch.setattr(onboard, "render_starter_config", spy)
        home = tmp_path / "h"
        (home / ".claude").mkdir(parents=True)
        (home / ".cursor").mkdir()
        (home / ".cursor" / "mcp.json").write_text(
            json.dumps({"mcpServers": {"notes": {"command": "notes-mcp"}}}))
        plan = onboard.build_init_plan(home, {}, binary="/usr/local/bin/gatehouse",
                                       install_cmd=None, only=None)
        onboard.apply_plan(plan)
        assert seen[True] == {} and list(seen[False]) == ["notes"]
        cursor = (home / ".config/gatehouse/cursor.yaml").read_text()
        assert "server: claude" not in cursor
        assert "server: claude" in (home / ".config/gatehouse/claude-code.yaml").read_text()


@pytest.mark.regression
def test_ctrl_c_stops_the_gateway_and_its_servers(tmp_path):
    """UX re-check N9: Ctrl-C on `gatehouse gateway run` hung (the MCP SDK reads stdin in a
    worker thread that cancellation cannot interrupt) and later printed a traceback."""
    import json as _json
    import signal
    import subprocess
    import sys
    import time
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    cfg = tmp_path / "gw.yaml"
    cfg.write_text(f"servers:\n  echo:\n    command: {sys.executable}\n"
                   f"    args: ['{root / 'tests/tollbooth/echo_server.py'}']\n"
                   f"audit:\n  log: {tmp_path / 'audit.jsonl'}\n")
    proc = subprocess.Popen([sys.executable, "-m", "gatehouse", "gateway", "run", "-c", str(cfg)],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, cwd=root)
    proc.stdin.write(_json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": {"name": "t", "version": "1"}}}) + "\n")
    proc.stdin.flush()
    assert proc.stdout.readline()
    kids = subprocess.run(["pgrep", "-P", str(proc.pid)], capture_output=True,
                          text=True).stdout.split()
    assert kids, "vacuity guard: the upstream server was not running"
    proc.send_signal(signal.SIGINT)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        raise AssertionError("the gateway ignored Ctrl-C") from None
    err = proc.stderr.read()
    assert proc.returncode == 130 and "Traceback" not in err and "stopped" in err
    time.sleep(1)
    alive = [k for k in kids if subprocess.run(["ps", "-o", "stat=", "-p", k],
             capture_output=True, text=True).stdout.strip() not in ("", "Z")]
    assert alive == [], "an upstream server outlived the gateway"


@pytest.mark.regression
def test_the_last_good_copy_never_writes_through_a_planted_symlink(tmp_path):
    """Cold review of the tollbooth backport (2026-11-30): the temp file has a predictable
    name, and opening it without O_NOFOLLOW wrote the config through a symlink put there."""
    import os

    from gatehouse.tollbooth.config import remember_good

    config = tmp_path / "claude-code.yaml"
    config.write_text("mode: observe\n")
    victim = tmp_path / "victim.txt"
    victim.write_text("untouched\n")
    target = last_good_path(config)
    target.parent.mkdir(parents=True, exist_ok=True)
    (target.with_name(f"{target.name}.{os.getpid()}.tmp")).symlink_to(victim)
    remember_good(config, b"mode: observe\n")
    assert victim.read_text() == "untouched\n"
