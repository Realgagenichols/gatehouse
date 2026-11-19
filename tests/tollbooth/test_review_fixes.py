"""Regression tests for the cold review of the suite R15–R18/R23 hardening:
each case was a reproduced defect in the first cut of that work.
"""

import io
import json
import threading

import pytest

from gatehouse.tollbooth.audit import AuditLogger, query_events, verify_chain
from gatehouse.tollbooth.dlp import scan
from gatehouse.tollbooth.hook import run_hook
from gatehouse.tollbooth.main import cmd_audit_verify
from gatehouse.tollbooth.report import read_events_tolerant

pytestmark = pytest.mark.regression

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"


def write_config(tmp_path, extra=""):
    path = tmp_path / "gatehouse.yaml"
    log = tmp_path / "audit.jsonl"
    path.write_text(f"mode: enforce\nservers: {{}}\naudit:\n  log: {log}\n{extra}", "utf-8")
    return path, log


def run(kind, config, payload):
    stdout = io.StringIO()
    assert run_hook(kind, str(config), io.StringIO(json.dumps(payload)), stdout) == 0
    text = stdout.getvalue()
    return json.loads(text) if text else None


def pre(session="s1"):
    return {"session_id": session, "tool_name": "Bash", "tool_input": {"command": "ls"}}


def seed(log, events=2):
    with open(log, "a", encoding="utf-8") as handle:
        logger = AuditLogger(handle, session_id="seed")
        for i in range(events):
            logger.decision(
                path="request", server="claude", tool=f"t{i}", decision="allow", reason_id=None
            )


class TestAuditFraming:
    @pytest.mark.parametrize("damage", [b"\xc3", b"\xff\xfe\x00garbage\n"], ids=["torn", "bin"])
    def test_undecodable_damage_is_reported_not_a_crash(self, tmp_path, damage, capsys):
        config, log = write_config(tmp_path)
        seed(log)
        with open(log, "ab") as handle:
            handle.write(damage)
        assert run("pre", config, pre()) is None
        head = verify_chain(log)
        assert [(r.line, r.skipped_lines) for r in head.recovered] == [(3, 1)]
        assert cmd_audit_verify(str(log)) == 1
        assert "line 3" in capsys.readouterr().err
        assert len(query_events(log, session="seed")) == 2
        assert read_events_tolerant(log)[1] == 1

    def test_crlf_log_keeps_verifying_after_a_write(self, tmp_path):
        config, log = write_config(tmp_path)
        seed(log)
        log.write_bytes(log.read_bytes().replace(b"\n", b"\r\n"))
        run("pre", config, pre())
        with pytest.raises(Exception, match="line 2"):
            # Rewriting line endings changes the hashed bytes: that is tampering
            # as far as the chain can tell, and it is reported where it starts —
            # not one write later, blamed on the writer.
            verify_chain(log)

    def test_foreign_line_with_seq_but_no_prev_is_recovered_from(self, tmp_path):
        config, log = write_config(tmp_path)
        seed(log)
        with open(log, "a", encoding="utf-8") as handle:
            handle.write('{"seq": 2}\n')
        assert run("pre", config, pre()) is None
        assert [(r.line, r.skipped_lines) for r in verify_chain(log).recovered] == [(3, 1)]


class TestSessionIndex:
    def test_marker_is_written_before_the_lock_is_released(self, tmp_path, monkeypatch):
        """Two hook processes of one session: the second must see the first's
        session-start however long the first takes after its write."""
        log = tmp_path / "audit.jsonl"
        order: list[str] = []
        real_touch = type(log).touch

        def touch(self, *args, **kwargs):
            import fcntl

            # The marker is created while this process still holds the flock:
            # a non-blocking attempt from another descriptor must fail.
            with open(log, "a") as other:
                try:
                    fcntl.flock(other.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    order.append("unlocked")
                except BlockingIOError:
                    order.append("locked")
            return real_touch(self, *args, **kwargs)

        monkeypatch.setattr(type(log), "touch", touch)
        with open(log, "a", encoding="utf-8") as handle:
            AuditLogger(handle, session_id="s", path=log).ensure_session_start(
                gateway_version="v", config_digest="d"
            )
        assert order == ["locked"]

    def test_concurrent_hooks_write_one_session_start(self, tmp_path):
        config, log = write_config(tmp_path)
        threads = [threading.Thread(target=run, args=("pre", config, pre())) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        starts = [e for e in query_events(log) if e["event"] == "session-start"]
        assert len(starts) == 1
        assert verify_chain(log).recovered == ()

    def test_archived_log_gets_a_fresh_session_start(self, tmp_path):
        config, log = write_config(tmp_path)
        run("pre", config, pre())
        log.rename(tmp_path / "audit.old.jsonl")  # what `audit verify` recommends
        run("pre", config, pre())
        assert [e["event"] for e in query_events(log)][0] == "session-start"


class TestReferenceExemptionsStayNarrow:
    @pytest.mark.parametrize(
        "text",
        [
            "password=$ecretP4ss!",
            "password='$ecretP4ss!'",
            'DB_PASSWORD="$uperS3cret"',
            "password='$DB_PASSWORD_LITERAL'",  # single quotes: the shell does not expand
            "password: correct.horse.battery.staple",
            "password=Hunter2(prod)",
            "password=Pa55w0rd[2024]",
            "PASSWORD=donkeykongjr",
            "password=whiskeytango",
            "password=monkeybusiness",
            "password=your_dog_rex_1984",
            "password=letmein_here",
        ],
    )
    def test_real_password_is_not_mistaken_for_a_reference(self, text):
        assert [d.pattern_id for d in scan(text)] == ["password-assignment"]

    @pytest.mark.parametrize(
        "text",
        [
            "password=$DB_PASSWORD",
            'password="$DB_PASSWORD"',
            "password=$password",
            "password=${DB_PASSWORD:-}",
            "password=$(pass show db)",
            "password = dbPassword;",
            "password: this.props.userPassword,",
            "password=args.password)",
        ],
    )
    def test_references_still_exempt(self, text):
        assert scan(text) == []


class TestWithheldShapeKeepsEnums:
    def test_read_like_response_keeps_its_type_tag(self, tmp_path):
        config, _ = write_config(
            tmp_path, "dlp:\n  overrides:\n    aws-access-key:\n      results: block\n"
        )
        response = {
            "type": "text",
            "file": {"filePath": "/repo/.env", "content": f"k={AWS_KEY}", "numLines": 1},
        }
        event = {"session_id": "s", "tool_name": "Read", "tool_input": {}}
        event["tool_response"] = response
        out = run("post", config, event)["hookSpecificOutput"]
        # An emptied enum would fail Claude Code's schema check and the ORIGINAL
        # output would be kept: short word-like values stay, content goes.
        assert out["updatedToolOutput"] == {
            "type": "text",
            "file": {"filePath": "", "content": "", "numLines": 0},
        }
        assert AWS_KEY not in json.dumps(out)
