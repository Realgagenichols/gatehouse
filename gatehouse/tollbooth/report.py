"""`gatehouse report` (R18): a plain-language summary of an audit log.

`summarize` is pure — events in, Summary out — so all counting is testable
without files. The renderers only format. Audit logs are external input even
though we wrote them: every rendered field is control-character-escaped
(Pattern 13), and nothing here can show a matched value because the trail
never holds one (S1).
"""

import json
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

from gatehouse.tollbooth.audit import OBSERVED_OUTCOMES, _event_ts, _read_lines, _safe

TOP_TOOLS = 5

# `observed` value / enforced decision -> finding kind.
_OBSERVED_KINDS = {
    "deny": "block",
    "require-approval": "approval",
    "redact": "redact",
    "withhold": "withhold",
}
_KIND_ORDER = ("block", "approval", "redact", "withhold", "skip")
_VERBS = {
    # kind: (observed wording, enforced wording)
    "block": ("would have blocked", "blocked"),
    "approval": ("would have required approval", "required approval"),
    "redact": ("would have redacted", "redacted"),
    "withhold": ("would have withheld", "withheld"),
    "skip": ("skipped", "skipped"),  # fail-open: a stage that never inspected the call
}
# What the suite's own stages decided (suite R54): `suite-decision` events,
# written by hook.record_suite_decision. Shown as "<stage> <verb> ×N".
_SUITE_STAGES = {"read-guard": "Read guard", "self-protection": "Self-protection"}
_SUITE_VERBS = {"ask": "asked", "deny": "blocked", "allow": "allowed"}
NOTHING_YET = "Nothing recorded yet — use your agent, then run this again."
ENFORCE_COMMAND = "gatehouse mode enforce"
# reason_id prefixes whose remainder is a comma-joined list of pattern ids.
# Policy rule names are never split — a rule name may itself contain a comma.
_ID_LIST_PREFIXES = ("redacted:", "withheld:", "fail-open:")


@dataclass(frozen=True)
class Finding:
    kind: str  # block | approval | redact | withhold
    observed: bool  # True = would have happened (observe mode); False = did happen
    id: str  # rule name, pattern id, or interceptor-failure:<stage>
    count: int
    # Where it fired (server/tool, most frequent first) and when it last did — enough to judge
    # a false positive before enforcing, without the log ever holding arguments (UX U14).
    where: tuple[str, ...] = ()
    last_ts: str | None = None


@dataclass(frozen=True)
class SuiteCount:
    stage: str  # read-guard | self-protection
    decision: str  # ask | deny | allow
    count: int


@dataclass(frozen=True)
class Summary:
    events: int
    # Events that couldn't be interpreted (not an object, or an `observed` value
    # outside the schema): counted and shown, never silently dropped (P13).
    malformed: int
    calls: int
    sessions: int
    first_ts: str | None
    last_ts: str | None
    top_tools: tuple[tuple[str, int], ...]
    findings: tuple[Finding, ...]
    # Config digests of sessions holding observed findings: lets the CLI name
    # the config(s) that need `mode: enforce` without the log naming paths.
    observed_digests: tuple[str, ...]
    # Read-guard and self-protection decisions, in a fixed order.
    suite: tuple[SuiteCount, ...] = ()
    # Gateway servers that did not start: (name, times).
    upstream_failures: tuple[tuple[str, int], ...] = ()


@dataclass(frozen=True)
class Integrity:
    ok: bool
    detail: str  # how many events, or the (location-only) error
    unparsed_lines: int = 0  # lines that weren't JSON at all (skipped)
    # Damaged lines a writer skipped before carrying on: the rest of the log
    # checks out, but whatever those lines held is gone. Never `ok`.
    recovered_lines: int = 0


def read_events_tolerant(path: str | Path) -> tuple[list[object], int]:
    """Parse a JSONL log for REPORTING: unparseable lines are skipped and
    counted instead of aborting, so a corrupted log still gets a (loud)
    summary (R18). Integrity is judged separately by verify_chain; this reader
    never vouches for anything. Values are never echoed (Pattern 11)."""
    path = Path(path)
    events: list[object] = []
    unparsed = 0
    for line in _read_lines(path):
        try:
            events.append(json.loads(line))  # a None (undecodable) line: TypeError
        except (ValueError, RecursionError, TypeError):  # see the audit.py note on json.loads
            unparsed += 1
    return events, unparsed


def _str(event: dict, key: str) -> str | None:
    """A field's value only if it is a string — the log is external input, and
    a list/dict/number in a string slot must not crash or mislead (P13)."""
    value = event.get(key)
    return value if isinstance(value, str) else None


def _finding_ids(kind: str, reason: str | None) -> list[str]:
    if not reason:
        return ["(default policy)"] if kind in ("block", "approval") else ["(unknown)"]
    if reason.startswith("interceptor-failure:"):
        return [reason]
    if reason.startswith("dlp:"):
        # DLP request blocks: one finding per pattern, keeping the dlp: marker
        # so a pattern id can't be mistaken for a policy rule of the same name.
        return [f"dlp:{p}" for p in reason.removeprefix("dlp:").split(",") if p]
    for prefix in _ID_LIST_PREFIXES:
        if reason.startswith(prefix):
            return [p for p in reason.removeprefix(prefix).split(",") if p]
    if kind in ("redact", "withhold"):
        # Result-path reasons are pattern ids (observed redact is the bare,
        # comma-joined list; a BlockResult withhold is too).
        return [p for p in reason.split(",") if p]
    return [reason]


def _classify(event: dict) -> tuple[str, bool] | None:
    """(kind, observed?) for a finding event, or None for a non-finding.
    Callers have already rejected an `observed` outside the schema."""
    observed = event.get("observed")
    if observed is not None:
        return _OBSERVED_KINDS[observed], True
    decision = _str(event, "decision")
    reason = _str(event, "reason_id")
    if decision == "require-approval":
        return "approval", False
    if decision == "deny":
        return ("block", False) if _str(event, "path") == "request" else ("withhold", False)
    if decision == "allow" and reason is not None and reason.startswith("redacted:"):
        return "redact", False
    if decision == "allow" and reason is not None and reason.startswith("fail-open:"):
        # A degraded allow: checks were skipped. Never reads as all-clear.
        return "skip", False
    return None


def summarize(events: list[object]) -> Summary:
    objects = [e for e in events if isinstance(e, dict)]
    malformed = len(events) - len(objects)
    decisions = []
    for event in objects:
        if event.get("event") != "decision":
            continue
        observed = event.get("observed")
        if observed is not None and observed not in OBSERVED_OUTCOMES:
            malformed += 1  # outside the schema: shown as uninterpretable, not dropped
            continue
        decisions.append(event)
    events = objects
    requests = [e for e in decisions if _str(e, "path") == "request"]
    tools = Counter(f"{_str(e, 'server') or '?'}/{_str(e, 'tool') or '?'}" for e in requests)
    stamped = sorted(
        ((ts, e) for e in events if (ts := _event_ts(e)) is not None), key=lambda p: p[0]
    )

    counts: Counter[tuple[str, bool, str]] = Counter()
    where: dict[tuple[str, bool, str], Counter[str]] = {}
    last: dict[tuple[str, bool, str], str] = {}
    observed_sessions: set[str] = set()
    for event in decisions:
        classified = _classify(event)
        if classified is None:
            continue
        kind, observed = classified
        if observed and _str(event, "session"):
            observed_sessions.add(_str(event, "session"))
        for finding_id in _finding_ids(kind, _str(event, "reason_id")):
            key = (kind, observed, finding_id)
            counts[key] += 1
            where.setdefault(key, Counter())[
                f"{_str(event, 'server') or '?'}/{_str(event, 'tool') or '?'}"] += 1
            ts = _str(event, "ts")
            if ts and ts > last.get(key, ""):
                last[key] = ts

    findings = tuple(
        Finding(kind=kind, observed=observed, id=fid, count=n,
                where=tuple(t for t, _ in where[(kind, observed, fid)].most_common(3)),
                last_ts=last.get((kind, observed, fid)))
        for (kind, observed, fid), n in sorted(
            counts.items(),
            # Observed first (the point of an observe run), then most frequent.
            key=lambda item: (not item[0][1], -item[1], _KIND_ORDER.index(item[0][0]), item[0][2]),
        )
    )
    digests = sorted(
        {
            e["config_digest"]
            for e in events
            # A config that changed mid-session is recorded where it changed (suite R60).
            if e.get("event") in ("session-start", "config-change")
            and _str(e, "session") in observed_sessions
            and isinstance(e.get("config_digest"), str)
        }
    )
    suite_counts: Counter[tuple[str, str]] = Counter()
    failures: Counter[str] = Counter()
    for event in events:
        kind = event.get("event")
        if kind == "suite-decision":
            key = (_str(event, "stage"), _str(event, "decision"))
            if key[0] in _SUITE_STAGES and key[1] in _SUITE_VERBS:
                suite_counts[key] += 1  # type: ignore[index]
            else:
                malformed += 1
        elif kind == "upstream-failed":
            failures[_str(event, "server") or "?"] += 1
    suite = tuple(
        SuiteCount(stage=stage, decision=decision, count=suite_counts[(stage, decision)])
        for stage in _SUITE_STAGES
        for decision in _SUITE_VERBS
        if suite_counts[(stage, decision)]
    )
    return Summary(
        suite=suite,
        upstream_failures=tuple(sorted(failures.items(), key=lambda item: (-item[1], item[0]))),
        events=len(events),
        malformed=malformed,
        calls=len(requests),
        sessions=len({s for e in events if (s := _str(e, "session"))}),
        first_ts=_str(stamped[0][1], "ts") if stamped else None,
        last_ts=_str(stamped[-1][1], "ts") if stamped else None,
        top_tools=tuple(tools.most_common(TOP_TOOLS)),
        findings=findings,
        observed_digests=tuple(digests),
    )


def _finding_rows(findings: list[Finding]) -> list[str]:
    rows = [(_VERBS[f.kind][0 if f.observed else 1], _safe(f.id), f.count) for f in findings]
    verb_w = max(len(r[0]) for r in rows)
    id_w = max(len(r[1]) for r in rows)
    lines = []
    for (verb, fid, n), f in zip(rows, findings, strict=True):
        context = ", ".join(_safe(w) for w in f.where)
        if f.last_ts:
            context += f"; last {_minute_utc(f.last_ts)}"
        lines.append(f"  {verb.ljust(verb_w)}  {fid.ljust(id_w)}  ×{n}"
                     + (f"  ({context})" if context else ""))
    return lines


def _minute_utc(ts: str | None) -> str:
    """`2026-10-03 19:28` (UTC) for display; the raw value, escaped, if unparseable."""
    try:
        parsed = datetime.fromisoformat(ts) if isinstance(ts, str) else None
    except ValueError:
        parsed = None
    if parsed is None:
        return _safe(ts)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC).strftime("%Y-%m-%d %H:%M")


def _enforce_hint(restart_apps: bool) -> str:
    hint = f"To start blocking these, run `{ENFORCE_COMMAND}`."
    if restart_apps:
        # Only the gateway reads its config once, at start; the Claude Code
        # hook reads it on every call.
        hint += (
            " Claude Code follows at once; restart Claude Desktop or Cursor for it to "
            "apply there."
        )
    return hint


def _integrity_lines(integrity: Integrity) -> list[str]:
    if integrity.ok:
        detail = f" ({_safe(integrity.detail)})" if integrity.detail else ""
        lines = [f"Audit log intact{detail}."]
    elif integrity.recovered_lines:
        lines = [
            f"⚠ Audit log has a gap: {integrity.recovered_lines} damaged line(s) were "
            "skipped and logging carried on. Anything recorded in them is lost."
        ]
    else:
        lines = [
            f"⚠ Audit log damaged — {_safe(integrity.detail)}.",
            "  It may have been edited, so read the summary below with that in mind.",
        ]
    if integrity.unparsed_lines:
        lines.append(f"  {integrity.unparsed_lines} line(s) could not be read and were skipped.")
    return lines


def render_text(
    summary: Summary,
    integrity: Integrity,
    config_hint: str | None,
    *,
    show_hint: bool = True,
    restart_apps: bool = False,
) -> str:
    """show_hint=False when the producing config already enforces: the log's
    observe-era findings are history, not a to-do — and are headed as such.
    restart_apps: a gateway client (Claude Desktop, Cursor) is among the
    configs still observing. config_hint is used by the JSON form only."""
    lines = _integrity_lines(integrity)
    if summary.malformed:
        lines.append(
            f"⚠ {summary.malformed} event(s) could not be interpreted and were not counted."
        )
    nothing = not (
        summary.calls or summary.findings or summary.suite or summary.upstream_failures
    )
    if nothing:
        if integrity.ok and not summary.malformed and not integrity.unparsed_lines:
            return NOTHING_YET + "\n"
        lines.append(NOTHING_YET)
        return "\n".join(lines) + "\n"

    window = f"{_minute_utc(summary.first_ts)} → {_minute_utc(summary.last_ts)} UTC"
    lines.append(f"{summary.calls} tool call(s) across {summary.sessions} session(s), {window}")
    lines.append("")
    if summary.top_tools:
        lines.append("Most-used tools:")
        width = max(len(_safe(name)) for name, _ in summary.top_tools)
        lines.extend(f"  {_safe(name).ljust(width)}  {n}" for name, n in summary.top_tools)
        lines.append("")
    if summary.suite:
        lines.extend(
            f"{_SUITE_STAGES[c.stage]} {_SUITE_VERBS[c.decision]} ×{c.count}"
            for c in summary.suite
        )
        lines.append("")
    if summary.upstream_failures:
        lines.append("Servers that did not start (their tools were unavailable):")
        width = max(len(_safe(name)) for name, _ in summary.upstream_failures)
        lines.extend(
            f"  {_safe(name).ljust(width)}  ×{n}" for name, n in summary.upstream_failures
        )
        lines.append("")

    observed = [f for f in summary.findings if f.observed]
    enforced = [f for f in summary.findings if not f.observed and f.kind != "skip"]
    skipped = [f for f in summary.findings if f.kind == "skip"]
    if not summary.findings:
        lines.append(f"Nothing flagged across {summary.calls} tool call(s).")
        return "\n".join(lines) + "\n"
    if observed:
        lines.append(
            "Observe mode — these were recorded, not stopped:"
            if show_hint
            else "Earlier, in observe mode — recorded at the time, not stopped:"
        )
        lines.extend(_finding_rows(observed))
        lines.append("")
    if enforced:
        lines.append("Enforced:")
        lines.extend(_finding_rows(enforced))
        lines.append("")
    if skipped:
        lines.append("Checks that could not run — these calls were NOT fully inspected:")
        lines.extend(_finding_rows(skipped))
        lines.append("")
    if observed and show_hint:
        lines.append(_enforce_hint(restart_apps))
    return "\n".join(lines).rstrip("\n") + "\n"


def render_json(
    summary: Summary,
    integrity: Integrity,
    config_hint: str | None,
    *,
    show_hint: bool = True,
    restart_apps: bool = False,
) -> str:
    data = asdict(summary)
    data["top_tools"] = [{"tool": name, "calls": n} for name, n in summary.top_tools]
    data["integrity"] = asdict(integrity)
    data["enforce_hint"] = (
        {
            "command": ENFORCE_COMMAND,
            "restart_apps": restart_apps,
            "config": config_hint,
            "set": {"mode": "enforce"},
        }
        if show_hint and any(f.observed for f in summary.findings)
        else None
    )
    return json.dumps(data, ensure_ascii=False)
