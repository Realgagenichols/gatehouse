"""Read guard — the suite-facing entry point of dlpguard.

The suite dispatcher (``gatehouse hook pre``) calls :func:`evaluate_read` for a
file the agent is about to read and turns the verdict into a hook decision:
ask the user when ``restricted_by_values`` is true, otherwise let the read go.

Two things keep it from asking about ordinary work:

* a file that only *mentions* sensitive data (the words "SSN", "password") is
  still tier ``restricted`` but has ``restricted_by_values`` false;
* a file on the policy's ``[read_guard] allow`` list comes back ``allowed``
  without being classified at all (tier ``unknown``).

``evaluate_read`` is a pure question about the file as it is right now:

* no session or override state — asking twice gives the same answer;
* no cache — the tier comes from the file's current content and name;
* no writes to the user's files (no xattr tags, no markers in the temp dir);
  the only thing written is the read guard's own log under ``~/.config/gatehouse/``;
* no exceptions — any failure becomes tier ``unknown`` with a reason.

Neither the verdict nor the log ever contains matched values, only rule
names, descriptions and counts.
"""
from __future__ import annotations

import contextlib
import logging
import logging.handlers
import os
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from gatehouse.dlpguard.core.allow import match_allow
from gatehouse.dlpguard.core.config import config_dir, env_setting, load_policy
from gatehouse.dlpguard.core.engine import ClassificationEngine
from gatehouse.dlpguard.core.models import ClassificationResult, Tier

logger = logging.getLogger(__name__)

UNKNOWN = "unknown"
TIERS: tuple[str, ...] = ("restricted", "confidential", "internal", "public", UNKNOWN)

# Wall-clock bound on one classification. Linear rules over the 1 M-character
# sample finish in well under a second; this only bites on a pathological
# custom rule or a huge document, and stays far below any hook timeout.
DEFAULT_BUDGET_SECONDS = 5.0
BUDGET_ENV_VAR = "GATEHOUSE_DLP_BUDGET_SECONDS"
LOG_ENV_VAR = "GATEHOUSE_DLP_LOG"
LOG_NAME = "read-guard.log"

ALLOW_RULE = "allow_list"

_MAX_SUMMARY_KINDS = 6
_PACKAGE_LOGGER = "gatehouse.dlpguard"
_log_handler: logging.Handler | None = None


@dataclass(frozen=True)
class Reason:
    """One rule that fired: its id, what it detects and how often — never what matched."""

    rule: str
    description: str
    count: int
    tier: str


@dataclass(frozen=True)
class ReadVerdict:
    """Answer to "how sensitive is this file?".

    ``tier`` is one of :data:`TIERS`. ``summary`` is a short phrase naming the
    kinds of data that decided the tier. ``reasons`` lists every rule that fired.

    ``restricted_by_values`` is the "should the user be asked" bit: the tier is
    ``restricted`` *and* at least one Restricted rule matched data, a data
    layout or a file name — not just words about sensitive data. When it is
    true, ``summary`` names only what was found, never what was merely mentioned.

    ``allowed`` is true when the file is on the policy's allow list. Such a
    file is not classified: ``tier`` is ``unknown``, ``restricted_by_values``
    is false, ``allowed_by`` is the pattern that matched (as written in the
    policy) and ``summary`` / ``reasons`` name it too.
    """

    tier: str
    summary: str
    reasons: tuple[Reason, ...] = ()
    restricted_by_values: bool = False
    allowed: bool = False
    allowed_by: str = ""  # the allow pattern that matched, as written in the policy

    def to_dict(self) -> dict:
        return asdict(self)


def log_path() -> Path:
    """The read guard's log: ``$GATEHOUSE_DLP_LOG``, else ``~/.config/gatehouse/read-guard.log``."""
    override = os.environ.get(LOG_ENV_VAR)
    return Path(override).expanduser() if override else config_dir() / LOG_NAME


def _configure_logging() -> None:
    """Point the read guard's loggers at the log file (idempotent; follows env changes)."""
    global _log_handler
    path = log_path()
    package_logger = logging.getLogger(_PACKAGE_LOGGER)
    level_name = (env_setting("LOG_LEVEL") or "INFO").upper()
    package_logger.setLevel(getattr(logging, level_name, logging.INFO))

    if _log_handler is not None:
        if Path(_log_handler.baseFilename) == path.absolute() and path.exists():
            return
        package_logger.removeHandler(_log_handler)
        _log_handler.close()
        _log_handler = None

    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Created up front so the file is private from its first byte.
    os.close(os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600))
    handler = logging.handlers.RotatingFileHandler(
        path, maxBytes=2_000_000, backupCount=1, encoding="utf-8",
    )
    handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
    package_logger.addHandler(handler)
    _log_handler = handler


def _budget(budget_seconds: float | None) -> float:
    if budget_seconds is not None:
        return float(budget_seconds)
    raw = os.environ.get(BUDGET_ENV_VAR)
    if raw:
        try:
            return float(raw)
        except ValueError:
            logger.warning("Ignoring non-numeric %s", BUDGET_ENV_VAR)
    return DEFAULT_BUDGET_SECONDS


def _unknown(rule: str, description: str) -> ReadVerdict:
    return ReadVerdict(
        tier=UNKNOWN,
        summary=f"not classified: {description}",
        reasons=(Reason(rule=rule, description=description, count=1, tier=UNKNOWN),),
    )


def _summarise(result: ClassificationResult) -> str:
    """Name the kinds of data that decided the tier, with counts — never values."""
    # What was found, when anything was; a mention only speaks for the tier
    # when nothing else does.
    deciding = result.value_findings or [
        f for f in result.findings if f.tier == result.classification
    ]
    counts: dict[str, int] = {}
    for finding in deciding:
        kind = finding.human_description or finding.description
        counts[kind] = counts.get(kind, 0) + finding.count
    if not counts:
        if result.classification == Tier.RESTRICTED:
            return "nothing recognised; your policy treats such files as restricted"
        return "no sensitive data indicators found"
    parts = [f"{count}× {kind}" for kind, count in counts.items()]
    if len(parts) > _MAX_SUMMARY_KINDS:
        extra = len(parts) - _MAX_SUMMARY_KINDS
        parts = [*parts[:_MAX_SUMMARY_KINDS], f"and {extra} more kinds"]
    return ", ".join(parts)


def _evaluate(path, budget_seconds: float | None) -> ReadVerdict:
    file_path = os.fspath(path)
    if not isinstance(file_path, str) or not os.path.isfile(file_path):
        return _unknown("not_a_file", "path is not an existing regular file")

    policy = load_policy()
    pattern = match_allow(file_path, policy.read_allow)
    if pattern is not None:
        return ReadVerdict(
            tier=UNKNOWN,
            summary=f"on your allow list ({pattern})",
            reasons=(Reason(
                rule=ALLOW_RULE, description=f"matches the allow pattern {pattern}",
                count=1, tier=UNKNOWN,
            ),),
            allowed=True,
            allowed_by=pattern,
        )

    engine = ClassificationEngine(policy=policy)
    result = engine.classify_file(file_path, budget_seconds=_budget(budget_seconds))

    reasons = [
        Reason(
            rule=f.rule_name,
            description=f.human_description or f.description,
            count=f.count,
            tier=f.tier.name.lower(),
        )
        for f in result.findings
    ]
    if result.budget_exhausted:
        exhausted = _unknown("budget_exhausted", "time budget exhausted before every rule ran")
        # Tiers only go up, so Restricted evidence already found stays true;
        # anything lower is a guess and is reported as unknown.
        if result.classification != Tier.RESTRICTED:
            return exhausted
        reasons.extend(exhausted.reasons)

    return ReadVerdict(
        tier=result.classification.name.lower(),
        summary=_summarise(result),
        reasons=tuple(reasons),
        restricted_by_values=result.restricted_by_values,
    )


def evaluate_read(path, *, budget_seconds: float | None = None) -> ReadVerdict:
    """Classify the file at ``path`` for a pending read. Never raises.

    ``budget_seconds`` overrides the time budget (default
    :data:`DEFAULT_BUDGET_SECONDS`, or ``$GATEHOUSE_DLP_BUDGET_SECONDS``).
    """
    started = time.monotonic()
    with contextlib.suppress(Exception):  # an unwritable log must not change the verdict
        _configure_logging()

    try:
        verdict = _evaluate(path, budget_seconds)
    except Exception as exc:
        # Type name only: an exception message can quote file content.
        verdict = _unknown("error", f"classification failed: {type(exc).__name__}")

    with contextlib.suppress(Exception):
        # A read of a path that is not a file is routine; a failed or cut-short
        # classification is what someone reading the log needs to notice.
        failed = (
            verdict.tier == UNKNOWN
            and verdict.reasons[0].rule not in ("not_a_file", ALLOW_RULE)
        )
        log = logger.warning if failed else logger.info
        log(
            "read path=%r tier=%s by_values=%s allowed=%s reasons=%s ms=%d",
            path,
            verdict.tier,
            "yes" if verdict.restricted_by_values else "no",
            verdict.allowed_by or "-",
            ",".join(f"{r.rule}={r.count}" for r in verdict.reasons) or "-",
            (time.monotonic() - started) * 1000,
        )
    return verdict
