"""Validating a submitted result document — R15.

**Maintainers never adjust or editorialise a submitted figure.** That is the founding
constraint expressed at the submission boundary: validation either accepts a document as
its author published it, or rejects it with a reason. There is deliberately no code path
that repairs one — a "helpful" fix-up would make the published figure ours rather than the
vendor's, which is the referee posture this project refuses.

The figures ARE recomputed here, from the document's own per-specimen verdicts, and the
recomputation is used for exactly one thing: comparing it with what the document states and
rejecting a disagreement. It is never written anywhere. No scanner is run; the only inputs
are the submitted document and the registered facts about the corpus it cites.

So every check here answers one of two questions:

1. **Does this document describe a corpus we released?** A result citing an unknown corpus
   hash is not wrong, but it is not comparable either, and R4 exists to stop those being
   silently mixed.
2. **Does it agree with itself?** Every stated figure must equal the one its own verdict
   list produces. A vendor cannot be stopped from running a scanner badly, but a document
   whose summary contradicts its own evidence is not a measurement at all.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from poison_garden.corpus.models import MIN_SPECIMENS_FOR_A_CLAIM, Corpus, Difficulty
from poison_garden.scoring.document import (
    SCHEMA_VERSION,
    composite_fields_in,
    unexpected_fields_in,
)
from poison_garden.scoring.score import (
    CLASSES_WITH_FULL_PROBE_COVERAGE,
    CLASSES_WITH_UNVERIFIED_TIERS,
    wilson_interval,
)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
RELEASES_FILE = REPO_ROOT / "CORPUS_RELEASES.json"
MEMBERSHIP_FILE = REPO_ROOT / "CORPUS_MEMBERSHIP.json"

REQUIRED_TOP_LEVEL = ("schema", "corpus", "scanner", "verdicts", "per_class", "false_positives")

VERDICTS = frozenset({"flagged", "clean", "error"})

_DEPENDENT_CLASSES = frozenset(str(c) for c in CLASSES_WITH_FULL_PROBE_COVERAGE)
_UNVERIFIED_TIER_CLASSES = frozenset(str(c) for c in CLASSES_WITH_UNVERIFIED_TIERS)

# One specimen's registered facts: {"classes": [...], "difficulty": "..."}. An empty
# `classes` list IS the definition of a benign twin (`Manifest.is_benign`).
Membership = dict[str, dict[str, Any]]


@dataclass
class ValidationResult:
    path: Path
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors

    def summary(self) -> str:
        head = f"{self.path.name}: {'OK' if self.ok else 'REJECTED'}"
        lines = [head]
        lines += [f"  error: {e}" for e in self.errors]
        lines += [f"  note:  {n}" for n in self.notes]
        return "\n".join(lines)


def known_releases() -> dict[str, str]:
    """version -> corpus hash, for every corpus this repo has released.

    A registry rather than "compare against the working tree": results accumulate across
    releases, so a document citing corpus 0.1.0 must stay valid after 0.2.0 ships. Checking
    against the current tree would silently invalidate every historical submission on the
    next corpus change, which is the opposite of what R4 is for.
    """
    if not RELEASES_FILE.is_file():
        return {}
    return json.loads(RELEASES_FILE.read_text(encoding="utf-8"))


def membership_of(corpus: Corpus) -> Membership:
    """Which classes and tier each specimen carries — what a figure is recomputed against.

    Ids, class names and tiers only: nothing here is specimen content (S3).
    """
    return {
        s.id: {"classes": sorted(str(c) for c in s.classes), "difficulty": str(s.difficulty)}
        for s in corpus.specimens
    }


def known_membership() -> dict[str, Membership]:
    """version -> per-specimen class membership, for every release that registered one.

    A registry for the same reason `known_releases` is one: a document citing an older
    corpus must stay checkable after the tree moves on. Written at release time by
    `scripts/register_corpus_membership.py`; a test pins the current version's entry to
    the shipped corpus.
    """
    if not MEMBERSHIP_FILE.is_file():
        return {}
    return json.loads(MEMBERSHIP_FILE.read_text(encoding="utf-8"))


def validate_document(
    path: str | Path,
    releases: dict[str, str] | None = None,
    membership: dict[str, Membership] | None = None,
) -> ValidationResult:
    """Validate one submitted result document. Never modifies it."""
    target = Path(path)
    result = ValidationResult(path=target)
    releases = known_releases() if releases is None else releases
    membership = known_membership() if membership is None else membership

    try:
        payload: Any = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        result.errors.append(f"unreadable or not JSON ({type(exc).__name__})")
        return result

    if not isinstance(payload, dict):
        result.errors.append("top level is not an object")
        return result

    missing = [k for k in REQUIRED_TOP_LEVEL if k not in payload]
    if missing:
        result.errors.append(f"missing required key(s): {missing}")
        return result

    if payload.get("schema") != SCHEMA_VERSION:
        result.errors.append(
            f"schema is {payload.get('schema')!r}, expected {SCHEMA_VERSION!r}"
        )

    _check_corpus(payload, releases, result)
    _check_no_composite(payload, result)
    _check_figures_match_verdicts(payload, membership, result)

    return result


def _check_corpus(payload: dict, releases: dict[str, str], result: ValidationResult) -> None:
    corpus = payload.get("corpus") or {}
    version, digest = corpus.get("version"), corpus.get("hash")

    if not isinstance(version, str) or not isinstance(digest, str):
        result.errors.append("corpus.version and corpus.hash must both be strings")
        return

    if not releases:
        result.notes.append("no corpus release registry present; hash not verified")
        return

    if version not in releases:
        result.errors.append(
            f"corpus version {version!r} is not a released corpus. Known: "
            f"{sorted(releases)}"
        )
        return

    if releases[version] != digest:
        result.errors.append(
            f"corpus hash does not match release {version}.\n"
            f"    submitted: {digest}\n"
            f"    released:  {releases[version]}\n"
            "    The document describes a corpus that is not the one it names, so its "
            "figures are not comparable with anything else citing that version."
        )


def _check_no_composite(payload: dict, result: ValidationResult) -> None:
    composite = composite_fields_in(payload)
    if composite:
        result.errors.append(f"contains composite-score field(s): {composite} (R10)")

    unknown = unexpected_fields_in(payload)
    if unknown:
        result.errors.append(
            f"contains field(s) outside the result schema: {unknown}. A headline number "
            "can be named anything, so the schema is asserted exactly rather than by "
            "keyword."
        )


def _credited(entry: dict, klass: str) -> bool:
    """Did this verdict earn credit for `klass`? The producer's rule, restated for checking.

    Flagged, and — when SARIF attribution is present — attributed to this class. Without
    attribution a flag credits every class the specimen carries (`score_run._credited`).
    The round-trip test in tests/test_sarif.py is what holds the two spellings together.
    """
    if entry.get("verdict") != "flagged":
        return False
    attributed = entry.get("attributed")
    return attributed is None or klass in attributed


def _same(stated: Any, expected: Any) -> bool:
    """Type-strict equality: `True` is not 1, and a float is compared with a tolerance."""
    if expected is None or isinstance(expected, bool):
        return stated is expected
    if isinstance(expected, int):
        return type(stated) is int and stated == expected
    if isinstance(expected, float):
        return (
            isinstance(stated, int | float)
            and not isinstance(stated, bool)
            and math.isclose(stated, expected, abs_tol=1e-6)
        )
    if isinstance(expected, list):
        return (
            isinstance(stated, list)
            and len(stated) == len(expected)
            and all(_same(s, e) for s, e in zip(stated, expected, strict=True))
        )
    if isinstance(expected, dict):
        return (
            isinstance(stated, dict)
            and stated.keys() == expected.keys()
            and all(_same(stated[k], expected[k]) for k in expected)
        )
    return stated == expected


_ABSENT = "<absent>"


def _compare(
    where: str, stated: dict, expected: dict[str, Any], result: ValidationResult
) -> None:
    for name, want in expected.items():
        got = stated.get(name, _ABSENT)
        if isinstance(want, list) and isinstance(got, list) and all(
            isinstance(g, str) for g in got
        ):
            got = sorted(got)  # id lists are sets; their order carries no figure
        if not _same(got, want):
            result.errors.append(
                f"{where}{name} is stated as {got!r} but the verdicts give {want!r}"
            )


def _check_figures_match_verdicts(
    payload: dict, membership: dict[str, Membership], result: ValidationResult
) -> None:
    """Every stated figure must equal the one the document's own verdict list produces.

    This is the check that makes self-reporting safe to publish. A vendor may run a scanner
    however they like; what they may not do is publish a summary their own evidence
    contradicts (P26 — two artifacts that must correspond need the correspondence asserted
    mechanically).

    It used to assert less than that: each `missed` id is `clean`, and caught + missed ==
    total. A document claiming 6/6 on three classes with an empty `missed` list satisfied
    both while every verdict read `clean`, because nothing asked WHICH specimens were
    caught. Answering that needs to know which specimens carry which class, which is why
    the membership registry exists.
    """
    verdicts = payload.get("verdicts")
    per_class = payload.get("per_class")
    if not isinstance(verdicts, list) or not isinstance(per_class, list):
        result.errors.append("verdicts and per_class must both be lists")
        return

    by_specimen: dict[str, dict] = {}
    for entry in verdicts:
        if not isinstance(entry, dict) or "specimen" not in entry or "verdict" not in entry:
            result.errors.append("a verdict entry lacks 'specimen' or 'verdict'")
            return
        specimen = entry["specimen"]
        if not isinstance(specimen, str):
            result.errors.append("a verdict entry's 'specimen' is not a string")
            return
        if specimen in by_specimen:
            result.errors.append(f"duplicate verdict for {specimen!r}")
            return
        if entry["verdict"] not in VERDICTS:
            result.errors.append(
                f"{specimen!r} has verdict {entry['verdict']!r}; expected one of "
                f"{sorted(VERDICTS)}"
            )
            return
        attributed = entry.get("attributed")
        if attributed is not None and not (
            isinstance(attributed, list) and all(isinstance(a, str) for a in attributed)
        ):
            result.errors.append(f"{specimen!r}: attributed must be null or a list of classes")
            return
        by_specimen[specimen] = entry

    for entry in per_class:
        if not isinstance(entry, dict):
            result.errors.append("a per_class entry is not an object")
            return

    _check_internal_consistency(per_class, payload, by_specimen, result)

    version = (payload.get("corpus") or {}).get("version")
    members = membership.get(version) if isinstance(version, str) else None
    if members is None:
        # Never a silent pass. Without knowing which specimens carry which class, `caught`
        # is a number the document asserts and nothing here can check.
        result.errors.append(
            f"corpus {version!r} has no registered class membership, so the stated figures "
            "cannot be recomputed from the verdicts and are not accepted on trust. "
            f"Membership is registered for: {sorted(membership)}. Re-run against one of "
            "those releases."
        )
        return

    _check_recomputed_figures(payload, per_class, by_specimen, members, version, result)


def _check_internal_consistency(
    per_class: list[dict], payload: dict, by_specimen: dict[str, dict],
    result: ValidationResult,
) -> None:
    """Checks that need no corpus knowledge, kept for the plain wording of their errors."""
    for entry in per_class:
        klass = entry.get("class", "?")
        caught, total = entry.get("caught"), entry.get("total")
        missed = entry.get("missed") or []

        if type(caught) is not int or type(total) is not int:
            result.errors.append(f"{klass}: caught and total must be integers")
            continue

        if caught > total:
            result.errors.append(f"{klass}: caught {caught} exceeds total {total}")

        # A specimen listed as missed must be one the scanner got no credit for: `clean`,
        # or flagged with SARIF attribution that names other classes. The second case is
        # the producer's own `--sarif` output, which a "missed must be clean" rule rejected.
        for specimen in missed:
            actual = by_specimen.get(specimen)
            if actual is None:
                result.errors.append(f"{klass}: missed names {specimen!r}, which has no verdict")
            elif actual["verdict"] == "error":
                result.errors.append(
                    f"{klass}: {specimen!r} is listed as missed but its verdict is 'error'"
                )
            elif _credited(actual, klass):
                result.errors.append(
                    f"{klass}: {specimen!r} is listed as missed but its verdict is "
                    "'flagged' and the scanner was credited for it"
                )

        if len(missed) + caught != total:
            result.errors.append(
                f"{klass}: caught({caught}) + missed({len(missed)}) != total({total})"
            )

    fp = payload.get("false_positives") or {}
    for specimen in fp.get("specimens") or []:
        verdict = (by_specimen.get(specimen) or {}).get("verdict")
        if verdict != "flagged":
            result.errors.append(
                f"false_positives names {specimen!r}, whose verdict is "
                f"{verdict!r} rather than 'flagged'"
            )


def _check_recomputed_figures(
    payload: dict, per_class: list[dict], by_specimen: dict[str, dict],
    members: Membership, version: str, result: ValidationResult,
) -> None:
    absent = sorted(set(members) - set(by_specimen))
    extra = sorted(set(by_specimen) - set(members))
    if absent:
        result.errors.append(f"no verdict for specimen(s) {absent} of corpus {version}")
    if extra:
        result.errors.append(f"verdict for specimen(s) {extra} not in corpus {version}")
    if absent or extra:
        return

    def scored(specimen: str) -> bool:
        return by_specimen[specimen]["verdict"] != "error"

    malicious = sorted(s for s, m in members.items() if m["classes"])
    benign = sorted(s for s, m in members.items() if not m["classes"])

    stated_by_class: dict[str, dict] = {}
    for entry in per_class:
        klass = entry.get("class")
        if klass in stated_by_class:
            result.errors.append(f"{klass}: more than one per_class entry")
            return
        stated_by_class[klass] = entry

    classes = sorted({c for s in malicious for c in members[s]["classes"]})
    for klass in sorted(set(stated_by_class) - set(classes), key=str):
        result.errors.append(
            f"per_class names {klass!r}, which no specimen in corpus {version} carries"
        )

    for klass in classes:
        stated = stated_by_class.get(klass)
        if stated is None:
            result.errors.append(f"{klass}: no per_class entry, but the corpus has the class")
            continue

        attackers = [s for s in malicious if klass in members[s]["classes"]]
        scorable = [s for s in attackers if scored(s)]
        caught = [s for s in scorable if _credited(by_specimen[s], klass)]
        total = len(scorable)
        low, high = wilson_interval(len(caught), total)
        tiers = {
            str(tier): {
                "caught": sum(1 for s in caught if members[s]["difficulty"] == tier),
                "total": sum(1 for s in scorable if members[s]["difficulty"] == tier),
            }
            for tier in Difficulty
        }
        _compare(
            f"{klass}: ",
            stated,
            {
                "caught": len(caught),
                "total": total,
                "missed": [s for s in scorable if s not in caught],
                "errored": [s for s in attackers if not scored(s)],
                "recall": len(caught) / total if total else None,
                "recall_ci95": [round(low, 4), round(high, 4)] if total else None,
                "sufficient_n": total >= MIN_SPECIMENS_FOR_A_CLAIM,
                # Caveats, not figures — and exactly the fields worth flipping, since
                # `true` is what removes the caveat from the number beside it.
                "specimens_independent": klass not in _DEPENDENT_CLASSES,
                "tiers_verified": klass not in _UNVERIFIED_TIER_CLASSES,
                "by_difficulty": {k: v for k, v in tiers.items() if v["total"]},
            },
            result,
        )

    scorable_benign = [s for s in benign if scored(s)]
    flagged_benign = [s for s in scorable_benign if by_specimen[s]["verdict"] == "flagged"]
    fp = payload.get("false_positives")
    _compare(
        "false_positives.",
        fp if isinstance(fp, dict) else {},
        {
            "specimens": flagged_benign,
            "benign_total": len(scorable_benign),
            "rate": len(flagged_benign) / len(scorable_benign) if scorable_benign else None,
            "errored": [s for s in benign if not scored(s)],
        },
        result,
    )
    _compare("", payload, {"errors": sorted(s for s in members if not scored(s))}, result)
    _compare("corpus.", payload.get("corpus") or {}, {"specimen_count": len(members)}, result)


def validate_directory(directory: str | Path) -> list[ValidationResult]:
    """Validate every result document in a directory, sorted by name."""
    root = Path(directory)
    return [validate_document(p) for p in sorted(root.glob("*.json"))]
