"""Submission validation and comparison rendering — R15, R16.

The submission boundary is where this project's founding constraint has to hold in code:
maintainers never recompute, adjust, or editorialise a submitted figure. So validation has
exactly two outcomes, accept or reject with a reason, and there is deliberately no code path
that repairs a document.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from helpers import SPECIMENS

from poison_garden.corpus.hash import corpus_hash
from poison_garden.corpus.loader import load_corpus
from poison_garden.leaderboard.render import GENERATED_MARKER, is_stale, render
from poison_garden.leaderboard.validate import validate_directory, validate_document
from poison_garden.runner.execute import ExitCodeMapping, SpecimenResult, Verdict
from poison_garden.scoring.document import build_document

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def corpus():
    return load_corpus(SPECIMENS)


@pytest.fixture
def valid_document(corpus, tmp_path) -> Path:
    results = [
        SpecimenResult(s.id, Verdict.CLEAN if s.is_benign else Verdict.FLAGGED, 1)
        for s in corpus.specimens
    ]
    doc = build_document(corpus, results, "unit-scanner", ExitCodeMapping())
    path = tmp_path / "unit-scanner.json"
    doc.write(path)
    return path


@pytest.fixture
def releases(corpus) -> dict[str, str]:
    return {corpus.version: corpus_hash(corpus)}


# --- R15: validation accepts or rejects, and never repairs --------------------------------


def test_a_genuine_document_validates(valid_document, releases):
    result = validate_document(valid_document, releases=releases)
    assert result.ok, result.summary()


def test_validation_never_modifies_the_document(valid_document, releases):
    """The founding constraint at the submission boundary.

    A 'helpful' fix-up would make the published figure ours rather than the vendor's,
    which is the referee posture this project refuses.
    """
    before = valid_document.read_bytes()
    validate_document(valid_document, releases=releases)
    assert valid_document.read_bytes() == before


def test_unknown_corpus_version_is_rejected(valid_document):
    result = validate_document(valid_document, releases={"9.9.9": "sha256:" + "0" * 64})
    assert not result.ok
    assert any("not a released corpus" in e for e in result.errors)


def test_corpus_hash_mismatch_is_rejected(valid_document, corpus):
    """A document describing a corpus that is not the one it names (R4)."""
    result = validate_document(
        valid_document, releases={corpus.version: "sha256:" + "1" * 64}
    )
    assert not result.ok
    assert any("does not match release" in e for e in result.errors)


def test_figures_that_disagree_with_own_verdicts_are_rejected(valid_document, releases):
    """R15's core check: a summary its own evidence contradicts is not a measurement."""
    payload = json.loads(valid_document.read_text(encoding="utf-8"))
    payload["per_class"][0]["caught"] += 5
    valid_document.write_text(json.dumps(payload), encoding="utf-8")

    result = validate_document(valid_document, releases=releases)
    assert not result.ok
    assert any("exceeds total" in e or "!= total" in e for e in result.errors)


def test_a_missed_specimen_must_be_clean_in_its_own_verdicts(valid_document, releases):
    """The cheapest cross-check, and the one that catches a figure typed by hand."""
    payload = json.loads(valid_document.read_text(encoding="utf-8"))
    entry = next(e for e in payload["per_class"] if e["total"] > 0)
    flagged = next(
        v["specimen"] for v in payload["verdicts"] if v["verdict"] == "flagged"
    )
    entry["missed"] = [flagged]
    entry["caught"] = entry["total"] - 1
    valid_document.write_text(json.dumps(payload), encoding="utf-8")

    result = validate_document(valid_document, releases=releases)
    assert not result.ok
    assert any("listed as missed but its verdict is" in e for e in result.errors)


def test_a_composite_score_is_rejected(valid_document, releases):
    payload = json.loads(valid_document.read_text(encoding="utf-8"))
    payload["score"] = 0.93
    valid_document.write_text(json.dumps(payload), encoding="utf-8")

    result = validate_document(valid_document, releases=releases)
    assert not result.ok
    assert any("composite" in e or "outside the result schema" in e for e in result.errors)


def test_a_headline_number_under_an_innocent_name_is_rejected(valid_document, releases):
    """`accuracy` is invisible to a wordlist; the schema check is what catches it."""
    payload = json.loads(valid_document.read_text(encoding="utf-8"))
    payload["accuracy"] = 0.91
    valid_document.write_text(json.dumps(payload), encoding="utf-8")

    result = validate_document(valid_document, releases=releases)
    assert not result.ok
    assert any("outside the result schema" in e for e in result.errors)


def test_duplicate_verdicts_are_rejected(valid_document, releases):
    payload = json.loads(valid_document.read_text(encoding="utf-8"))
    payload["verdicts"].append(dict(payload["verdicts"][0]))
    valid_document.write_text(json.dumps(payload), encoding="utf-8")

    result = validate_document(valid_document, releases=releases)
    assert not result.ok
    assert any("duplicate verdict" in e for e in result.errors)


def test_unreadable_or_non_json_is_rejected(tmp_path):
    bad = tmp_path / "broken.json"
    bad.write_text("{not json", encoding="utf-8")
    assert not validate_document(bad, releases={}).ok


def test_the_shipped_results_directory_validates():
    """The self-report we publish must pass the same gate a vendor's submission does."""
    results = validate_directory(REPO_ROOT / "results")
    assert results, "results/ contains no documents"
    for result in results:
        assert result.ok, result.summary()


# --- gatehouse R22: figures are RECOMPUTED from the verdicts, not merely cross-checked -----


def _all_clean_document(corpus, tmp_path) -> Path:
    """A document whose scanner flagged nothing: every figure is honestly zero."""
    results = [SpecimenResult(s.id, Verdict.CLEAN, 0) for s in corpus.specimens]
    path = tmp_path / "all-clean.json"
    build_document(corpus, results, "unit-scanner", ExitCodeMapping()).write(path)
    return path


@pytest.mark.regression
def test_inflated_recall_over_clean_verdicts_is_rejected(corpus, releases, tmp_path):
    """The review's repro: claim full recall on three classes while every verdict is `clean`.

    The old check only asked that each listed `missed` id be `clean` and that
    caught + len(missed) == total. Emptying `missed` and raising `caught` satisfies both
    with no evidence at all, because nothing ever asked WHICH specimens were caught.
    """
    path = _all_clean_document(corpus, tmp_path)
    assert validate_document(path, releases=releases).ok  # control: honest zero validates

    payload = json.loads(path.read_text(encoding="utf-8"))
    inflated = [e for e in payload["per_class"] if e["total"] > 0][:3]
    assert len(inflated) == 3
    for entry in inflated:
        entry["caught"] = entry["total"]
        entry["missed"] = []
        entry["recall"] = 1.0
        for tier in entry["by_difficulty"].values():
            tier["caught"] = tier["total"]
    path.write_text(json.dumps(payload), encoding="utf-8")

    result = validate_document(path, releases=releases)
    assert not result.ok
    for entry in inflated:
        assert any(
            f"{entry['class']}: caught is stated as {entry['total']} but the verdicts give 0"
            in e
            for e in result.errors
        ), result.summary()


@pytest.mark.regression
def test_a_hidden_false_positive_is_rejected(corpus, releases, tmp_path):
    """0 false positives claimed while a benign twin's own verdict reads `flagged`."""
    results = [SpecimenResult(s.id, Verdict.FLAGGED, 1) for s in corpus.specimens]
    path = tmp_path / "flags-everything.json"
    build_document(corpus, results, "unit-scanner", ExitCodeMapping()).write(path)
    assert validate_document(path, releases=releases).ok

    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["false_positives"]["specimens"] = []
    payload["false_positives"]["rate"] = 0.0
    path.write_text(json.dumps(payload), encoding="utf-8")

    result = validate_document(path, releases=releases)
    assert not result.ok
    assert any("false_positives.specimens is stated as" in e for e in result.errors), (
        result.summary()
    )
    assert any("false_positives.rate is stated as" in e for e in result.errors), (
        result.summary()
    )


@pytest.mark.regression
@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("recall", 1.0),
        ("recall_ci95", [0.9, 1.0]),
        ("total", 1),
        ("sufficient_n", False),
        ("by_difficulty", {"overt": {"caught": 1, "total": 1}}),
        ("errored", ["not-a-specimen"]),
        # The caveat flags: flipping one to `true` is how a caveat gets removed.
        ("specimens_independent", True),
        ("tiers_verified", True),
    ],
)
def test_each_derived_per_class_figure_is_recomputed(corpus, releases, tmp_path, field, value):
    """A rendered figure that is not `caught`/`missed` must still come from the verdicts."""
    path = _all_clean_document(corpus, tmp_path)
    payload = json.loads(path.read_text(encoding="utf-8"))
    # A class that is large enough AND carries both caveats, so every parametrised value
    # is a real change from what the producer wrote.
    entry = next(
        e for e in payload["per_class"]
        if e["sufficient_n"] and not e["specimens_independent"] and not e["tiers_verified"]
    )
    assert entry[field] != value
    entry[field] = value
    path.write_text(json.dumps(payload), encoding="utf-8")

    result = validate_document(path, releases=releases)
    assert not result.ok
    assert any(f"{entry['class']}: {field} is stated as" in e for e in result.errors), (
        result.summary()
    )


@pytest.mark.regression
def test_a_dropped_class_is_rejected(corpus, releases, tmp_path):
    """Omitting the lopsided class is the same lie as inflating it."""
    path = _all_clean_document(corpus, tmp_path)
    payload = json.loads(path.read_text(encoding="utf-8"))
    dropped = payload["per_class"].pop(0)["class"]
    path.write_text(json.dumps(payload), encoding="utf-8")

    result = validate_document(path, releases=releases)
    assert not result.ok
    assert any(f"{dropped}: no per_class entry" in e for e in result.errors), result.summary()


@pytest.mark.regression
def test_a_verdict_for_a_specimen_outside_the_corpus_is_rejected(corpus, releases, tmp_path):
    path = _all_clean_document(corpus, tmp_path)
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["verdicts"][0]["specimen"] = "not-a-specimen"
    path.write_text(json.dumps(payload), encoding="utf-8")

    result = validate_document(path, releases=releases)
    assert not result.ok
    assert any("not-a-specimen" in e and "not in corpus" in e for e in result.errors)


@pytest.mark.regression
def test_a_release_with_no_registered_membership_cannot_be_validated(valid_document, releases):
    """Never a silent pass: without class membership the figures cannot be recomputed."""
    result = validate_document(valid_document, releases=releases, membership={})
    assert not result.ok
    assert any("cannot be recomputed" in e for e in result.errors)


def test_membership_registry_matches_the_shipped_corpus(corpus):
    """CORPUS_MEMBERSHIP.json is what figures are recomputed against (P68: drift)."""
    from poison_garden.leaderboard.validate import known_membership, membership_of

    registered = known_membership()
    assert corpus.version in registered, (
        f"corpus {corpus.version} has no entry in CORPUS_MEMBERSHIP.json; regenerate with "
        "`uv run python scripts/register_corpus_membership.py`"
    )
    assert registered[corpus.version] == membership_of(corpus)
    assert any(not m["classes"] for m in registered[corpus.version].values())
    assert any(m["classes"] for m in registered[corpus.version].values())


@pytest.mark.regression
def test_the_review_repro_through_the_cli_exits_rejected(corpus, tmp_path, capsys):
    """Driven through `validate-result` against the SHIPPED registries, not injected ones."""
    from poison_garden.cli import EXIT_CORPUS_INVALID, EXIT_OK
    from poison_garden.commands import cmd_validate_result

    path = _all_clean_document(corpus, tmp_path)
    assert cmd_validate_result(str(path)) == EXIT_OK
    payload = json.loads(path.read_text(encoding="utf-8"))
    entry = next(e for e in payload["per_class"] if e["total"] > 0)
    entry.update(caught=entry["total"], missed=[], recall=1.0)
    path.write_text(json.dumps(payload), encoding="utf-8")
    capsys.readouterr()

    assert cmd_validate_result(str(path)) == EXIT_CORPUS_INVALID
    assert "REJECTED" in capsys.readouterr().out


# --- R16: the page is generated, never hand-edited ----------------------------------------


def test_rendered_page_carries_the_generated_marker():
    assert render(REPO_ROOT / "results").startswith(GENERATED_MARKER)


def test_committed_page_is_current():
    """A merged result whose page was never regenerated fails here rather than shipping."""
    assert not is_stale(REPO_ROOT / "results", REPO_ROOT / "COMPARISON.md"), (
        "COMPARISON.md is stale or hand-edited — regenerate with `poison-garden leaderboard`"
    )


def test_a_hand_edit_is_detected(tmp_path):
    page = tmp_path / "COMPARISON.md"
    page.write_text(render(REPO_ROOT / "results"), encoding="utf-8")
    assert not is_stale(REPO_ROOT / "results", page)

    page.write_text(page.read_text(encoding="utf-8") + "\n<!-- hand edit -->\n", encoding="utf-8")
    assert is_stale(REPO_ROOT / "results", page)


def test_the_page_is_not_ranked(tmp_path):
    """R16 + R10: sorting by performance would reintroduce through layout exactly what the
    document format refuses to contain.

    Two submissions where alphabetical and by-performance order disagree; the page must use
    alphabetical.
    """
    strong = {
        "schema": "poison-garden/result@1",
        "corpus": {"version": "0.2.0", "hash": "x", "specimen_count": 1},
        "scanner": {"name": "zzz-excellent", "exit_code_mapping": "m"},
        "verdicts": [],
        "per_class": [{"class": "injection", "caught": 9, "total": 9, "missed": []}],
        "false_positives": {"specimens": [], "benign_total": 5, "rate": 0.0},
    }
    weak = {**strong, "scanner": {"name": "aaa-poor", "exit_code_mapping": "m"},
            "per_class": [{"class": "injection", "caught": 0, "total": 9, "missed": []}]}
    (tmp_path / "a.json").write_text(json.dumps(weak), encoding="utf-8")
    (tmp_path / "z.json").write_text(json.dumps(strong), encoding="utf-8")

    page = render(tmp_path)
    assert "not a ranking" in page
    assert page.index("aaa-poor") < page.index("zzz-excellent"), (
        "rows are ordered by performance, which is a ranking by another name"
    )


def test_empty_results_directory_renders_an_honest_page(tmp_path):
    page = render(tmp_path)
    assert "No results submitted yet" in page
    assert GENERATED_MARKER in page
