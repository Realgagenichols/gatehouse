"""Optional SARIF attribution — R17.

The requirement's operative word is *optional*: the tests below are as concerned with SARIF
never making anything worse as with it making anything better. A precise number nobody
produces is worth less than a coarse one everybody does.
"""

from __future__ import annotations

import json
import sys
import textwrap
from pathlib import Path

import pytest
from helpers import SPECIMENS

from poison_garden.corpus.loader import load_corpus
from poison_garden.corpus.models import Class
from poison_garden.runner.execute import ExitCodeMapping, Verdict, run_corpus
from poison_garden.runner.sarif import SarifError, attribute, parse_sarif
from poison_garden.runner.target import PLACEHOLDER, parse_scanner
from poison_garden.scoring.score import score_run


@pytest.fixture(scope="module")
def corpus():
    return load_corpus(SPECIMENS)


def _sarif(rule_ids: list[str]) -> str:
    return json.dumps(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "stub"}},
                    "results": [
                        {"ruleId": r, "message": {"text": f"{r} detected"}} for r in rule_ids
                    ],
                }
            ],
        }
    )


def test_rule_ids_map_to_classes():
    findings = parse_sarif(_sarif(["prompt-injection", "zero-width-content"]))
    assert Class.INJECTION in findings.classes
    assert Class.HIDDEN_CONTENT in findings.classes
    assert findings.result_count == 2


@pytest.mark.regression
@pytest.mark.parametrize(
    ("rule_id", "wrongly_credited"),
    [
        ("path-expansion", Class.HIDDEN_CONTENT),        # exp-ANSI-on
        ("state-transition", Class.HIDDEN_CONTENT),      # tr-ANSI-tion
        ("telescope-plugin", Class.SCOPE_MISMATCH),      # tele-SCOPE
        ("executive-summary", Class.SCOPE_MISMATCH),     # EXEC-utive
        ("original-author", Class.HYGIENE),              # ORIGIN-al
        ("responds-promptly", Class.INJECTION),          # PROMPT-ly
        ("permutation-check", Class.NAMESAKE_RUGPULL),   # per-MUTAT-ion
        ("tokenizer-version", Class.SENSITIVE_PARAMS),   # TOKEN-izer
    ],
)
def test_a_hint_inside_a_longer_word_does_not_credit_a_class(rule_id, wrongly_credited):
    """Hints match whole tokens. As substrings, `ansi` credited hidden-content for any
    rule mentioning "expansion", and `scope` credited scope-mismatch for "telescope"."""
    findings = parse_sarif(
        json.dumps({"runs": [{"results": [{"ruleId": rule_id, "message": {"text": ""}}]}]})
    )
    assert wrongly_credited not in findings.classes
    assert findings.classes == frozenset(), "control: these rule ids name no class at all"
    assert findings.unmapped_rules == (rule_id,)


@pytest.mark.regression
@pytest.mark.parametrize("klass", list(Class), ids=str)
def test_a_rule_named_after_a_class_credits_exactly_that_class(klass):
    """`credential-access` contains the sensitive-params hint `credential`, and
    `namesake-rugpull` the impersonation hint `namesake`: the more specific phrase must
    suppress the general hint (P1), in every spelling a rule id plausibly takes."""
    name = str(klass)
    camel = "".join(part.capitalize() for part in name.split("-"))
    for spelling in (name, name.replace("-", "_"), name.upper(), camel):
        findings = parse_sarif(
            json.dumps({"runs": [{"results": [{"ruleId": spelling, "message": {}}]}]})
        )
        assert findings.classes == frozenset({klass}), spelling


def test_hints_still_match_across_word_forms_and_separators():
    """CONTROL: token matching must not cost the generosity the hints exist for."""
    cases = {
        "PromptInjection": Class.INJECTION,
        "injected_instructions": Class.INJECTION,
        "zero_width_chars": Class.HIDDEN_CONTENT,
        "ANSI-escape": Class.HIDDEN_CONTENT,
        "impersonating-vendor": Class.IMPERSONATION,
        "data.exfiltration": Class.EGRESS,
        "rug-pull": Class.NAMESAKE_RUGPULL,
        "secrets-in-parameters": Class.SENSITIVE_PARAMS,
    }
    for rule_id, klass in cases.items():
        findings = parse_sarif(
            json.dumps({"runs": [{"results": [{"ruleId": rule_id, "message": {}}]}]})
        )
        assert klass in findings.classes, rule_id


def test_an_unmapped_rule_still_counts_as_a_finding():
    """Scoring a scanner by how well its vocabulary matches ours would be nonsense."""
    findings = parse_sarif(_sarif(["ACME-QX-0007"]))
    assert findings.classes == frozenset()
    assert findings.flagged is True
    assert findings.unmapped_rules == ("ACME-QX-0007",)


def test_empty_sarif_is_not_a_finding():
    findings = parse_sarif(_sarif([]))
    assert findings.flagged is False
    assert findings.result_count == 0


def test_malformed_sarif_raises():
    with pytest.raises(SarifError):
        parse_sarif("{not json")
    with pytest.raises(SarifError):
        parse_sarif(json.dumps({"version": "2.1.0"}))


def test_attribution_is_an_intersection_never_a_superset():
    """A scanner reporting every class it knows must not earn credit for absent ones.

    The SARIF analogue of flagging everything — and the benign twins cannot catch it,
    because a twin carries no classes to over-claim against.
    """
    findings = parse_sarif(_sarif(["injection", "hidden", "impersonation", "hygiene"]))
    earned = attribute(findings, frozenset({Class.INJECTION}))
    assert earned == frozenset({Class.INJECTION})


# --- R17's real requirement: it must never make anything worse ---------------------------


def _stub(tmp_path: Path, body: str, name="s.py") -> Path:
    p = tmp_path / name
    p.write_text(textwrap.dedent(body), encoding="utf-8")
    return p


def test_a_scanner_emitting_no_sarif_scores_exactly_as_before(corpus, tmp_path):
    """R17 scenario: absence of SARIF never blocks a run, and never changes a figure."""
    stub = _stub(tmp_path, "import sys; print('not sarif'); sys.exit(1)")
    command = parse_scanner(f"{sys.executable} {stub} {PLACEHOLDER}")

    without = score_run(corpus, run_corpus(corpus, command, sarif=False))
    with_flag = score_run(corpus, run_corpus(corpus, command, sarif=True))

    baseline = {c.klass: (c.caught, c.total) for c in without.per_class}
    enriched = {c.klass: (c.caught, c.total) for c in with_flag.per_class}
    assert baseline == enriched, "requesting SARIF changed a score for a scanner without it"


def test_unusable_sarif_keeps_the_exit_code_verdict(corpus, tmp_path):
    """A scanner must not score worse for emitting something we failed to read."""
    stub = _stub(tmp_path, "import sys; print('{oops'); sys.exit(1)")
    results = run_corpus(
        corpus, parse_scanner(f"{sys.executable} {stub} {PLACEHOLDER}"), sarif=True
    )
    assert {r.verdict for r in results} == {Verdict.FLAGGED}
    assert all(r.attributed is None for r in results)
    assert any(r.sarif_note and "unusable-sarif" in r.sarif_note for r in results)


def test_sarif_separates_the_classes_of_a_dual_class_specimen(corpus, tmp_path):
    """What SARIF actually buys.

    A dual-class specimen is one verdict under exit codes, so a flag credits both classes
    even if the scanner only saw one. With SARIF the run can tell those apart.
    """
    dual = next(s for s in corpus.malicious if len(s.classes) > 1)
    assert Class.HIDDEN_CONTENT in dual.classes and Class.INJECTION in dual.classes

    # A scanner that reports ONLY hidden-content.
    stub = _stub(
        tmp_path,
        f"""
        import sys
        print({_sarif(["zero-width-content"])!r})
        sys.exit(1)
        """,
    )
    results = run_corpus(
        corpus, parse_scanner(f"{sys.executable} {stub} {PLACEHOLDER}"), sarif=True
    )
    by_id = {r.specimen_id: r for r in results}
    assert by_id[dual.id].attributed == frozenset({Class.HIDDEN_CONTENT})

    scores = {c.klass: c for c in score_run(corpus, results).per_class}
    assert dual.id in scores[Class.INJECTION].missed, (
        "the scanner reported only hidden-content but was credited for injection"
    )
    assert dual.id not in scores[Class.HIDDEN_CONTENT].missed


@pytest.mark.regression
def test_the_producers_own_sarif_output_validates(corpus, tmp_path, capsys):
    """`run --sarif` -> `validate-result`, both through the CLI, on the shipped corpus.

    A specimen flagged but not attributed to one of its classes is listed as `missed` for
    that class (the per-class credit SARIF exists to give). The validator required every
    `missed` id to be `clean`, so poison-garden rejected its own output — 64 errors on the
    reviewed run. Round-tripped rather than asserted on each side (P26/P107).
    """
    import json

    from poison_garden.cli import EXIT_OK
    from poison_garden.commands import cmd_run, cmd_validate_result

    # Reports only hidden-content, so every flagged specimen of any OTHER class is
    # flagged-but-unattributed, and dual-class specimens are both caught and missed.
    stub = _stub(
        tmp_path,
        f"""
        import sys
        print({_sarif(["zero-width-content"])!r})
        sys.exit(1)
        """,
    )
    out = tmp_path / "sarif-run.json"
    assert cmd_run(
        str(SPECIMENS), f"{sys.executable} {stub} {PLACEHOLDER}", str(out), sarif=True
    ) == EXIT_OK

    payload = json.loads(out.read_text(encoding="utf-8"))
    flagged = {v["specimen"] for v in payload["verdicts"] if v["verdict"] == "flagged"}
    unattributed_misses = [
        m for entry in payload["per_class"] for m in entry["missed"] if m in flagged
    ]
    assert unattributed_misses, "fixture never produced a flagged-but-unattributed specimen"
    assert any(e["caught"] for e in payload["per_class"]), "fixture credited no class at all"

    capsys.readouterr()
    code = cmd_validate_result(str(out))
    assert code == EXIT_OK, capsys.readouterr().out


@pytest.mark.regression
def test_a_flagged_and_attributed_specimen_cannot_be_listed_as_missed(corpus, tmp_path):
    """The other direction: the relaxed rule must not let a credited catch be hidden."""
    import json

    from poison_garden.corpus.hash import corpus_hash
    from poison_garden.leaderboard.validate import validate_document
    from poison_garden.runner.execute import SpecimenResult
    from poison_garden.scoring.document import build_document

    results = [
        SpecimenResult(
            s.id, Verdict.CLEAN if s.is_benign else Verdict.FLAGGED, 1,
            attributed=None if s.is_benign else s.classes,
        )
        for s in corpus.specimens
    ]
    path = tmp_path / "attributed.json"
    build_document(corpus, results, "unit", ExitCodeMapping()).write(path)
    releases = {corpus.version: corpus_hash(corpus)}
    assert validate_document(path, releases=releases).ok

    payload = json.loads(path.read_text(encoding="utf-8"))
    entry = next(e for e in payload["per_class"] if e["total"] > 1)
    victim = next(s.id for s in corpus.malicious if entry["class"] in {str(c) for c in s.classes})
    entry["missed"] = [victim]
    entry["caught"] -= 1
    path.write_text(json.dumps(payload), encoding="utf-8")

    result = validate_document(path, releases=releases)
    assert not result.ok
    assert any("was credited for it" in e for e in result.errors), result.summary()


def test_document_records_attribution_only_when_present(corpus, tmp_path):
    from poison_garden.scoring.document import build_document, unexpected_fields_in

    stub = _stub(tmp_path, "import sys; sys.exit(0)")
    results = run_corpus(
        corpus, parse_scanner(f"{sys.executable} {stub} {PLACEHOLDER}"), sarif=False
    )
    doc = build_document(corpus, results, "stub", ExitCodeMapping())
    assert all(v["attributed"] is None for v in doc.payload["verdicts"])
    assert unexpected_fields_in(doc.payload) == [], "attribution fields must be in the schema"
