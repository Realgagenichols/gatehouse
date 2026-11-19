"""Register the shipped corpus's class membership — part of cutting a corpus release.

`validate-result` recomputes a submitted document's figures from its own verdicts. Doing
that needs to know which specimens carry which class, for the corpus the document cites —
which may no longer be the one in the tree. `CORPUS_MEMBERSHIP.json` records it per release,
beside the hash in `CORPUS_RELEASES.json`.

    uv run python scripts/register_corpus_membership.py

Refuses unless the tree hashes to the value `CORPUS_RELEASES.json` registers for its
version: membership recorded for a corpus nobody can cite would be checked against nothing.
Register the hash first, then run this. Ids, class names and tiers only (S3).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from poison_garden.corpus.hash import corpus_hash  # noqa: E402
from poison_garden.corpus.loader import load_corpus  # noqa: E402
from poison_garden.leaderboard.validate import (  # noqa: E402
    MEMBERSHIP_FILE,
    known_membership,
    known_releases,
    membership_of,
)


def main() -> int:
    corpus = load_corpus(REPO_ROOT / "specimens")
    digest = corpus_hash(corpus)
    registered = known_releases().get(corpus.version)
    if registered != digest:
        print(
            f"corpus {corpus.version} hashes to {digest}, but CORPUS_RELEASES.json registers "
            f"{registered}. Register the release hash first.",
            file=sys.stderr,
        )
        return 1

    membership = known_membership()
    membership[corpus.version] = membership_of(corpus)
    MEMBERSHIP_FILE.write_text(
        json.dumps(membership, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"registered membership for corpus {corpus.version}: {len(corpus)} specimens")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
