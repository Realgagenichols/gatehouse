#!/usr/bin/env bash
# Run what .github/workflows/ci.yml runs, on this machine — no Actions minutes.
#
#   scripts/ci-local.sh            suite + bench + corpus checks on Python 3.12 and 3.13
#   scripts/ci-local.sh --quick    suite + lint on Python 3.12 only (fast inner loop)
#   scripts/ci-local.sh --linux    also run the suite on Linux in Docker (Docker must be running)
#
# Each Python version gets its own venv outside the repo (iCloud hides .pth files under
# ~/Desktop — tasks/lessons.md L1), so this never disturbs the working .venv.
set -uo pipefail

cd "$(dirname "$0")/.."
ROOT="$PWD"
QUICK=0
LINUX=0
for arg in "$@"; do
  case "$arg" in
    --quick) QUICK=1 ;;
    --linux) LINUX=1 ;;
    *) echo "usage: $0 [--quick] [--linux]" >&2; exit 2 ;;
  esac
done

PYTHONS=("3.12" "3.13")
[ "$QUICK" = 1 ] && PYTHONS=("3.12")
failures=()

step() {  # step <label> <command...>: run, record failure, keep going
  local label="$1"; shift
  printf '\n=== %s\n' "$label"
  if "$@"; then echo "--- ok: $label"; else echo "--- FAILED: $label"; failures+=("$label"); fi
}

corpus_checks() {
  ( cd bench/poison-garden || exit 1
    uv run --package poison-garden poison-garden validate --corpus specimens &&
    uv run --package poison-garden python scripts/check_known_misses.py --min 3 &&
    uv run --package poison-garden python scripts/audit_n1_independence.py \
      --fixtures ../../tests/frisk/fixtures/definitions.py ../../tests/frisk/fixtures/mcp_server.py &&
    a=$(uv run --package poison-garden poison-garden hash --corpus specimens 2>/dev/null) &&
    b=$(uv run --package poison-garden poison-garden hash --corpus specimens 2>/dev/null) &&
    [ "$a" = "$b" ] &&
    uv run --package poison-garden poison-garden validate-result results &&
    uv run --package poison-garden poison-garden leaderboard --check )
}

for py in "${PYTHONS[@]}"; do
  export UV_PROJECT_ENVIRONMENT="$HOME/.cache/venvs/gatehouse-ci-$py"
  step "sync (py$py)" uv sync -q --all-packages --python "$py"
  step "lint (py$py)" uv run ruff check .
  step "suite (py$py)" uv run pytest -q -p no:cacheprovider
  if [ "$QUICK" = 0 ]; then
    step "bench lint (py$py)" bash -c "cd bench/poison-garden && uv run ruff check ."
    step "bench (py$py)" bash -c "cd bench/poison-garden && uv run --package poison-garden pytest -q -p no:cacheprovider"
  fi
done

if [ "$QUICK" = 0 ]; then
  export UV_PROJECT_ENVIRONMENT="$HOME/.cache/venvs/gatehouse-ci-3.12"
  step "bench corpus + submissions" corpus_checks
fi

if [ "$LINUX" = 1 ]; then
  if docker info >/dev/null 2>&1; then
    step "suite (linux, py3.12)" docker run --rm -v "$ROOT":/src:ro python:3.12-slim bash -c '
      set -e; apt-get update -qq >/dev/null && apt-get install -y -qq git procps >/dev/null
      cp -r /src /work && cd /work && rm -f .venv
      pip install -q uv && UV_PROJECT_ENVIRONMENT=/tmp/venv uv sync -q --all-packages
      UV_PROJECT_ENVIRONMENT=/tmp/venv uv run pytest -q -p no:cacheprovider'
  else
    echo "--- skipped: Linux run (Docker is not running)"; failures+=("linux (docker not running)")
  fi
fi

echo
if [ ${#failures[@]} -eq 0 ]; then
  echo "ALL CHECKS PASSED"
else
  printf 'FAILED: %s\n' "${failures[@]}"
  exit 1
fi
