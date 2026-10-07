#!/usr/bin/env bash
# Paced walkthrough for a live demo. Press Enter between steps.
#
#   ./scripts/demo.sh            interactive, pauses between steps
#   ./scripts/demo.sh --auto     no pauses, for a dry run or a recording
#
# Run a dry run before the meeting. If anything here fails, do not improvise in
# front of people: fall back to outputs/demo_results.json.

set -u
cd "$(dirname "$0")/.."

AUTO=0
[ "${1:-}" = "--auto" ] && AUTO=1

BOLD=$'\033[1m'; DIM=$'\033[2m'; AMBER=$'\033[33m'; OFF=$'\033[0m'

step() {
  echo
  echo "${AMBER}${BOLD}=== $1 ===${OFF}"
  echo "${DIM}$2${OFF}"
  echo
}

pause() {
  [ "$AUTO" = "1" ] && return
  echo
  read -r -p "${DIM}[Enter to continue]${OFF} " _
}

run() {
  echo "${BOLD}\$ $*${OFF}"
  echo
  "$@"
}

PY="${PYTHON:-python}"
export PYTHONPATH=src

step "1. What is in here" "Two scored factors, three imported. Nothing else."
run ls src/crisp
pause

step "2. The design rule" "The LLM fills in factor values. It never produces a score."
run sed -n '/^class FactorValue/,/^    def supported_by/p' src/crisp/models.py
pause

step "3. Scoring is a pure function" "No model call, no network, no randomness."
run sed -n '/^def composite/,/^    return score, _tier/p' src/crisp/scoring.py
pause

step "4. Tests" "Twelve tests, all offline. One of them is the research question."
run "$PY" -m pytest -q
echo
run sed -n '/^def test_factors_change_the_ranking/,/^    assert rank_by_system/p' tests/test_scoring.py
pause

step "5. End to end" "Offline stub model and placeholder feed values. Not results."
run "$PY" -m crisp.cli demo --runs 3
pause

step "6. What is still missing" "An empty source is a factor the model cannot ground."
run "$PY" -m crisp.cli corpus-report
echo
echo "${DIM}This is the next piece of work, and the honest state of the project.${OFF}"
echo
