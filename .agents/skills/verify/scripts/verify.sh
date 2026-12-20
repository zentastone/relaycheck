#!/bin/bash
# Verification harness for zentastone/relaycheck (macOS /bin/bash 3.2 compatible).
# Never relies on `set -e` for pass/fail propagation so exit codes hold identically
# in non-interactive shells and inside `eval "<cmd>" && ...` wrappers.
#
# Exit codes:
#   0 = verified (executed > 0 and failed == 0)
#   1 = verification failed (failed > 0 or doctor failure)
#   2 = unverified (executed == 0, all skipped, or invalid CLI usage)

set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DEFAULT_REPO_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd)"

REPO_ROOT="$DEFAULT_REPO_ROOT"
SUITE="all"
CASE_FILTER=""
SKIP_ALL=0
DOCTOR_ONLY=0
EVIDENCE_DIR=""
SCRATCH_DIR=""
OWN_SCRATCH=0

usage() {
  cat <<'EOF'
Usage: verify.sh [options]

Options:
  --doctor                 Run read-only environment and repository checks
  --suite <all|unit|cli|errors>
                           Select verification suite (default: all)
  --case <id1,id2,...>     Run only matching case IDs (comma-separated)
  --skip-all               Skip all selected cases (must exit 2 / unverified)
  --repo-root <path>       Target repository checkout (default: current repo)
  --evidence-dir <path>    Directory where proof artifacts survive cleanup
  --scratch-dir <path>     Isolated scratch directory cleaned on exit
  -h, --help               Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --doctor)
      DOCTOR_ONLY=1
      shift
      ;;
    --suite)
      if [ $# -lt 2 ]; then
        echo "Error: --suite requires a value" >&2
        exit 2
      fi
      SUITE="$2"
      shift 2
      ;;
    --case)
      if [ $# -lt 2 ]; then
        echo "Error: --case requires a value" >&2
        exit 2
      fi
      CASE_FILTER="$2"
      shift 2
      ;;
    --skip-all)
      SKIP_ALL=1
      shift
      ;;
    --repo-root)
      if [ $# -lt 2 ]; then
        echo "Error: --repo-root requires a value" >&2
        exit 2
      fi
      REPO_ROOT="$(cd "$2" && pwd)"
      shift 2
      ;;
    --evidence-dir)
      if [ $# -lt 2 ]; then
        echo "Error: --evidence-dir requires a value" >&2
        exit 2
      fi
      EVIDENCE_DIR="$2"
      shift 2
      ;;
    --scratch-dir)
      if [ $# -lt 2 ]; then
        echo "Error: --scratch-dir requires a value" >&2
        exit 2
      fi
      SCRATCH_DIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "$SUITE" in
  all|unit|cli|errors) ;;
  *)
    echo "Error: invalid --suite '$SUITE' (expected all|unit|cli|errors)" >&2
    exit 2
    ;;
esac

run_doctor() {
  local ok=0
  echo "=== RelayCheck Verify Doctor ==="
  echo "bash_version: ${BASH_VERSION:-unknown}"
  echo "repo_root: $REPO_ROOT"

  if [ ! -d "$REPO_ROOT/relay_check" ] || [ ! -f "$REPO_ROOT/tests/test_relay_check.py" ]; then
    echo "FAIL: relay_check/ or tests/test_relay_check.py missing under $REPO_ROOT" >&2
    ok=1
  else
    echo "PASS: repository layout present"
  fi

  if ! command -v python3 >/dev/null 2>&1; then
    echo "FAIL: python3 not found in PATH" >&2
    ok=1
  else
    local py_ver
    py_ver="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")' 2>&1)"
    if python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
      echo "PASS: python3 $py_ver (>= 3.8)"
    else
      echo "FAIL: python3 $py_ver (< 3.8)" >&2
      ok=1
    fi
  fi

  local cli_ver
  cli_ver="$( (cd "$REPO_ROOT" && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$REPO_ROOT" python3 -m relay_check --version) 2>&1)"
  if [ $? -eq 0 ] && [ -n "$cli_ver" ]; then
    echo "PASS: cli_version=$cli_ver"
  else
    echo "FAIL: python3 -m relay_check --version failed: $cli_ver" >&2
    ok=1
  fi

  if [ -d "$REPO_ROOT/.git" ] || [ -f "$REPO_ROOT/.git" ]; then
    local head_sha branch_name
    head_sha="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
    branch_name="$(git -C "$REPO_ROOT" branch --show-current 2>/dev/null || echo detached)"
    echo "git_ref: $branch_name @ $head_sha"
  fi

  if [ "$ok" -ne 0 ]; then
    echo "DOCTOR_STATUS=FAIL"
    return 1
  fi
  echo "DOCTOR_STATUS=OK"
  return 0
}

if [ "$DOCTOR_ONLY" -eq 1 ]; then
  run_doctor
  exit $?
fi

if [ -z "$SCRATCH_DIR" ]; then
  SCRATCH_DIR="$(mktemp -d "${TMPDIR:-/tmp}/relaycheck-verify-scratch.XXXXXX")"
  OWN_SCRATCH=1
else
  mkdir -p "$SCRATCH_DIR"
fi

if [ -z "$EVIDENCE_DIR" ]; then
  EVIDENCE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/relaycheck-verify-evidence.XXXXXX")"
else
  mkdir -p "$EVIDENCE_DIR"
fi

cleanup() {
  if [ "$OWN_SCRATCH" -eq 1 ] && [ -n "$SCRATCH_DIR" ] && [ -d "$SCRATCH_DIR" ]; then
    rm -rf "$SCRATCH_DIR"
  fi
}
trap cleanup EXIT

LOG_FILE="$EVIDENCE_DIR/run.log"
DOCTOR_FILE="$EVIDENCE_DIR/doctor.txt"
SUMMARY_FILE="$EVIDENCE_DIR/summary.json"
: > "$LOG_FILE"

log() {
  printf '%s\n' "$1" | tee -a "$LOG_FILE"
}

run_doctor > "$DOCTOR_FILE" 2>&1
DOCTOR_RC=$?
if [ "$DOCTOR_RC" -ne 0 ]; then
  cat "$DOCTOR_FILE" >&2
  exit 1
fi

EXECUTED=0
PASSED=0
FAILED=0
SKIPPED=0
UNIT_TESTS_RAN=0
FAILED_CASES=""

case_selected() {
  local cid="$1"
  if [ -z "$CASE_FILTER" ]; then
    return 0
  fi
  case ",$CASE_FILTER," in
    *",$cid,"*) return 0 ;;
    *) return 1 ;;
  esac
}

record_pass() {
  local cid="$1"
  local detail="$2"
  EXECUTED=$((EXECUTED + 1))
  PASSED=$((PASSED + 1))
  log "PASS $cid: $detail"
}

record_fail() {
  local cid="$1"
  local detail="$2"
  EXECUTED=$((EXECUTED + 1))
  FAILED=$((FAILED + 1))
  if [ -z "$FAILED_CASES" ]; then
    FAILED_CASES="$cid"
  else
    FAILED_CASES="$FAILED_CASES,$cid"
  fi
  log "FAIL $cid: $detail"
}

record_skip() {
  local cid="$1"
  local reason="$2"
  SKIPPED=$((SKIPPED + 1))
  log "SKIP $cid: $reason"
}

run_unit_suite() {
  local cid="unit_offline_suite"
  if ! case_selected "$cid"; then
    return 0
  fi
  if [ "$SKIP_ALL" -eq 1 ]; then
    record_skip "$cid" "skip-all requested"
    return 0
  fi
  local out_file="$EVIDENCE_DIR/unittest.txt"
  (
    cd "$REPO_ROOT" && \
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -t . -v
  ) > "$out_file" 2>&1
  local rc=$?
  local count
  count="$(awk '/^Ran [0-9]+ tests? in / { print $2 }' "$out_file" | tail -n 1)"
  if [ -z "$count" ]; then
    count=0
  fi
  UNIT_TESTS_RAN="$count"
  if [ "$rc" -eq 0 ] && [ "$count" -gt 0 ]; then
    record_pass "$cid" "rc=0 tests=$count"
  else
    record_fail "$cid" "rc=$rc tests=$count (see $out_file)"
  fi
}

run_cli_case() {
  local cid="$1"
  if ! case_selected "$cid"; then
    return 0
  fi
  if [ "$SKIP_ALL" -eq 1 ]; then
    record_skip "$cid" "skip-all requested"
    return 0
  fi
  local out
  out="$(PYTHONDONTWRITEBYTECODE=1 python3 "$SCRIPT_DIR/cli_probe.py" \
    --repo-root "$REPO_ROOT" \
    --scratch-dir "$SCRATCH_DIR" \
    --evidence-dir "$EVIDENCE_DIR" \
    --case "$cid" 2>&1)"
  local rc=$?
  if [ "$rc" -eq 0 ]; then
    record_pass "$cid" "$out"
  else
    record_fail "$cid" "rc=$rc $out"
  fi
}

run_error_case() {
  local cid="$1"
  local expected_rc="$2"
  local expected_substr="$3"
  shift 3
  if ! case_selected "$cid"; then
    return 0
  fi
  if [ "$SKIP_ALL" -eq 1 ]; then
    record_skip "$cid" "skip-all requested"
    return 0
  fi
  local case_dir="$EVIDENCE_DIR/error_cases/$cid"
  mkdir -p "$case_dir"
  local stdout_f="$case_dir/stdout.txt"
  local stderr_f="$case_dir/stderr.txt"
  local rc=0

  if [ "$cid" = "err_decline_confirmation" ]; then
    local decline_out="$SCRATCH_DIR/declined_out"
    printf 'n\n' | (
      cd "$REPO_ROOT" && \
      env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$REPO_ROOT" \
        VERIFY_FAKE_RELAY_TOKEN="relaycheck-verify-synthetic-token-001" \
        python3 -m relay_check quick \
        --base-url "http://127.0.0.1:1" \
        --api-key-env VERIFY_FAKE_RELAY_TOKEN \
        --out "$decline_out"
    ) >"$stdout_f" 2>"$stderr_f"
    rc=$?
    if [ -d "$decline_out" ]; then
      record_fail "$cid" "output directory was created despite declined confirmation"
      return 0
    fi
  else
    (
      cd "$REPO_ROOT" && \
      env -u UNSET_SYNTHETIC_VAR PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$REPO_ROOT" \
        VERIFY_FAKE_RELAY_TOKEN="relaycheck-verify-synthetic-token-001" \
        python3 -m relay_check "$@"
    ) >"$stdout_f" 2>"$stderr_f"
    rc=$?
  fi

  if [ "$rc" -ne "$expected_rc" ]; then
    record_fail "$cid" "expected rc=$expected_rc got rc=$rc"
    return 0
  fi
  if ! grep -F -q -- "$expected_substr" "$stderr_f"; then
    record_fail "$cid" "stderr missing expected substring '$expected_substr'"
    return 0
  fi
  record_pass "$cid" "rc=$rc matched '$expected_substr'"
}

if [ "$SUITE" = "all" ] || [ "$SUITE" = "unit" ]; then
  run_unit_suite
fi

if [ "$SUITE" = "all" ] || [ "$SUITE" = "cli" ]; then
  run_cli_case "cli_quick_anthropic_clean"
  run_cli_case "cli_quick_openai_chat_clean"
  run_cli_case "cli_quick_openai_responses_clean"
  run_cli_case "cli_check_openai_responses_clean"
  run_cli_case "cli_check_anthropic_truncation"
  run_cli_case "cli_quick_anthropic_cache_write"
  run_cli_case "cli_quick_redaction_on_error"
  run_cli_case "cli_quick_closed_port_inconclusive"
fi

if [ "$SUITE" = "all" ] || [ "$SUITE" = "errors" ]; then
  run_error_case "err_missing_base_url" 2 "--base-url" quick
  run_error_case "err_unset_api_key_env" 2 "UNSET_SYNTHETIC_VAR" quick --base-url "http://127.0.0.1:1" --api-key-env UNSET_SYNTHETIC_VAR -y
  run_error_case "err_invalid_threshold" 2 "--threshold must be >= 100" quick --base-url "http://127.0.0.1:1" --api-key-env VERIFY_FAKE_RELAY_TOKEN --threshold 50 -y
  run_error_case "err_invalid_budget" 2 "--budget-usd must be a finite number greater than 0" quick --base-url "http://127.0.0.1:1" --api-key-env VERIFY_FAKE_RELAY_TOKEN --budget-usd 0 -y
  run_error_case "err_invalid_timeout" 2 "--timeout must be a finite number greater than 0" quick --base-url "http://127.0.0.1:1" --api-key-env VERIFY_FAKE_RELAY_TOKEN --timeout 0 -y
  run_error_case "err_decline_confirmation" 1 "Aborted by user"
fi

STATUS="verified"
FINAL_RC=0
if [ "$FAILED" -gt 0 ]; then
  STATUS="failed"
  FINAL_RC=1
elif [ "$EXECUTED" -eq 0 ]; then
  STATUS="unverified"
  FINAL_RC=2
fi

cat > "$SUMMARY_FILE" <<EOF
{
  "status": "$STATUS",
  "exit_code": $FINAL_RC,
  "suite": "$SUITE",
  "bash_version": "${BASH_VERSION:-unknown}",
  "repo_root": "$REPO_ROOT",
  "evidence_dir": "$EVIDENCE_DIR",
  "executed": $EXECUTED,
  "passed": $PASSED,
  "failed": $FAILED,
  "skipped": $SKIPPED,
  "unit_tests_ran": $UNIT_TESTS_RAN,
  "failed_cases": "$FAILED_CASES"
}
EOF

log "SUMMARY status=$STATUS exit_code=$FINAL_RC executed=$EXECUTED passed=$PASSED failed=$FAILED skipped=$SKIPPED unit_tests_ran=$UNIT_TESTS_RAN evidence_dir=$EVIDENCE_DIR"
exit "$FINAL_RC"
