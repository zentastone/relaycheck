---
name: verify
description: Verify steadygateway-relay-check (sg-relay-check / python3 -m relay_check) end to end against a local loopback FakeRelayServer with synthetic inputs, preserving the full offline unittest baseline and proving CLI parsing, outputs, redaction, and error handling without external network access.
---

# Verify `steadygateway-relay-check`

Project-local verification skill for `zentastone/relaycheck`.

- **Primary surface:** Python 3.8+ standard-library CLI (`python3 -m relay_check`, packaged as `sg-relay-check` and `steadygateway-relay-check` in `pyproject.toml`), exposing `quick` and `check` modes.
- **Safety boundary:** Verification runs strictly offline against ephemeral loopback `127.0.0.1:0` instances of `relay_check.fake_relay.FakeRelayServer` using fixed synthetic placeholder credentials (`VERIFY_FAKE_RELAY_TOKEN="relaycheck-verify-synthetic-token-001"`) and fixed `--seed 20260401`. Never contact remote relays, never use real API keys, and never run exploit reproduction, attack traffic, protection bypasses, or cryptanalysis.
- **Feature map:** Read [`features/README.md`](features/README.md) before driving individual features.

## Launch

`relay_check` is a short-lived, zero-dependency CLI (`dependencies = []` in `pyproject.toml`). No background daemon or database is needed:

- Run directly from the repository checkout with zero installation:
  ```bash
  PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$PWD" python3 -m relay_check --version
  ```
- Each CLI verification case starts its own `FakeRelayServer` bound to `127.0.0.1:0` (ephemeral loopback port) and writes outputs to an isolated per-run directory, so concurrent verification runs do not collide.
- Installed console-script entrypoints (`sg-relay-check`, `steadygateway-relay-check`) require `setuptools` or a wheel build environment (covered in GitHub Actions `.github/workflows/ci.yml`); when `setuptools` is absent locally, use `python3 -m relay_check` and report wheel-install verification as skipped/CI-only.

## Doctor

Run the read-only health check before driving verification or whenever a run looks off:

```bash
/bin/bash .agents/skills/verify/scripts/verify.sh --doctor
```

Doctor checks:
1. `/bin/bash` version (compatible with macOS default `/bin/bash` 3.2).
2. Repository layout (`relay_check/` and `tests/test_relay_check.py`).
3. `python3 >= 3.8` in `PATH`.
4. `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$REPO_ROOT" python3 -m relay_check --version` succeeds.
5. Current Git branch and `HEAD` SHA.

Require `DOCTOR_STATUS=OK` and exit code `0`.

## Drive

Run the full verification suite (baseline offline `unittest` suite + 8 real-subprocess loopback CLI cases + 6 real-CLI input-validation/confirmation error cases) into an explicit evidence directory outside the repo:

```bash
EVIDENCE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/relaycheck-proof.XXXXXX")"
/bin/bash .agents/skills/verify/scripts/verify.sh --suite all --evidence-dir "$EVIDENCE_DIR"
```

Scoped invocations:

```bash
# Baseline offline unittest suite only (must preserve all existing assertions)
/bin/bash .agents/skills/verify/scripts/verify.sh --suite unit --evidence-dir "$EVIDENCE_DIR"

# Real-subprocess loopback CLI cases only (quick/check clean, D6 truncation, D7 cache write, redaction, closed port)
/bin/bash .agents/skills/verify/scripts/verify.sh --suite cli --evidence-dir "$EVIDENCE_DIR"

# Real-CLI flag validation and interactive confirmation decline paths only
/bin/bash .agents/skills/verify/scripts/verify.sh --suite errors --evidence-dir "$EVIDENCE_DIR"

# Single mapped case
/bin/bash .agents/skills/verify/scripts/verify.sh --suite cli --case cli_check_anthropic_truncation --evidence-dir "$EVIDENCE_DIR"
```

### Exit code contract

`verify.sh` does not rely on `set -e` for pass/fail propagation, so exit codes behave identically in non-interactive shells and inside `eval "<cmd>" && ...` wrappers:

- `0`: **verified** (`executed > 0` and `failed == 0`).
- `1`: **failed** (`failed > 0`, or doctor check failed).
- `2`: **unverified** (`executed == 0`, `--skip-all`, unmatched `--case`, or invalid arguments). Never emits a false green.

## Evidence

Proof artifacts are written to `--evidence-dir` (default: a dedicated temp directory printed in `SUMMARY`) and **survive cleanup**:

- `summary.json`: machine-readable status, exit code, bash version, `executed`/`passed`/`failed`/`skipped`, `unit_tests_ran`, and `failed_cases`.
- `doctor.txt`: doctor check output.
- `run.log`: line-by-line pass/fail/skip transcript.
- `unittest.txt`: full verbose output of `python3 -m unittest discover -s tests -t . -v`.
- `cli_cases/<case_id>/`: `meta.json` (command + exit code), `stdout.txt`, `stderr.txt`, and re-read `raw.json` and `verdict.md`.
- `error_cases/<case_id>/`: `stdout.txt` and `stderr.txt`.

Proof standards:
- Drive the real CLI entrypoint (`python3 -m relay_check`) as an OS subprocess, not internal helper setters.
- Re-read `raw.json` and `verdict.md` from disk to confirm side effects and secret redaction.
- Never weaken or delete baseline assertions in `tests/test_relay_check.py`.
- Report unverified surfaces explicitly (for example live external relay endpoints, `--threshold 200000` live field runs, and `pip install` when `setuptools` is unavailable offline).

## Cleanup

- `verify.sh` creates a per-run scratch directory via `mktemp -d` and removes **only** that scratch directory in its `EXIT` trap (`OWN_SCRATCH=1`).
- Each `FakeRelayServer` runs inside a Python `with` context manager and shuts down when its case finishes; cleanup never kills processes by name.
- `--evidence-dir` is never deleted by cleanup. After a run finishes, confirm `$EVIDENCE_DIR/summary.json` still exists on disk.

## Helpers

Both helpers are executable and use only macOS `/bin/bash` 3.2 + Python 3.8+ standard library:

- [`.agents/skills/verify/scripts/verify.sh`](scripts/verify.sh): orchestrates doctor, baseline `unittest`, loopback CLI probes, error-path checks, evidence capture, and scratch cleanup.
  ```bash
  /bin/bash .agents/skills/verify/scripts/verify.sh --help
  ```
- [`.agents/skills/verify/scripts/cli_probe.py`](scripts/cli_probe.py): runs one named loopback `FakeRelayServer` CLI case as a subprocess, validates `raw.json`/`verdict.md`/redaction, and copies artifacts into `--evidence-dir`.
  ```bash
  PYTHONDONTWRITEBYTECODE=1 python3 .agents/skills/verify/scripts/cli_probe.py \
    --repo-root "$PWD" --scratch-dir /tmp/rc-scratch --evidence-dir /tmp/rc-ev --case cli_quick_anthropic_clean
  ```

## Maintenance

When CLI flags, verdict rules, or probes change, update [`features/README.md`](features/README.md), the affected feature file, and `scripts/cli_probe.py` / `scripts/verify.sh` via `/maintain-verification-skill`, then re-run `verify.sh --suite all` before handing off.
