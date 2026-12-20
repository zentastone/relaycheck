# CLI validation and confirmation

The CLI validates required arguments, environment variables, numeric bounds, and interactive pre-flight confirmation before sending any HTTP requests, and exits non-zero with `Inconclusive` when all probes fail with transport errors.

## Sub-features

- `err-missing-base-url` rejects `quick` without `--base-url` with exit code `2`.
- `err-unset-api-key-env` rejects an unset `--api-key-env` variable with exit code `2`.
- `err-invalid-bounds` rejects `--threshold < 100`, `--budget-usd <= 0`, and `--timeout <= 0` with exit code `2`.
- `err-decline-confirmation` aborts with exit code `1` and writes no output directory when `n` is entered at `Proceed? [y/N]: `.
- `closed-port-inconclusive` exits `1` and writes `raw.json` with `verdict == "Inconclusive"` when the loopback port refuses connections.

## How to get to it (user POV)

- Invoke `python3 -m relay_check quick ...` with missing/invalid flags or without `-y` in a terminal.

## Driving it with verify.sh

Preconditions:

- `/bin/bash .agents/skills/verify/scripts/verify.sh --doctor` exits `0` with `DOCTOR_STATUS=OK`.
- `EVIDENCE_DIR` points to a writable directory outside the repository.

- **Flag and confirmation validation.** Run `/bin/bash .agents/skills/verify/scripts/verify.sh --suite errors --evidence-dir "$EVIDENCE_DIR"`. All 6 error cases execute and pass (`err_missing_base_url`, `err_unset_api_key_env`, `err_invalid_threshold`, `err_invalid_budget`, `err_invalid_timeout`, `err_decline_confirmation`).
- **Closed-port transport failure.** Run `/bin/bash .agents/skills/verify/scripts/verify.sh --suite cli --case cli_quick_closed_port_inconclusive --evidence-dir "$EVIDENCE_DIR"`. Exit code `0` for the verifier; the underlying CLI exits `1` and writes `raw.json` with `verdict == "Inconclusive"`.
- **Proof.** Inspect `$EVIDENCE_DIR/error_cases/*/stderr.txt` and `$EVIDENCE_DIR/cli_cases/cli_quick_closed_port_inconclusive/raw.json`.

## Gotchas

- `err_decline_confirmation` must not create the `--out` directory; creating it indicates requests or report writes ran before confirmation.
- Exit code `2` is reserved for CLI/config errors (and for `verify.sh` `unverified`), while exit code `1` indicates declined confirmation or all-probe transport failure.
