# Redaction and artifacts

RelayCheck reads the API key only from the environment variable named by `--api-key-env` and masks the raw value across stdout, stderr, `raw.json`, and `verdict.md`, even when an upstream error echoes the credential.

## Sub-features

- `redact-normal-runs` confirms the synthetic token never appears in stdout, stderr, `raw.json`, or `verdict.md` during clean or anomaly runs.
- `redact-echoed-error` confirms the synthetic token is scrubbed even when the loopback stub (`echo_secret_in_error`) echoes the credential in an HTTP error payload.

## How to get to it (user POV)

- Export a token in an env var, run `python3 -m relay_check quick --api-key-env <VAR> --out <dir> -y`, and inspect terminal output plus `<dir>/raw.json` and `<dir>/verdict.md`.

## Driving it with verify.sh

Preconditions:

- `/bin/bash .agents/skills/verify/scripts/verify.sh --doctor` exits `0` with `DOCTOR_STATUS=OK`.
- `EVIDENCE_DIR` points to a writable directory outside the repository.

- **Error-echo redaction.** Run `/bin/bash .agents/skills/verify/scripts/verify.sh --suite cli --case cli_quick_redaction_on_error --evidence-dir "$EVIDENCE_DIR"`. Exit code `0`, `raw.json` and `verdict.md` exist, and `relaycheck-verify-synthetic-token-001` does not appear in `stdout.txt`, `stderr.txt`, `raw.json`, or `verdict.md`.
- **Proof.** Inspect `$EVIDENCE_DIR/cli_cases/cli_quick_redaction_on_error/` files and confirm zero matches for the synthetic token.

## Gotchas

- Never use a real API key or secret-looking string (such as `sk-...`) in verification fixtures; the repository CI runs `gitleaks` over all git history and working-tree files.
- Always check all four surfaces (`stdout`, `stderr`, `raw.json`, `verdict.md`); redacting only stdout leaves disk artifacts exposed.
