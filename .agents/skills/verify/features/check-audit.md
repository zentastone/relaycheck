# Full check audit

`check` runs the full v0.1.0 self-proving audit, adding `D6` long-context middle-truncation control (`0.7x` calibration vs. `1.5x` `--threshold`) and full `D7` continuity checks, and writes `raw.json` and `verdict.md`.

## Sub-features

- `check-openai-responses-clean` executes `D6` against a clean loopback stub and records `No Anomaly Observed`.
- `check-anthropic-truncation` detects middle-context truncation above `--threshold` (`D6`) and escalates overall verdict to `Confirmed Anomaly`.

## How to get to it (user POV)

- Run `python3 -m relay_check check --base-url <url> --api-key-env <ENV_VAR> --protocol <proto> --threshold <tokens> --out <dir> -y`.
- Run `sg-relay-check check ...` or `steadygateway-relay-check check ...` when installed.

## Driving it with verify.sh

Preconditions:

- `/bin/bash .agents/skills/verify/scripts/verify.sh --doctor` exits `0` with `DOCTOR_STATUS=OK`.
- `EVIDENCE_DIR` points to a writable directory outside the repository.

- **Clean full audit.** Run `/bin/bash .agents/skills/verify/scripts/verify.sh --suite cli --case cli_check_openai_responses_clean --evidence-dir "$EVIDENCE_DIR"`. Exit code `0`, `raw.json` has `verdict == "No Anomaly Observed"`, and `D6` appears in `probes`.
- **Long-context truncation detection.** Run `/bin/bash .agents/skills/verify/scripts/verify.sh --suite cli --case cli_check_anthropic_truncation --evidence-dir "$EVIDENCE_DIR"`. Exit code `0`, `raw.json` has `verdict == "Confirmed Anomaly"`, and `D6` has status `Confirmed Anomaly`.
- **Proof.** Re-read `$EVIDENCE_DIR/summary.json` and `$EVIDENCE_DIR/cli_cases/<case>/raw.json` and `verdict.md`.

## Gotchas

- Local verification uses `--threshold 1500` matching `FakeRelayServer(truncation_threshold=1500)` so tests stay fast and deterministic; default `--threshold 200000` against live external relays is outside offline verification scope.
- `check` mode still records `D2` and `D8` in `not_tested` because both are deferred to Phase 2 in v0.1.0.
