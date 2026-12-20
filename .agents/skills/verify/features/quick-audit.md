# Quick audit

`quick` runs fast protocol diagnostics (`D1`, `D3`, `D4` informational, `D5` dynamic tasks, `D7` E-item uncached requests) against a target relay URL, explicitly skips `D6`, and writes redacted `raw.json` and `verdict.md` reports.

## Sub-features

- `quick-anthropic-clean` runs `quick` over `anthropic` against a clean loopback stub and records `No Anomaly Observed`.
- `quick-openai-chat-clean` runs `quick` over `openai-chat` and records `No Anomaly Observed`.
- `quick-openai-responses-clean` runs `quick` over `openai-responses` and records `No Anomaly Observed`.
- `quick-d7-cache-write` detects unrequested cache-write billing (`D7`) and escalates the overall verdict to `Confirmed Anomaly`.

## How to get to it (user POV)

- Run `python3 -m relay_check quick --base-url <url> --api-key-env <ENV_VAR> --protocol <proto> --out <dir> -y`.
- Run `sg-relay-check quick ...` or `steadygateway-relay-check quick ...` when the package is installed in a Python environment.

## Driving it with verify.sh

Preconditions:

- `/bin/bash .agents/skills/verify/scripts/verify.sh --doctor` exits `0` with `DOCTOR_STATUS=OK`.
- `EVIDENCE_DIR` points to a writable directory outside the repository.

- **Anthropic clean triage.** Run `/bin/bash .agents/skills/verify/scripts/verify.sh --suite cli --case cli_quick_anthropic_clean --evidence-dir "$EVIDENCE_DIR"`. Exit code `0`, `raw.json` has `verdict == "No Anomaly Observed"`, and `D6` is listed in `not_tested`.
- **OpenAI Chat clean triage.** Run `/bin/bash .agents/skills/verify/scripts/verify.sh --suite cli --case cli_quick_openai_chat_clean --evidence-dir "$EVIDENCE_DIR"`. Exit code `0` and `raw.json` has `verdict == "No Anomaly Observed"`.
- **OpenAI Responses clean triage.** Run `/bin/bash .agents/skills/verify/scripts/verify.sh --suite cli --case cli_quick_openai_responses_clean --evidence-dir "$EVIDENCE_DIR"`. Exit code `0` and `raw.json` has `verdict == "No Anomaly Observed"`.
- **D7 unrequested cache write.** Run `/bin/bash .agents/skills/verify/scripts/verify.sh --suite cli --case cli_quick_anthropic_cache_write --evidence-dir "$EVIDENCE_DIR"`. Exit code `0`, `raw.json` has `verdict == "Confirmed Anomaly"`, and the `D7` probe status is `Confirmed Anomaly`.
- **Proof.** Re-read `$EVIDENCE_DIR/summary.json` and `$EVIDENCE_DIR/cli_cases/<case>/raw.json` and `verdict.md` after the run finishes and cleanup completes.

## Gotchas

- `raw.json` stores completed probe results under the `probes` key (not `findings`).
- `quick` mode must always record `D6` under `not_tested`; if `D6` disappears from `not_tested`, the mode contract has drifted.
- Never point `--base-url` at an external host during verification; `verify.sh` binds `FakeRelayServer` strictly to `127.0.0.1:0`.
