# RelayCheck verification map

This directory is the maintained source for verifying user-facing behavior of `steadygateway-relay-check` (`sg-relay-check` / `python3 -m relay_check`). Read this index before driving the CLI, then use the matching feature file as the recipe.

## Baseline preconditions

- Run from the repository root with Python `>= 3.8` (standard library only; zero external dependencies).
- Keep all verification traffic strictly local on `127.0.0.1:0` using `relay_check.fake_relay.FakeRelayServer` and synthetic placeholder tokens (`VERIFY_FAKE_RELAY_TOKEN="relaycheck-verify-synthetic-token-001"`). Never contact remote relays or use real credentials.
- Pass `PYTHONDONTWRITEBYTECODE=1` so verification never dirties the repository tree.
- Run `/bin/bash .agents/skills/verify/scripts/verify.sh --doctor` and require `DOCTOR_STATUS=OK`.
- Preserve the full offline baseline test suite (`python3 -m unittest discover -s tests -t . -v`); never delete or weaken baseline assertions.

## Driving conventions

- Run full or scoped verification through `/bin/bash .agents/skills/verify/scripts/verify.sh`.
- Always pass an explicit `--evidence-dir` outside the repository (for example under `/tmp`) when keeping artifacts for review.
- Use a fixed `--seed 20260401` and isolated per-case output directories so runs are reproducible and concurrent runs do not share state.
- Never remove `--evidence-dir` during cleanup; cleanup removes only the run's own scratch directory.

## Proof and skip reporting

- Every CLI proof captures the command, exit code, `stdout.txt`, `stderr.txt`, and re-read `raw.json` / `verdict.md` where produced.
- Verification exits `0` only when `executed > 0` and `failed == 0`, `1` when any check fails, and `2` (`unverified`) when `executed == 0` or all cases are skipped.
- Report any skipped or unavailable path (such as live external relays or PyPI packaging without local `setuptools`) explicitly as unverified rather than claiming coverage via another path.

## Feature entry contract

Each feature file starts with an H1 title and one paragraph describing the user-visible behavior, followed by four H2 sections in order:

1. `Sub-features`
2. `How to get to it (user POV)`
3. `Driving it with verify.sh`
4. `Gotchas`

## Features

- [Quick audit](./quick-audit.md) covers `quick` mode across `anthropic`, `openai-chat`, and `openai-responses` protocols, plus `D7` unrequested cache-write detection.
- [Full check audit](./check-audit.md) covers `check` mode with `D6` long-context middle-truncation control and clean vs. truncated verdicts.
- [CLI validation and confirmation](./cli-validation-and-confirmation.md) covers flag validation, missing API-key env vars, interactive confirmation decline, and closed-port transport failure.
- [Redaction and artifacts](./redaction-and-artifacts.md) covers automatic secret masking across terminal output and disk reports (`raw.json`, `verdict.md`).
