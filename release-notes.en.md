# RelayCheck v0.1.0 Release Notes

**RelayCheck v0.1.0** (`steadygateway-relay-check`) is the initial open-source release (Apache-2.0) of [SteadyGateway](https://steadygateway.com)'s local command-line diagnostic tool and coding-agent skill for auditing OpenAI- and Anthropic-compatible API endpoints.

Built entirely on the Python 3.8+ standard library (`dependencies = []`), RelayCheck runs locally in one command and checks protocol conformance, token-billing consistency, prompt-cache accounting, and long-context middle truncation without requiring an official baseline API key.

---

## Highlights in v0.1.0

- **One-command local execution (`quick` and `check` modes only)**:
  - Run zero-install from the RelayCheck checkout root (`python3 -m relay_check ...` or `uvx --from . sg-relay-check ...`), run from any working directory by setting `RELAYCHECK_DIR` to your absolute checkout path (`uvx --from "$RELAYCHECK_DIR" sg-relay-check ...` or `PYTHONPATH="$RELAYCHECK_DIR" python3 -m relay_check ...`), or install once with `python3 -m pip install "$RELAYCHECK_DIR"` (`steadygateway-relay-check` is not published to PyPI in v0.1.0).
  - `quick` mode (default `--budget-usd 1.0`): runs `D1`, `D3`, `D4` (6 observational samples), `D5` (3 seeded tasks), and `D7` (2 `E-item` uncached requests), while explicitly marking `D6` long-context truncation as `Not Tested`.
  - `check` mode (default `--budget-usd 5.0`): runs `D1`, `D3`, `D4` (10 observational samples), `D5` (5 seeded tasks), `D6` (`0.7×` density-calibrated control vs. `1.5× --threshold` whole-sentence truncation audit with self-calibrated full-volume billing check), and full `D7` (2 `E-item` + 2 repeated-prefix cache requests).
  - *Scope boundary*: Cryptographic replay (`D2`) and deep multi-sample substitution bounds (`D8` / future `deep` mode) are reserved for Phase 2 and are not included in v0.1.0.
- **Three wire protocols & reasoning-budget retry**: Supports `anthropic` (`/v1/messages`, default), `openai-chat` (`/v1/chat/completions`), and `openai-responses` (`/v1/responses`), with cross-protocol `stop_reason` extraction and automatic one-step `max_tokens` retry when thinking/reasoning models exhaust initial output budgets.
- **Evidence-only verdict tiers with hard self-proving allowlist**:
  - Emits three decisive overall evidence levels — `Confirmed Anomaly`, `Suspicious`, and `No Anomaly Observed` — plus an overall `Inconclusive` fallback when no decisive probe completes (for example, all probes fail transport/egress or `--budget-usd` stops execution before the first probe finishes), while also marking individual probes `Inconclusive` when a probe's condition is not met (such as `D6` actual `input_tokens <= --threshold` or unresolved thinking-budget exhaustion on that probe) so incomplete checks never produce false-green passes.
  - Restricts `Confirmed Anomaly` strictly to four self-proving checks: `D6` middle truncation + full-volume billing, `D7` unrequested `E-item` cache-creation billing, `D1` local recount/differential audit on short fixed prompts with matched OpenAI GPT/o-series models (`>50`-token excess; uses pre-cached local `tiktoken` `o200k_base` without network downloads when available, otherwise zero-dependency `heuristic_estimate`), and `D3` documented `max_output_tokens` / error-envelope violations.
  - Hard-caps relative-reference and partial checks (`D1` on Anthropic Claude against the tool's ~15-token minimal-prompt reference baseline or non-GPT/non-Claude differential checks, `D5` `<80%` procedural accuracy, `D6` partial recall or under-billed truncation, and `D3` `msg_bdrk_` ID prefix) at `Suspicious`, and isolates `D4` (compared against a fixed tool-defined 8-integer reference distribution) as `Informational` (excluded from verdict gating).
  - Reports concrete observations and confidence tiers only — never claims whether an upstream model is "real" or "fake", and never names, ranks, or blocklists third-party relays.
- **Estimated `--budget-usd` pre-check & post-response stop**: Pre-checks a local input estimate plus full `max_output_tokens` reservation before each request to block new requests once `--budget-usd` is reached, and reconciles reported `input_tokens` and `cache_creation_input_tokens` after each response (`budget_exceeded` stops remaining probes; the final executed request can overshoot `--budget-usd`). Prompts `Proceed? [y/N]: ` unless `-y` / `--yes` is set.
- **Local credential redaction & Coding-Agent Harness Skill**: Reads API keys locally by environment variable name (`--api-key-env`), blocks cross-origin HTTP redirects (`DisallowedEgressError`), scrubs secrets (`[REDACTED]` / `sk-[REDACTED]`) across stdout, stderr, `verdict.md`, `raw.json` (`schema_version: "relay-check.v1"`), and error traces, and includes `skills/relay-check/SKILL.md` for Claude Code, Codex, and Cursor (supporting cross-directory execution via `RELAYCHECK_DIR` and confirming mode/budget before `-y`).
- **Offline `33`-test suite (`unittest` & `fake_relay`)**: Combines unit tests and local `127.0.0.1` `fake_relay` loopback tests on Python 3.8+ (`PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -t . -v` from the repository root) with zero external network calls.

---

## Privacy, Proxies, and Provider Billing Notes

- **Local key retention, target requests, & proxies**: RelayCheck never sends your API key, prompts, `verdict.md`, or `raw.json` reports to SteadyGateway or any telemetry/analytics service. Running `quick` or `check` against a target endpoint is **not** an offline check: outbound HTTP probe requests send your authentication header (`x-api-key` or `Authorization: Bearer ...`) to your configured `--base-url` origin. Loopback targets bypass proxies, while **non-loopback requests follow standard system and environment proxy settings** (`HTTP(S)_PROXY`, `ALL_PROXY`, or OS proxy configuration). Prefer `https://`; plaintext `http://` transmits credentials unencrypted, where network hops or HTTP proxies can read them.
- **Provider charges & why `--budget-usd` is not an absolute cap**: Live probe requests invoke real model completions on your configured endpoint — including large `D6` payloads (tens of thousands of tokens) in `check` mode — and can incur normal token charges on your API provider account. Because unrequested cache-creation tokens and higher-than-estimated reported input tokens are recorded after a response arrives, **the final executed request can push RelayCheck's own estimated spend past `--budget-usd`** before subsequent probes are skipped; in addition, static official list-price estimates cannot guarantee your actual provider bill stays within `--budget-usd`.

---

## Pre-Release Validation & Known Boundaries

- **Long-context truncation (`D6`) test coverage**: CLI `--threshold` defaults to `200000` (local loopback `fake_relay` tests exercise `threshold=200000`, though offline mock tests verify local code paths only and do not equal live gateway validation). Pre-release live field testing validated `D6` end-to-end at `--threshold 60000` across both OpenAI-compatible GPT (`89,974` input tokens) and native Anthropic Claude (`87,349` input tokens) endpoints. Live `200,000`-token validation was **not** completed because the `1.5×` above-threshold payload (~1.6 MB request body) hit a request-body size limit (`Broken pipe`) on the test gateway proxy. This `60k` vs. `200k` gap is a live-test coverage boundary rather than a software cap in RelayCheck, and `200,000` is not claimed as live-verified.
- **Healthy-target false positives**: Pre-release runs across `7` healthy reference configurations (`openai-chat`, `openai-responses`, and `anthropic` across `quick` and `60k` `check`) recorded `0/7` run-level false positives (`No Anomaly Observed`). Because `7` runs represent a bounded, finite sample, this observation is not a zero-false-positive guarantee across all gateways, wrappers, or upstream model updates.
- **Point-in-time sampling**: Each `quick` or `check` run reflects only the backend pool node, model identifier, time window, and `--threshold` sampled during that run; load-balanced relays routing across mixed pools may behave differently across runs.

---

## Quickstart

```bash
export RELAY_API_KEY="your-api-key"

# 1. From the RelayCheck checkout root (cd /path/to/relaycheck)
cd /path/to/relaycheck
python3 -m relay_check quick \
  --base-url https://your-relay.example.com \
  --api-key-env RELAY_API_KEY \
  --protocol anthropic \
  --model claude-sonnet-4-5 \
  --budget-usd 1.0 \
  --out ./relay-check-out \
  -y

# 2. From any working directory via RELAYCHECK_DIR (git+https://github.com/zentastone/relaycheck becomes usable once public)
export RELAYCHECK_DIR="/path/to/relaycheck"
uvx --from "$RELAYCHECK_DIR" sg-relay-check quick \
  --base-url https://your-relay.example.com \
  --api-key-env RELAY_API_KEY \
  --protocol anthropic \
  --model claude-sonnet-4-5 \
  --budget-usd 1.0 \
  --out ./relay-check-out \
  -y
```

---

## License & Attribution

- Licensed under the [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0) (see `LICENSE` in the repository; `dependencies = []`, zero vendored third-party code).
- Conceptual attributions for prior open-source diagnostic work — [`CoreCodeAI/relay-bench`](https://github.com/CoreCodeAI/relay-bench) (MIT), [`wxmb01/Claude-Detection`](https://github.com/wxmb01/Claude-Detection) (MIT), and [`xqy2006/ModelTrace`](https://github.com/xqy2006/ModelTrace) (MIT — conceptual inspiration for `D4` single-token choice observation; `D4`'s reference weights are tool-defined) — are documented in `NOTICE` in the repository root (`https://github.com/zentastone/relaycheck/blob/main/NOTICE` once public).

---

Maintained by [SteadyGateway](https://steadygateway.com).

*Non-affiliation notice: SteadyGateway Relay Check (`RelayCheck`) is an independent open-source diagnostic tool (`https://steadygateway.com`) and is not affiliated with, endorsed by, or sponsored by OpenAI or Anthropic. OpenAI, ChatGPT, Codex, Anthropic, and Claude are trademarks of their respective owners.*
