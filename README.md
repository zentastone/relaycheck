# RelayCheck (`steadygateway-relay-check`)

English | [简体中文](README.zh-CN.md)

**RelayCheck** is a free, Apache-2.0 open-source command-line tool and coding-agent skill by [SteadyGateway](https://steadygateway.com) for running local protocol- and billing-level diagnostics against OpenAI- and Anthropic-compatible API endpoints.

With one local command and zero external Python dependencies (`Python >= 3.8` standard library only), RelayCheck audits your configured endpoint across four concrete failure modes — silent middle-context truncation, unrequested prompt-cache write billing, GPT input-token inflation, and reverse-proxy parameter/error-envelope mismatches — without requiring an official baseline API key for side-by-side comparison.

## Design Boundaries at a Glance

- **One-command local execution**: Runs directly on your machine using only the Python 3.8+ standard library (`dependencies = []`) — from the repository root (`python3 -m relay_check` or `uvx --from .`), or from any working directory via `RELAYCHECK_DIR` (`uvx --from "$RELAYCHECK_DIR"`) or a one-time `pip install`.
- **Two modes in v0.1.0 (`quick` and `check`)**: First release ships fast triage (`quick`, default `$1.00` estimated stop threshold) and full self-proving audit (`check`, default `$5.00` estimated stop threshold). Deeper multi-sample statistical bounds (`D8`) and cryptographic replay (`D2`) are reserved for a future release and are not exposed as CLI modes in v0.1.0.
- **Evidence and confidence caps only**: Reports reproducible protocol and token-accounting observations mapped to explicit verdict tiers (`Confirmed Anomaly`, `Suspicious`, `No Anomaly Observed`, plus `Inconclusive` when no decisive probe completes). RelayCheck never declares whether an upstream model is "real" or "fake", and never names, ranks, or blocklists third-party relay services.
- **Local key handling, live target requests**: Reads your API key locally from the environment variable named by `--api-key-env`, masks secrets (`[REDACTED]`) in terminal summaries and local output files, and makes zero outbound calls to SteadyGateway or any telemetry host. Running `quick` or `check` against a target endpoint is **not** an offline check: RelayCheck sends live HTTP requests carrying your authentication header to the `--base-url` origin you specify (honoring standard system/environment proxies on non-loopback targets), and those model calls may incur normal token charges from your API provider.

---

## Quickstart (One Command)

Set your API key in a local environment variable (the CLI provides no flag for passing raw keys on the command line):

```bash
export RELAY_API_KEY="your-api-key"
```

### Option A: Run from the Local Checkout Root (Zero Install)

`steadygateway-relay-check` is not published to PyPI in v0.1.0. When your current working directory (`cwd`) is the RelayCheck checkout root (`cd /path/to/relaycheck`), run in one command with Python 3.8+ standard library or `uvx`:

```bash
cd /path/to/relaycheck

# 1. Fast triage via Python 3.8+ stdlib (quick mode — default $1.00 stop threshold, skips D6 probe)
python3 -m relay_check quick \
  --base-url https://your-relay.example.com \
  --api-key-env RELAY_API_KEY \
  --protocol anthropic \
  --model claude-sonnet-4-5 \
  --budget-usd 1.0 \
  --out ./relay-check-out \
  -y

# 2. Full v0.1.0 audit via uvx from checkout root (check mode — adds D6 truncation control & full D7 cache audit)
uvx --from . sg-relay-check check \
  --base-url https://your-relay.example.com \
  --api-key-env RELAY_API_KEY \
  --protocol openai-responses \
  --model gpt-5.4 \
  --threshold 60000 \
  --budget-usd 5.0 \
  --out ./relay-check-out \
  -y
```

### Option B: Run from Any Project Directory (`RELAYCHECK_DIR` or One-Time Install)

When running outside the RelayCheck checkout (such as inside your own application repo), point `RELAYCHECK_DIR` to your absolute RelayCheck checkout path or install once:

```bash
export RELAYCHECK_DIR="/path/to/relaycheck"

# Zero-install from any working directory via uvx (or PYTHONPATH="$RELAYCHECK_DIR" python3 -m relay_check ...)
uvx --from "$RELAYCHECK_DIR" sg-relay-check quick \
  --base-url https://your-relay.example.com \
  --api-key-env RELAY_API_KEY \
  --protocol anthropic \
  --model claude-sonnet-4-5 \
  --budget-usd 1.0 \
  --out ./relay-check-out \
  -y

# Or install once into your active Python >= 3.8 environment and invoke sg-relay-check anywhere
python3 -m pip install "$RELAYCHECK_DIR"
sg-relay-check --version

# Direct remote execution from GitHub via uvx (usable once https://github.com/zentastone/relaycheck is public)
uvx --from git+https://github.com/zentastone/relaycheck sg-relay-check quick \
  --base-url https://your-relay.example.com \
  --api-key-env RELAY_API_KEY \
  --protocol openai-chat \
  --model gpt-5.4 \
  --budget-usd 1.0 \
  --out ./relay-check-out \
  -y
```

> Without `-y` / `--yes`, the CLI prints the estimated budget stop threshold and prompts `Proceed? [y/N]: ` before sending any network request.

---

## Coding-Agent Harness Skill (`Claude Code` / `Codex` / `Cursor`)

RelayCheck includes a coding-agent skill at [`skills/relay-check/SKILL.md`](skills/relay-check/SKILL.md) (`name: relay-check`) so terminal-capable coding agents can diagnose a configured relay without pasting raw credentials into chat context:

1. Reference [`skills/relay-check/SKILL.md`](skills/relay-check/SKILL.md) directly in your agent prompt, or copy/symlink `skills/relay-check/` into the custom skills location documented by your coding agent (Claude Code, Codex, or Cursor).
2. Because coding agents usually run inside your own project directory (`cwd`), `uvx --from .` or bare `python3 -m relay_check` will fail outside the RelayCheck checkout. Set `RELAYCHECK_DIR` to your absolute RelayCheck checkout path and run `uvx --from "$RELAYCHECK_DIR" sg-relay-check ...` (or `PYTHONPATH="$RELAYCHECK_DIR" python3 -m relay_check ...`), or invoke `sg-relay-check ...` directly after a verified one-time install (`python3 -m pip install "$RELAYCHECK_DIR"` / `uv tool install "$RELAYCHECK_DIR"`).
3. Pass environment variable *names* (`ANTHROPIC_API_KEY` or `OPENAI_API_KEY`) and your configured base URL (`$ANTHROPIC_BASE_URL` or `$OPENAI_BASE_URL`). Before passing `-y`, the agent should confirm the diagnostic mode (`quick` vs. `check`) and `--budget-usd` threshold with you (unless you already authorized that mode and budget scope in the session).

---

## Modes, Protocols, and CLI Options

### Modes in v0.1.0

| Mode | Probes Executed | Default `--budget-usd` | Scope Notes |
|---|---|---:|---|
| `quick` | `D1`, `D3`, `D4` (6 samples, `Informational`), `D5` (3 tasks), `D7` (2 `E-item` uncached requests) | `$1.00` | Fast triage skipping the long-context probe; explicitly records `D6` (`>threshold` truncation) as `Not Tested`. |
| `check` | `D1`, `D3`, `D4` (10 samples, `Informational`), `D5` (5 tasks), `D6` (`0.7×` control-calibrated vs `1.5× --threshold`), `D7` (2 `E-item` + 2 repeated-prefix requests) | `$5.00` | Full v0.1.0 self-proving protocol and long-context audit. |

*Roadmap boundary*: Cryptographic signature replay (`D2`) and deep multi-sample substitution bounds (`D8` / future `deep` mode) are reserved for Phase 2 and are not implemented in v0.1.0.

### Supported Wire Protocols (`--protocol`)

| `--protocol` | Request Path Appended to `--base-url` | Outbound Auth Header | Default `--model` |
|---|---|---|---|
| `anthropic` *(default)* | `/v1/messages` (or `/messages` if `--base-url` ends in `/v1`) | `x-api-key: <key>` + `anthropic-version: 2023-06-01` | `claude-sonnet-4-5` |
| `openai-chat` | `/v1/chat/completions` (or `/chat/completions`) | `Authorization: Bearer <key>` | `gpt-5.4` |
| `openai-responses` | `/v1/responses` (or `/responses`) | `Authorization: Bearer <key>` | `gpt-5.4` |

### CLI Flags (`quick` and `check`)

| Flag | Default | Description |
|---|---|---|
| `--base-url` | *(required)* | Target API base URL (`https://` recommended; `http://` sends auth headers in cleartext; embedded URL credentials/query strings are stripped from saved reports). |
| `--api-key-env` | `RELAY_API_KEY` | Name of the local environment variable holding your API key. |
| `--protocol` | `anthropic` | Wire protocol: `anthropic`, `openai-chat`, or `openai-responses`. |
| `--model` | Protocol-dependent | Model identifier sent in probe requests (`claude-sonnet-4-5` or `gpt-5.4` if omitted). |
| `--budget-usd` | `1.0` (`quick`) / `5.0` (`check`) | Estimated USD stop threshold (`> 0`, static official list-price table): pre-check blocks new requests, and post-response accounting stops remaining probes if the latest request reaches or overshoots it (not an absolute cap). |
| `--threshold` | `200000` | Target token threshold (`>= 100`) for `D6` long-context truncation control (`check` mode). |
| `--out` | `./relay-check-out` | Local output directory for redacted `verdict.md` and `raw.json` (`schema_version: "relay-check.v1"`). |
| `-y`, `--yes` | `false` | Skip interactive `Proceed? [y/N]: ` pre-flight confirmation prompt. |
| `--seed` | Current UTC `YYYYMMDD` | Deterministic integer seed for `D5` tasks and `D6` document anchors. |
| `--timeout` | `30.0` | Per-request HTTP timeout in seconds (`> 0`). |

---

## Probes, Evidence Guardrails, and Verdicts

RelayCheck separates **self-proving protocol/accounting invariants** from **relative-reference checks** by a hard code allowlist so noisy or model-dependent heuristics cannot escalate to `Confirmed Anomaly`.

### Probe & Evidence Matrix

| Probe | What It Audits | Evidence Class | Maximum Verdict Impact |
|---|---|---|---|
| **D6** | **Long-context middle truncation** (`check` mode): measures token density on a `0.7× --threshold` whole-sentence control payload, sends a `1.5× --threshold` payload, verifies self-calibrated full-volume `input_tokens` billing, and checks middle-anchor recall plus seam markers. Marks the `D6` probe `Inconclusive` if actual `input_tokens <= --threshold`; marks `Suspicious` on partial recall or under-billed truncation. | Self-proving (strong) | `Confirmed Anomaly` |
| **D7** | **Unrequested cache-write billing**: sends `>= 2` consecutive requests without `cache_control` (`E-item`) and flags `Confirmed Anomaly` if `cache_creation_input_tokens > 0` is billed anyway; `check` mode adds 2 repeated-prefix requests to audit cache read consistency. | Self-proving (strong) | `Confirmed Anomaly` |
| **D1 (OpenAI GPT/o-series)** | **Local offline token recount & differential bounds**: sends short fixed prompts on `openai-chat` / `openai-responses` with matched OpenAI GPT/o-series model names (`gpt-4o*`, `gpt-4.1*`, `gpt-5*`, `gpt-6*`, `o1*`, `o3*`, `o4*`) and compares reported prompt usage plus two-step differential growth against local recount (`>50`-token excess threshold, well above short-prompt estimation variance; uses pre-cached local `tiktoken` `o200k_base` without network downloads when available, otherwise zero-dependency `heuristic_estimate`). | Self-proving (strong) | `Confirmed Anomaly` |
| **D3** | **Parameter & error-envelope contract**: checks documented `max_output_tokens` and error-envelope behavior (HTTP 400/422) for reverse-proxy wrapper mismatches; flags `msg_bdrk_` ID prefixes at `Suspicious`. | Self-proving (strong) | `Confirmed Anomaly` |
| **D1 (Anthropic / Non-GPT)** | **Minimal-prompt baseline & differential audit**: checks Anthropic Claude minimal-prompt usage against the tool's ~15-token minimal-prompt reference baseline plus differential bounds; disables absolute offset checks for non-GPT models on OpenAI protocols and non-Claude models on Anthropic protocols, auditing differential growth only. | Relative reference | Hard-capped at `Suspicious` |
| **D5** | **Procedural task accuracy**: generates seeded arithmetic and logic tasks on the fly (3 in `quick`, 5 in `check`), extracts `stop_reason`, auto-retries once with expanded `max_tokens` when reasoning/thinking budgets exhaust initial output limits, and flags `<80%` accuracy (or marks the sample/probe `Inconclusive` if output budget remains exhausted). | Relative reference | Hard-capped at `Suspicious` |
| **D4** | **Single-token / integer distribution observation**: records 6 (`quick`) or 10 (`check`) samples against a fixed tool-defined 8-integer reference distribution for human inspection in `verdict.md` and `raw.json`. Excluded from verdict gating so deterministic or temperature-clamped gateways do not cause false positives. | Observational only | `Informational` (excluded from verdict gating) |

### Report Verdict Levels

Reports emit **three decisive evidence levels** (`VerdictLevel`), plus an **`Inconclusive` overall fallback** when no decisive probe completes:

| Overall Verdict | When Emitted | Boundary of Interpretation |
|---|---|---|
| `Confirmed Anomaly` | At least one allowlisted self-proving check (`D6`, `D7`, `D1` on matched OpenAI GPT/o-series, or `D3`) observed a reproducible protocol or billing violation. | Proves the observed protocol/billing discrepancy; does not identify upstream model provenance or distinguish operator misconfiguration from deliberate modification. |
| `Suspicious` | Zero self-proving violations, while at least one relative-reference or partial check (`D1` Claude minimal-baseline or differential check, `D5` `<80%`, `D6` partial recall/under-billed truncation, or `D3` `msg_bdrk_` prefix) triggered a warning. | Warrants inspecting `verdict.md` and `raw.json`; does not confirm model substitution or billing inflation on its own. |
| `No Anomaly Observed` | At least one decisive probe completed cleanly and zero probes flagged `Suspicious` or `Confirmed Anomaly`. | Reflects only the tested endpoint, model string, time window, and `--threshold`; does not imply official endorsement or permanent health across load-balanced pools. |
| `Inconclusive` *(overall fallback)* | No decisive probe completed — e.g., all probes failed network transport/egress, `--budget-usd` stopped execution before the first probe finished, or every completed probe returned only `Inconclusive` / `Informational`. | Prevents failed or pre-probe budget-stopped runs from producing a false-green `No Anomaly Observed`. |

*Probe-level statuses*: In `verdict.md` and `raw.json`, an individual probe may also report `Inconclusive` (such as `D6` actual `input_tokens <= --threshold` or unresolved thinking/reasoning token exhaustion on that probe, without forcing the overall verdict to `Inconclusive` if other decisive probes completed), `Informational` (`D4` only), or `Not Tested` (skipped probes).

### CLI Exit Codes

- `0`: Audit completed (or stopped via `--budget-usd`) and wrote `verdict.md` and `raw.json`.
- `1`: All probes failed due to transport/egress errors (`Overall Verdict: Inconclusive`), interactive prompt was declined, or an unexpected runtime error occurred.
- `2`: Invalid CLI arguments, invalid `--base-url`, or unset/empty environment variable named by `--api-key-env`.

---

## Privacy, Key Handling, Proxies, and Provider Costs

- **What "API key stays on your machine" means**: RelayCheck reads your secret only from the local environment variable named by `--api-key-env` in local process memory, provides no CLI flag for raw keys, never writes raw keys to disk, and masks credentials (`[REDACTED]` / `sk-[REDACTED]`) across stdout, stderr, `verdict.md`, `raw.json`, and error traces.
- **Zero SteadyGateway telemetry or report uploads**: RelayCheck makes zero network connections to SteadyGateway or any analytics/telemetry service. `verdict.md` and `raw.json` stay in your local `--out` directory unless you choose to share them. Optional `tiktoken` support checks only pre-existing local cache directories (`TIKTOKEN_CACHE_DIR`, `DATA_GYM_CACHE_DIR`, or `<tempdir>/data-gym-cache`) and never downloads BPE files over the network.
- **Target endpoint authentication & proxy behavior (not an offline check)**: Auditing a live endpoint sends real HTTP requests with your authentication header (`x-api-key` or `Authorization: Bearer ...`) addressed strictly to your `--base-url` origin and blocks cross-origin HTTP redirects (`DisallowedEgressError`). Loopback targets (`127.0.0.1`, `localhost`, `::1`) bypass proxy settings, whereas **non-loopback requests follow standard system and environment proxy settings** (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, or OS proxy configuration) — origin pinning applies to the HTTP target URL and does not bypass a configured proxy. Use `https://` endpoints whenever possible; pointing `--base-url` at a plaintext `http://` URL transmits credentials unencrypted, where network hops or HTTP proxies can inspect them.
- **Provider billing & `--budget-usd` stop behavior (not an absolute spend cap)**: Diagnostic probes execute real model completions on your configured endpoint — including large `D6` payloads (tens of thousands of tokens) in `check` mode — and can incur standard token charges on your API provider account. Before each request, RelayCheck checks a local input estimate plus full `max_output_tokens` reservation against `--budget-usd` to block new requests once reached; after each response, it reconciles reported `input_tokens` and `cache_creation_input_tokens`. If unrequested cache writes or higher-than-estimated reported input tokens push cumulative estimated spend past `--budget-usd` on that response, **the final executed request can overshoot `--budget-usd` even in RelayCheck's own estimate** before `budget_exceeded` stops remaining probes. In addition, because estimates rely on a static official list-price table, `--budget-usd` does not guarantee your actual provider invoice will stay below that amount.

---

## Pre-Release Validation & Known Boundaries

1. **Long-context truncation (`D6`): `60,000` tokens live-validated; `200,000` tokens blocked by test proxy body cap**
   - Default `--threshold` in the CLI is `200000` tokens. While `threshold=200000` is exercised in local loopback `fake_relay` tests, offline mock tests verify local CLI logic only and do not equal live gateway validation.
   - In pre-release live field testing, `D6` (`check` mode) was validated end-to-end at `--threshold 60000` across both OpenAI-compatible GPT (`89,974` reported input tokens) and native Anthropic Claude (`87,349` reported input tokens) paths, confirming `0.7×` density calibration, full-volume billing reconciliation, and middle-anchor recall.
   - Live testing at `--threshold 200000` was **not** completed because the `1.5×` above-threshold payload (~1.6 MB HTTP request body) triggered an HTTP request-body size limit (`Broken pipe`) on the test gateway proxy.
   - **Boundary takeaway**: This `60k` vs. `200k` gap is a **pre-release live-test coverage boundary** caused by the test proxy's body cap — RelayCheck itself does not limit `--threshold` to `60,000`, and `200,000` is not claimed as live-verified in v0.1.0.
2. **Healthy-target false positives: `0/7` observed on a finite sample (no zero-false-positive guarantee)**
   - Across `7` pre-release live runs on healthy reference targets spanning `openai-chat`, `openai-responses`, and `anthropic` (`quick` and `60k` `check` modes), RelayCheck observed `0/7` run-level false positives (`No Anomaly Observed` on all `7` runs).
   - Because `7` runs across a bounded set of endpoints and models is a small, finite sample, **this does not guarantee zero false positives**. Custom gateway wrappers, non-standard tokenizers, rate-limit bursts, or upstream model changes can still yield `Suspicious` or `Inconclusive` results that require reviewing `raw.json`.

---

## Local Self-Test Suite (`unittest` & `fake_relay`)

The `33`-test suite (run from the repository root on Python 3.8+) combines unit tests with in-process loopback HTTP tests (`fake_relay` on `127.0.0.1`, bypassing `HTTP(S)_PROXY`), making zero external network calls and zero paid API requests (verifying local tool behavior only, not live relay endpoints):

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -t . -v
```

---

## License & Attribution

- **License**: Free and open source under the [Apache License 2.0](LICENSE).
- **Third-Party Attribution (`NOTICE`)**: RelayCheck contains zero vendored third-party code (`dependencies = []`). Conceptual attribution for prior open-source diagnostic ideas is documented in [`NOTICE`](NOTICE), covering [`CoreCodeAI/relay-bench`](https://github.com/CoreCodeAI/relay-bench) (MIT — zero-dependency stdlib truncation, cache, and token probe concepts), [`wxmb01/Claude-Detection`](https://github.com/wxmb01/Claude-Detection) (MIT — coding-agent Harness Skill workflow and local mock-relay testing concepts), and [`xqy2006/ModelTrace`](https://github.com/xqy2006/ModelTrace) (MIT — conceptual inspiration for single-token behavioral choice observation in `D4`; `D4`'s fixed 8-integer reference distribution is defined by RelayCheck).

---

Built and maintained by [SteadyGateway](https://steadygateway.com).

*Non-affiliation notice: SteadyGateway Relay Check (`RelayCheck`) is an independent open-source diagnostic tool (`https://steadygateway.com`) and is not affiliated with, endorsed by, or sponsored by OpenAI or Anthropic. OpenAI, ChatGPT, Codex, Anthropic, and Claude are trademarks of their respective owners.*
