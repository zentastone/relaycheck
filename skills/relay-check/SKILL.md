---
name: relay-check
description: Run local self-proving protocol diagnostics (`quick` or `check`) against an OpenAI- or Anthropic-compatible API relay to detect long-context middle truncation, unrequested cache billing, GPT token inflation, and reverse-proxy parameter wrapper leaks. Zero official baseline dependency, local env key handling (sent only to the user-selected endpoint), and zero default telemetry upload.
---

# SteadyGateway Relay Check — Harness Skill

Use this skill inside **Claude Code**, **Codex**, **Cursor**, or any terminal-capable coding agent when a developer wants to audit their configured LLM API relay locally.

## Self-Proving, Privacy & Cost Rules (Mandatory)

1. **No official baseline dependency (self-proving)**:
   > 本工具不依赖官方基线，以下几项为相对参考或仅作观测：D1（Claude 极简请求参考基线与非 GPT 差分审计）、D5（动态题绝对正确率）；D4（工具固定参考分布）仅作 Informational 观测，不参与 Verdict 判定。
   Only self-proving checks — `D6` (long-context middle truncation + self-calibrated usage reconciliation), `D7` (E-item unrequested cache write billing), `D1` on OpenAI protocols with OpenAI GPT/o-series models (local offline tokenizer `prompt_tokens` recount & differential audit on short fixed prompts), and `D3` (documented parameter/error rules) — may emit `Confirmed Anomaly`. Relative-reference and partial items (`D1` on Anthropic Claude against the tool's ~15-token minimal-prompt baseline or non-GPT/non-Claude differential checks, `D5` `<80%` dynamic task accuracy, `D6` partial recall or under-billed truncation, and `D3` `msg_bdrk_` prefix) are hard-capped at `Suspicious`. `D4` (compared against a fixed tool-defined 8-integer distribution) is strictly `Informational` and excluded from verdict gating.
2. **Local key handling, target-only addressing, & proxy behavior**: Pass the environment variable *name* via `--api-key-env` (never paste raw keys into CLI flags, commit history, or chat logs). The API key stays in local process memory, is never written to disk, and is addressed only in authentication headers (`x-api-key` or `Authorization: Bearer ...`) to the exact `--base-url` origin chosen by the user (cross-origin HTTP redirects are blocked). Non-loopback requests follow standard system and environment proxy settings (`HTTP(S)_PROXY`, `ALL_PROXY`, or OS proxy configuration); prefer `https://`, as plaintext `http://` transmits credentials unencrypted where network hops or HTTP proxies can read them.
3. **Zero default upload & zero telemetry**: Sends **zero** telemetry, analytics, or reports to SteadyGateway or any third-party host. `verdict.md` and `raw.json` stay in the local `--out` directory unless the user chooses to share them.
4. **Automatic secret redaction**: `sk-...` tokens, `Bearer` credentials, and the raw value of `--api-key-env` are automatically masked (`[REDACTED]`) across stdout, stderr, `verdict.md`, `raw.json`, and error traces.
5. **Provider charges, `--budget-usd` stop behavior, & pre-run confirmation**: Diagnostic probes send real model requests to `--base-url` and **can incur provider/relay charges**. RelayCheck blocks new requests when pre-check reservation reaches `--budget-usd` and stops remaining probes after a response reaches or overshoots `--budget-usd` (`budget_exceeded`); because unrequested cache writes or higher-than-estimated reported input tokens are reconciled post-response, **the final executed request can exceed `--budget-usd` even in estimated spend**, and static official list-price estimates do not cap actual provider invoices. **Before passing `-y`, confirm the mode (`quick` vs. `check`) and `--budget-usd` threshold with the user** (you may reuse an explicit authorization already given for the same scope in the current session).
6. **Neutral evidence outcomes & exit codes**: Reports emit three decisive overall evidence levels — `Confirmed Anomaly`, `Suspicious`, `No Anomaly Observed` — plus overall `Inconclusive` when no decisive probe completes (and probe-level `Inconclusive` / `Informational` / `Not Tested`). Never make binary authentic/fake claims or name/rank third-party relays. Exit code `0` means audit finished (or stopped on `--budget-usd`) with reports written; `1` means all probes failed with transport/egress errors (`Inconclusive`) or interactive confirmation was declined; `2` means CLI/env misconfiguration.

## Cross-Directory Execution in Harnesses (`RELAYCHECK_DIR`)

First release exposes `quick` and `check` modes only (`steadygateway-relay-check` is not published to PyPI in v0.1.0). Because coding agents typically run inside the user's own project directory (`cwd`), `uvx --from .` or bare `python3 -m relay_check` will fail outside the RelayCheck checkout.

Set `RELAYCHECK_DIR` to the user's real absolute RelayCheck checkout path (replace `/path/to/relaycheck` below), or invoke `sg-relay-check` directly if the user has already installed it (`python3 -m pip install "$RELAYCHECK_DIR"` or `uv tool install "$RELAYCHECK_DIR"`):

```bash
export RELAYCHECK_DIR="/path/to/relaycheck"
```

### 1. Fast Triage (`quick` — default `$1.00` estimated stop threshold)

Runs `D1`, `D3`, `D4` (`Informational`), `D5` (3 tasks), and `D7` (2 `E-item` no-cache requests). Explicitly marks `D6` (`>threshold` long-context truncation) as `Not Tested`. Confirm mode and `--budget-usd` with the user before adding `-y`:

- **Anthropic Messages relay** (e.g. Claude Code):
  ```bash
  uvx --from "$RELAYCHECK_DIR" sg-relay-check quick \
    --base-url "$ANTHROPIC_BASE_URL" \
    --api-key-env ANTHROPIC_API_KEY \
    --protocol anthropic \
    --model claude-sonnet-4-5 \
    --budget-usd 1.0 \
    --out ./relay-check-out \
    -y
  ```

- **OpenAI Responses relay** (e.g. Codex):
  ```bash
  uvx --from "$RELAYCHECK_DIR" sg-relay-check quick \
    --base-url "$OPENAI_BASE_URL" \
    --api-key-env OPENAI_API_KEY \
    --protocol openai-responses \
    --model gpt-5.4 \
    --budget-usd 1.0 \
    --out ./relay-check-out \
    -y
  ```

- **OpenAI Chat Completions relay** (e.g. Cursor / OpenAI-compatible client):
  ```bash
  uvx --from "$RELAYCHECK_DIR" sg-relay-check quick \
    --base-url "$OPENAI_BASE_URL" \
    --api-key-env OPENAI_API_KEY \
    --protocol openai-chat \
    --model gpt-5.4 \
    --budget-usd 1.0 \
    --out ./relay-check-out \
    -y
  ```

- **Zero-install Python 3.8+ stdlib fallback from any working directory**:
  ```bash
  PYTHONPATH="$RELAYCHECK_DIR" python3 -m relay_check quick \
    --base-url "$ANTHROPIC_BASE_URL" \
    --api-key-env ANTHROPIC_API_KEY \
    --protocol anthropic \
    --budget-usd 1.0 \
    --out ./relay-check-out \
    -y
  ```

*(If `sg-relay-check` is already installed in `PATH`, replace `uvx --from "$RELAYCHECK_DIR" sg-relay-check` with `sg-relay-check`.)*

### 2. Full Self-Proving Audit (`check` — default `$5.00` estimated stop threshold)

Adds `D6` (`trunc --control`: `0.7×` below-threshold density calibration vs. `1.5×` above-threshold whole-sentence document probe with `--threshold`, default `200000` tokens; pre-release live field testing validated `60000`, while `200000` was untested live due to a test proxy ~1.6 MB request-body cap rather than a software limit, and offline `fake_relay` tests verify local code paths only) and full `D7` continuity checks. Confirm mode and `--budget-usd` with the user before adding `-y`:

```bash
uvx --from "$RELAYCHECK_DIR" sg-relay-check check \
  --base-url "$ANTHROPIC_BASE_URL" \
  --api-key-env ANTHROPIC_API_KEY \
  --protocol anthropic \
  --model claude-sonnet-4-5 \
  --threshold 60000 \
  --budget-usd 5.0 \
  --out ./relay-check-out \
  -y
```

---

OpenAI, ChatGPT, Codex, Anthropic, and Claude are trademarks of their respective owners. SteadyGateway Relay Check is an independent open-source diagnostic tool ([SteadyGateway](https://steadygateway.com)) and is not affiliated with or endorsed by them.
