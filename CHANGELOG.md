# Changelog

All notable changes to `steadygateway-relay-check` (`RelayCheck`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-26

### Fixed

- **D1 Anthropic total input accounting (`relay_check/transport.py`, `relay_check/probes.py`)**: Compute Anthropic total processed input tokens as `input_tokens + cache_creation_input_tokens + cache_read_input_tokens` (clamping negative or boolean fields to `0`), and include uncached / cache-write / cache-read breakdowns in D1 evidence. OpenAI `prompt_tokens` / `input_tokens` (which already include `cached_tokens`) are not double-counted, and `BudgetTracker` continues billing Anthropic uncached, cache-write, and cache-read tokens separately without double-charging.
- **D7 Anthropic unrequested cache-read detection (`relay_check/probes.py`)**: Detect relays that inject a hidden cached prefix on Anthropic E-item probes sent without `cache_control` and return `cache_read_input_tokens > 50` (sharing `INPUT_EXCESS_TOLERANCE = 50` with D1). Two calls above threshold emit `Confirmed Anomaly`, a single call emits `Suspicious`, and reads at or below `50` tokens (for example, Anthropic-compatible endpoints auto-caching the ~15-token probe itself) are recorded in `e_item_cache_read_tokens` without alerting. Cache-write rules (`> 0`) and OpenAI automatic prompt-caching behavior remain unchanged.
- **User-Agent version sync (`relay_check/transport.py`)**: Derive the `User-Agent` header version from `relay_check.__version__`.

## [0.1.0] - 2026-12-08

### Added

- Initial standalone open-source release of `steadygateway-relay-check` (`Apache-2.0`, Python 3.8+ standard library only) with `quick` and `check` self-proving audit modes, `D1`/`D3`/`D4`/`D5`/`D6`/`D7` probes, `--budget-usd` circuit breaker, secret redaction, coding-agent skill, and offline loopback verification suite.
