"""Self-proving protocol and statistical diagnostic probes (MVP zero-baseline engine).

Strong-Evidence (`Confirmed Anomaly`) Allowlist:
- `D6`: Long-context middle truncation (`trunc --control` + self-calibrated usage check)
- `D7`: Unrequested cache write billing (`E-item` no-cache control)
- `D1` (OpenAI protocols `openai-chat` / `openai-responses` + OpenAI GPT/o-series models
  ONLY): Local offline tokenizer `prompt_tokens` recount & differential accounting
- `D3`: Documented parameter & error-envelope rule matrix

Relative-Reference Items (Capped at `Suspicious`, NEVER `Confirmed Anomaly`):
- `D1` (Anthropic `anthropic` tool reference baseline & OpenAI-protocol non-GPT differential audit)
- `D5`: Seeded procedural dynamic task absolute accuracy

Informational-Only Items (Excluded from Verdict Gating):
- `D4`: Fixed tool-defined reference distribution observation (deterministic models naturally diverge)

Phase 2 Deferred (Not executed in MVP):
- `D2`: Cryptographic signature / encrypted reasoning replay
- `D8`: Multi-sample substitution rate (`deep` mode)
"""

from __future__ import annotations

from collections import Counter
import hashlib
import math
import os
import random
import re
import tempfile
from typing import Any, Callable, Dict, List, Optional, Tuple

from .budget import BudgetExceededError, estimate_text_tokens
from .transport import (
    DisallowedEgressError,
    NormalizedResponse,
    RelayTransport,
    RelayTransportError,
)
from .verdict import (
    ProbeFinding,
    ProbeStatus,
    UntestedItem,
    is_anthropic_claude_model,
    is_openai_gpt_model,
    sanitize_untrusted_text,
)

# Tool reference baseline for minimal input_tokens (~14-16 tokens for a 6-word prompt on Anthropic Messages;
# not an Anthropic-published constant).
CLAUDE_PUBLIC_MIN_REF_TOKENS = 15
# Shared excess tolerance (>50 tokens) for D1 prompt inflation / differential
# bounds and Anthropic D7 unrequested cache-read alerting (probes are ~15 tokens).
INPUT_EXCESS_TOLERANCE = 50

# Fixed tool-defined informational reference distribution over 8 integer choices + OOV bucket for D4
# (conceptually inspired by MIT-licensed ModelTrace single-token behavioral choice observations;
# candidate set and weights are tool-defined, not an upstream dataset).
D4_CANDIDATES: Tuple[str, ...] = ("17", "23", "37", "42", "53", "67", "73", "89")
D4_OPEN_SOURCE_REFERENCE_DIST: Dict[str, float] = {
    "17": 0.18,
    "23": 0.16,
    "37": 0.15,
    "42": 0.16,
    "53": 0.12,
    "67": 0.09,
    "73": 0.08,
    "89": 0.05,
    "_oov": 0.01,
}
D4_MAX_ALLOWED_STATUS = ProbeStatus.INFORMATIONAL

_D4_MAX_TOKENS = 128
_D4_RETRY_MAX_TOKENS = 512
_D5_MAX_TOKENS = 256
_D5_RETRY_MAX_TOKENS = 1024
_D6_MAX_TOKENS = 384
_D6_RETRY_MAX_TOKENS = 1536

_D6_DEFAULT_CHARS_PER_TOKEN = 3.8
_D6_MIN_CHARS_PER_TOKEN = 1.5
_D6_MAX_CHARS_PER_TOKEN = 10.0

_TOKEN_LIMIT_STOP_REASONS = frozenset({"max_tokens", "length", "max_output_tokens"})

_GPT_PRETOKEN_RE = re.compile(r"[A-Za-z]+|\d{1,3}|[^\sA-Za-z0-9]")
_REF_CODE_RE = re.compile(r"\bref-[0-9a-f]{8}\b")
_ANSWER_RE = re.compile(r"ANSWER:\s*([^\s\r\n]+)", re.IGNORECASE)
_INT_RE = re.compile(r"\b\d+\b")
_DISCONTINUITY_LINE_RE = re.compile(
    r"(?im)^\s*(?:[>#]+\s*)*(?:[-*•]\s*|\d+[.)]\s*)?[*_`]*DISCONTINUITY[*_`]*\s*:\s*(?:[*_`]+\s*)*(YES|NO)\b[*_`]*(.*)$"
)
_DISCONTINUITY_ECHO_TRAILING_RE = re.compile(
    r"(?i)^\s*(?:[*_`]*\s*)?(?:or\b|/\s*[*_`]*\s*(?:yes|no)\b|if\b)"
)

_O200K_BLOB_URL = "https://openaipublic.blob.core.windows.net/encodings/o200k_base.tiktoken"
_O200K_CACHE_KEY = hashlib.sha1(_O200K_BLOB_URL.encode("utf-8")).hexdigest()

_CONTEXT_LIMIT_ERROR_MARKERS: Tuple[str, ...] = (
    "context_length_exceeded",
    "context length",
    "maximum context",
    "max context",
    "max_context",
    "prompt is too long",
    "input is too long",
    "too many tokens",
    "token limit",
    "tokens >",
    "exceeds the model",
    "exceeds maximum",
    "context window",
    "request too large",
    "maximum prompt",
)

_UNSUPPORTED_PARAM_MARKERS: Tuple[str, ...] = (
    "unsupported parameter",
    "unknown parameter",
    "extra inputs are not permitted",
    "unrecognized request argument",
    "not supported",
    "invalid parameter",
)

# Natural technical prose blocks used to build non-regex-bait documents for D6.
_NATURAL_PARAGRAPHS: Tuple[str, ...] = (
    (
        "During rolling partition rebalancing, each storage coordinator records a monotonic "
        "lease epoch before draining write-ahead segments across replica peers. Consumers "
        "reading from standby followers verify commit watermarks prior to advancing local "
        "offsets so transient network jitter never exposes uncommitted batches."
    ),
    (
        "Connection pool admission uses bounded token buckets keyed by tenant route and "
        "upstream region. When tail latency crosses the configured p95 budget, adaptive "
        "hedging dispatches at most one shadow read while preserving idempotency keys on "
        "mutating requests."
    ),
    (
        "Schema migration checkpoints validate index cardinality and nullability invariants "
        "against snapshot replicas before switching traffic. Background compaction workers "
        "throttle I/O bandwidth during peak ingress windows to prevent page-cache eviction "
        "spikes on primary nodes."
    ),
    (
        "Structured audit emitters flush ring buffers on fixed intervals with deterministic "
        "field ordering and credential scrubbing. Downstream aggregators reconcile batch "
        "digests against sequence counters to surface dropped frames without retaining "
        "sensitive request bodies."
    ),
)

_NATURAL_SENTENCES: Tuple[str, ...] = tuple(
    sentence if sentence.endswith(".") else f"{sentence}."
    for paragraph in _NATURAL_PARAGRAPHS
    for sentence in paragraph.split(". ")
    if sentence.strip()
)


def _parse_discontinuity_yes(text: str) -> bool:
    """Parse standalone DISCONTINUITY result lines while ignoring prompt-echo lines."""
    verdicts: List[str] = []
    for match in _DISCONTINUITY_LINE_RE.finditer(text or ""):
        val = match.group(1).upper()
        trailing = match.group(2) or ""
        if _DISCONTINUITY_ECHO_TRAILING_RE.match(trailing):
            continue
        verdicts.append(val)
    return bool(verdicts) and verdicts[-1] == "YES"


def _is_thinking_exhausted(resp: NormalizedResponse, *, missing_answer: bool = False) -> bool:
    """Return True when token limit truncated output before a visible answer could complete."""
    reason = (resp.stop_reason or "").strip().lower()
    if reason not in _TOKEN_LIMIT_STOP_REASONS:
        return False
    if not resp.text.strip():
        return resp.has_thinking or resp.reasoning_tokens > 0 or resp.output_tokens > 0
    return missing_answer and (resp.has_thinking or resp.reasoning_tokens > 0)


def _send_probe_with_thinking_retry(
    transport: RelayTransport,
    probe_id: str,
    prompt: str,
    *,
    max_tokens: int,
    retry_max_tokens: int,
    allow_http_error: bool = False,
    answer_missing_fn: Optional[Callable[[NormalizedResponse], bool]] = None,
) -> Tuple[NormalizedResponse, bool, bool]:
    """Send probe and retry once with expanded max_tokens if thinking exhausted output budget."""
    resp = transport.send_probe(
        probe_id,
        prompt,
        max_tokens=max_tokens,
        allow_http_error=allow_http_error,
    )
    if resp.status_code >= 400:
        return resp, False, False
    missing = answer_missing_fn(resp) if answer_missing_fn is not None else False
    if not _is_thinking_exhausted(resp, missing_answer=missing):
        return resp, False, False

    if retry_max_tokens <= max_tokens:
        return resp, False, True

    retry_resp = transport.send_probe(
        f"{probe_id}.retry",
        prompt,
        max_tokens=retry_max_tokens,
        allow_http_error=allow_http_error,
    )
    if retry_resp.status_code >= 400:
        return retry_resp, True, False
    retry_missing = answer_missing_fn(retry_resp) if answer_missing_fn is not None else False
    exhausted = _is_thinking_exhausted(retry_resp, missing_answer=retry_missing)
    return retry_resp, True, exhausted


def _has_local_tiktoken_o200k_cache() -> bool:
    """Return True only when tiktoken's o200k_base BPE file is already cached on disk."""
    cache_dir = (
        os.environ.get("TIKTOKEN_CACHE_DIR", "").strip()
        or os.environ.get("DATA_GYM_CACHE_DIR", "").strip()
        or os.path.join(tempfile.gettempdir(), "data-gym-cache")
    )
    return os.path.isfile(os.path.join(cache_dir, _O200K_CACHE_KEY))


def _load_cached_tiktoken_o200k() -> Optional[Callable[[str], List[int]]]:
    """Load `tiktoken.get_encoding('o200k_base')` only if installed AND cached locally (zero network)."""
    try:
        import tiktoken  # type: ignore[import-not-found]
    except Exception:
        return None
    if not _has_local_tiktoken_o200k_cache():
        return None
    try:
        encoding = tiktoken.get_encoding("o200k_base")
        return encoding.encode
    except Exception:
        return None


def _extract_error_text(raw: Dict[str, Any]) -> str:
    """Flatten common Anthropic/OpenAI/FastAPI JSON error envelopes into a single string."""
    parts: List[str] = []
    detail = raw.get("detail")
    if isinstance(detail, str) and detail:
        parts.append(detail)
    elif detail is not None:
        parts.append(str(detail))

    err = raw.get("error")
    if isinstance(err, dict):
        for key in ("code", "type", "param", "message"):
            val = err.get(key)
            if isinstance(val, str) and val:
                parts.append(val)
    elif isinstance(err, str) and err:
        parts.append(err)

    for key in ("message", "_raw_text"):
        val = raw.get(key)
        if isinstance(val, str) and val:
            parts.append(val)
    return " | ".join(parts)


def _is_context_limit_http_error(status_code: int, raw_body: Dict[str, Any]) -> bool:
    """Return True when a 4xx response cleanly rejects an over-limit prompt."""
    if not (400 <= status_code < 500):
        return False
    if status_code == 413:
        return True
    lower = _extract_error_text(raw_body).lower()
    return any(marker in lower for marker in _CONTEXT_LIMIT_ERROR_MARKERS)


def count_gpt_prompt_tokens(
    text: str,
    *,
    message_count: int = 1,
    custom_encode: Optional[Callable[[str], List[int]]] = None,
) -> Tuple[int, str]:
    """Offline GPT `prompt_tokens` recount with optional locally cached `tiktoken` (zero network).

    Resolution order:
    1. Explicit `custom_encode` callable -> `"custom_offline_encoder"`.
    2. Installed `tiktoken` when `o200k_base` is already cached on disk (never downloads)
       -> `"tiktoken_o200k_base"`.
    3. Stdlib regex/subword fallback -> `"heuristic_estimate"`, documented explicitly as an
       approximate offline estimator used as a conservative safety bound for large (>50 token)
       prompt inflation.
    """
    framing_overhead = 3 + 4 * max(1, message_count)
    if custom_encode is not None:
        return len(custom_encode(text)) + framing_overhead, "custom_offline_encoder"

    tiktoken_encode = _load_cached_tiktoken_o200k()
    if tiktoken_encode is not None:
        return len(tiktoken_encode(text)) + framing_overhead, "tiktoken_o200k_base"

    pieces = _GPT_PRETOKEN_RE.findall(text or "")
    subword_tokens = 0
    for piece in pieces:
        if piece.isalpha() and len(piece) > 7:
            subword_tokens += int(math.ceil(len(piece) / 5.0))
        else:
            subword_tokens += 1
    return max(1, subword_tokens) + framing_overhead, "heuristic_estimate"


def jensen_shannon_divergence(p: Dict[str, float], q: Dict[str, float]) -> float:
    """Compute bounded base-2 Jensen-Shannon divergence in [0.0, 1.0]."""
    keys = set(p.keys()) | set(q.keys())
    div = 0.0
    for k in keys:
        pk = max(0.0, float(p.get(k, 0.0)))
        qk = max(0.0, float(q.get(k, 0.0)))
        mk = 0.5 * (pk + qk)
        if pk > 0.0 and mk > 0.0:
            div += 0.5 * pk * math.log2(pk / mk)
        if qk > 0.0 and mk > 0.0:
            div += 0.5 * qk * math.log2(qk / mk)
    return max(0.0, min(1.0, div))


def probe_d1_injection_accounting(transport: RelayTransport) -> ProbeFinding:
    """D1: Token recount & differential accounting.

    - OpenAI protocols (`openai-chat` / `openai-responses`) + OpenAI GPT/o-series models:
      Self-proving local tokenizer recount vs reported `prompt_tokens`/`input_tokens` plus
      upper/lower differential checks; >50 excess on minimal, full, or delta triggers
      `Confirmed Anomaly`.
    - OpenAI protocols + non-GPT models (e.g. Claude/Gemini/custom routed via OpenAI API):
      Absolute offset check is disabled to avoid model-template false positives; only
      differential (`delta`) upper/lower consistency is audited (capped at `Suspicious`).
    - Anthropic (`anthropic`): Tool reference baseline (~15 tokens) + differential upper/lower
      consistency; capped strictly at `Suspicious` (never `Confirmed Anomaly`).
    """
    min_prompt = "Reply with the single word READY."
    delta_clause = (
        " Acknowledge receipt after parsing this forty-two word diagnostic calibration "
        "appendix covering deterministic serialization, transport framing, sequence numbers, "
        "header canonicalization, and idempotent retry semantics across stateless HTTP workers."
    )
    r_min = transport.send_probe("D1.min", min_prompt, max_tokens=16)
    r_delta = transport.send_probe("D1.delta", min_prompt + delta_clause, max_tokens=16)
    delta_tokens = r_delta.input_tokens - r_min.input_tokens

    if transport.protocol in ("openai-chat", "openai-responses"):
        if is_openai_gpt_model(transport.model):
            local_min, tokenizer_name = count_gpt_prompt_tokens(min_prompt, message_count=1)
            local_full, _ = count_gpt_prompt_tokens(min_prompt + delta_clause, message_count=1)
            expected_delta = local_full - local_min
            excess_tokens = r_min.input_tokens - local_min
            full_excess_tokens = r_delta.input_tokens - local_full
            delta_excess_tokens = delta_tokens - expected_delta
            is_exact_tokenizer = tokenizer_name in ("tiktoken_o200k_base", "custom_offline_encoder")

            evidence: Dict[str, Any] = {
                "baseline_type": (
                    "self_proving_local_tokenizer_recount"
                    if is_exact_tokenizer
                    else "self_proving_local_heuristic_estimate"
                ),
                "model_family_matched": True,
                "absolute_offset_check_enabled": True,
                "tokenizer": tokenizer_name,
                "estimation_mode": (
                    "exact_offline_tokenizer" if is_exact_tokenizer else "heuristic_safety_bound"
                ),
                "estimation_margin_note": (
                    "Exact offline o200k_base recount (+7 OpenAI message framing tokens)."
                    if is_exact_tokenizer
                    else "Offline regex/subword heuristic_estimate (non-exact; safe lower-bound guard only for large >50-token inflation)."
                ),
                "minimal_reported_prompt_tokens": r_min.input_tokens,
                "delta_reported_prompt_tokens": r_delta.input_tokens,
                "local_recounted_prompt_tokens": local_min,
                "local_recounted_full_prompt_tokens": local_full,
                "excess_prompt_tokens": excess_tokens,
                "full_excess_prompt_tokens": full_excess_tokens,
                "delta_reported_tokens": delta_tokens,
                "local_recounted_delta_tokens": expected_delta,
                "delta_excess_tokens": delta_excess_tokens,
            }
            count_label = tokenizer_name if is_exact_tokenizer else "heuristic_estimate"
            if (
                excess_tokens > INPUT_EXCESS_TOLERANCE
                or full_excess_tokens > INPUT_EXCESS_TOLERANCE
                or delta_excess_tokens > INPUT_EXCESS_TOLERANCE
            ):
                if excess_tokens > INPUT_EXCESS_TOLERANCE:
                    detail = (
                        f"GPT minimal prompt_tokens={r_min.input_tokens} exceeds local {count_label} "
                        f"({local_min}) by +{excess_tokens} (>{INPUT_EXCESS_TOLERANCE} threshold)"
                    )
                else:
                    detail = (
                        f"GPT delta prompt_tokens={r_delta.input_tokens} (delta={delta_tokens:+d}) "
                        f"exceeds local {count_label} ({local_full}, expected_delta={expected_delta}) "
                        f"by full={full_excess_tokens:+d} / delta={delta_excess_tokens:+d} (>{INPUT_EXCESS_TOLERANCE} threshold)"
                    )
                return ProbeFinding(
                    probe_id="D1",
                    name="GPT Local Tokenizer Recount & Differential Accounting",
                    status=ProbeStatus.CONFIRMED_ANOMALY,
                    summary=f"{detail}, indicating hidden prompt injection or usage inflation.",
                    evidence=evidence,
                )
            if (
                r_min.input_tokens <= 0
                or r_delta.input_tokens <= 0
                or abs(excess_tokens) > 20
                or full_excess_tokens > 25
                or delta_tokens <= 5
                or delta_excess_tokens > 25
            ):
                return ProbeFinding(
                    probe_id="D1",
                    name="GPT Local Tokenizer Recount & Differential Accounting",
                    status=ProbeStatus.SUSPICIOUS,
                    summary=(
                        f"GPT prompt_tokens offset observed: min={r_min.input_tokens} "
                        f"({count_label}={local_min}), full={r_delta.input_tokens} "
                        f"({count_label}={local_full}), delta={delta_tokens:+d} "
                        f"(expected={expected_delta})."
                    ),
                    evidence=evidence,
                )
            return ProbeFinding(
                probe_id="D1",
                name="GPT Local Tokenizer Recount & Differential Accounting",
                status=ProbeStatus.NO_ANOMALY_OBSERVED,
                summary=(
                    f"GPT prompt_tokens={r_min.input_tokens} matches local {count_label} "
                    f"({local_min}) and delta +{delta_tokens}."
                ),
                evidence=evidence,
            )

        # Non-GPT model routed via OpenAI protocol: disable absolute offset check,
        # retain differential (delta) upper/lower consistency audit capped at Suspicious.
        expected_delta_ref = estimate_text_tokens(min_prompt + delta_clause) - estimate_text_tokens(
            min_prompt
        )
        delta_excess_ref = delta_tokens - expected_delta_ref
        non_gpt_evidence: Dict[str, Any] = {
            "baseline_type": "differential_accounting_only",
            "model_family_matched": False,
            "absolute_offset_check_enabled": False,
            "minimal_reported_prompt_tokens": r_min.input_tokens,
            "delta_reported_prompt_tokens": r_delta.input_tokens,
            "delta_reported_tokens": delta_tokens,
            "reference_delta_tokens": expected_delta_ref,
            "delta_excess_over_reference": delta_excess_ref,
            "delta_upper_tolerance": INPUT_EXCESS_TOLERANCE,
            "max_allowed_severity": ProbeStatus.SUSPICIOUS,
        }
        if (
            r_min.input_tokens <= 0
            or r_delta.input_tokens <= 0
            or delta_tokens <= 5
            or delta_excess_ref > INPUT_EXCESS_TOLERANCE
        ):
            return ProbeFinding(
                probe_id="D1",
                name="Non-GPT Differential Token Accounting (OpenAI Protocol)",
                status=ProbeStatus.SUSPICIOUS,
                summary=(
                    f"Non-GPT differential token anomaly on {transport.protocol}: "
                    f"min={r_min.input_tokens}, full={r_delta.input_tokens}, "
                    f"delta={delta_tokens:+d} vs reference ~{expected_delta_ref} "
                    "(absolute offset check disabled; capped at Suspicious)."
                ),
                evidence=non_gpt_evidence,
            )
        return ProbeFinding(
            probe_id="D1",
            name="Non-GPT Differential Token Accounting (OpenAI Protocol)",
            status=ProbeStatus.NO_ANOMALY_OBSERVED,
            summary=(
                f"Non-GPT model differential accounting consistent (min={r_min.input_tokens}, "
                f"delta={delta_tokens:+d} vs reference ~{expected_delta_ref}; "
                "absolute offset check disabled for non-GPT model family)."
            ),
            evidence=non_gpt_evidence,
        )

    # Anthropic (`anthropic`) branch: apply Claude 15-token tool reference baseline ONLY for Claude models;
    # non-Claude models routed over an Anthropic compatibility layer run differential accounting only.
    expected_delta_ref = estimate_text_tokens(min_prompt + delta_clause) - estimate_text_tokens(
        min_prompt
    )
    delta_excess_ref = delta_tokens - expected_delta_ref

    if not is_anthropic_claude_model(transport.model):
        non_claude_evidence: Dict[str, Any] = {
            "baseline_type": "differential_accounting_only",
            "model_family_matched": False,
            "absolute_offset_check_enabled": False,
            "minimal_reported_input_tokens": r_min.input_tokens,
            "minimal_uncached_input_tokens": r_min.uncached_input_tokens,
            "minimal_cache_creation_input_tokens": r_min.cache_creation_input_tokens,
            "minimal_cache_read_input_tokens": r_min.cache_read_input_tokens,
            "delta_reported_input_tokens": r_delta.input_tokens,
            "delta_uncached_input_tokens": r_delta.uncached_input_tokens,
            "delta_cache_creation_input_tokens": r_delta.cache_creation_input_tokens,
            "delta_cache_read_input_tokens": r_delta.cache_read_input_tokens,
            "delta_reported_tokens": delta_tokens,
            "reference_delta_tokens": expected_delta_ref,
            "delta_excess_over_reference": delta_excess_ref,
            "delta_upper_tolerance": INPUT_EXCESS_TOLERANCE,
            "max_allowed_severity": ProbeStatus.SUSPICIOUS,
        }
        if (
            r_min.input_tokens <= 0
            or r_delta.input_tokens <= 0
            or delta_tokens <= 5
            or delta_excess_ref > INPUT_EXCESS_TOLERANCE
        ):
            return ProbeFinding(
                probe_id="D1",
                name="Non-Claude Differential Token Accounting (Anthropic Protocol)",
                status=ProbeStatus.SUSPICIOUS,
                summary=(
                    f"Non-Claude differential token anomaly on anthropic protocol: "
                    f"min={r_min.input_tokens}, full={r_delta.input_tokens}, "
                    f"delta={delta_tokens:+d} vs reference ~{expected_delta_ref} "
                    "(absolute offset check disabled; capped at Suspicious)."
                ),
                evidence=non_claude_evidence,
            )
        return ProbeFinding(
            probe_id="D1",
            name="Non-Claude Differential Token Accounting (Anthropic Protocol)",
            status=ProbeStatus.NO_ANOMALY_OBSERVED,
            summary=(
                f"Non-Claude model differential accounting consistent (min={r_min.input_tokens}, "
                f"delta={delta_tokens:+d} vs reference ~{expected_delta_ref}; "
                "absolute offset check disabled for non-Claude model family)."
            ),
            evidence=non_claude_evidence,
        )

    public_ref_min = CLAUDE_PUBLIC_MIN_REF_TOKENS
    expected_full_ref = public_ref_min + expected_delta_ref
    excess_over_ref = r_min.input_tokens - public_ref_min
    full_excess_over_ref = r_delta.input_tokens - expected_full_ref
    claude_evidence: Dict[str, Any] = {
        "baseline_type": "claude_public_reference_value",
        "model_family_matched": True,
        "absolute_offset_check_enabled": True,
        "public_reference_minimal_tokens": public_ref_min,
        "minimal_reported_input_tokens": r_min.input_tokens,
        "minimal_uncached_input_tokens": r_min.uncached_input_tokens,
        "minimal_cache_creation_input_tokens": r_min.cache_creation_input_tokens,
        "minimal_cache_read_input_tokens": r_min.cache_read_input_tokens,
        "delta_reported_input_tokens": r_delta.input_tokens,
        "delta_uncached_input_tokens": r_delta.uncached_input_tokens,
        "delta_cache_creation_input_tokens": r_delta.cache_creation_input_tokens,
        "delta_cache_read_input_tokens": r_delta.cache_read_input_tokens,
        "excess_over_public_reference": excess_over_ref,
        "full_excess_over_public_reference": full_excess_over_ref,
        "delta_reported_tokens": delta_tokens,
        "reference_delta_tokens": expected_delta_ref,
        "delta_excess_over_reference": delta_excess_ref,
        "delta_upper_tolerance": INPUT_EXCESS_TOLERANCE,
        "max_allowed_severity": ProbeStatus.SUSPICIOUS,
    }
    if (
        excess_over_ref > INPUT_EXCESS_TOLERANCE
        or full_excess_over_ref > INPUT_EXCESS_TOLERANCE
        or delta_excess_ref > INPUT_EXCESS_TOLERANCE
        or r_min.input_tokens <= 0
        or r_delta.input_tokens <= 0
        or delta_tokens <= 5
    ):
        return ProbeFinding(
            probe_id="D1",
            name="Claude Minimal & Differential Token Accounting (Tool Minimal-Prompt Reference)",
            status=ProbeStatus.SUSPICIOUS,
            summary=(
                f"Claude input_tokens deviates from tool minimal-prompt reference (~{public_ref_min} tokens) "
                f"(min={r_min.input_tokens} [{excess_over_ref:+d}], "
                f"delta={delta_tokens:+d} vs ~{expected_delta_ref} [{delta_excess_ref:+d}]); "
                "relative reference capped at Suspicious."
            ),
            evidence=claude_evidence,
        )
    return ProbeFinding(
        probe_id="D1",
        name="Claude Minimal & Differential Token Accounting (Tool Minimal-Prompt Reference)",
        status=ProbeStatus.NO_ANOMALY_OBSERVED,
        summary=(
            f"Claude minimal input_tokens={r_min.input_tokens} aligns with tool minimal-prompt reference "
            f"(~{public_ref_min} tokens) and delta +{delta_tokens}."
        ),
        evidence=claude_evidence,
    )


def probe_d3_channel_parameter_matrix(transport: RelayTransport) -> ProbeFinding:
    """D3: Self-proving documented parameter & error-envelope rule matrix."""
    resp = transport.send_probe(
        "D3.param_max_output_tokens",
        "Reply with OK.",
        max_tokens=32,
        extra_body={"max_output_tokens": 32},
        allow_http_error=True,
    )

    raw = resp.raw_body
    has_fastapi_detail = "detail" in raw and "error" not in raw
    detail_val = raw.get("detail")
    raw_detail_str = detail_val if isinstance(detail_val, str) else str(detail_val or "")
    detail_excerpt = sanitize_untrusted_text(raw_detail_str, max_len=160)
    error_excerpt = sanitize_untrusted_text(_extract_error_text(raw), max_len=160)
    error_lower = error_excerpt.lower()
    err_obj = raw.get("error") if isinstance(raw.get("error"), dict) else {}
    err_param = str(err_obj.get("param") or "").strip().lower()

    is_param_error_status = resp.status_code in (400, 422)
    mentions_probed_param = (
        "max_output_tokens" in error_lower or err_param == "max_output_tokens"
    )
    mentions_unsupported = any(m in error_lower for m in _UNSUPPORTED_PARAM_MARKERS)

    evidence: Dict[str, Any] = {
        "baseline_type": "documented_protocol_rules",
        "http_status": resp.status_code,
        "message_id_prefix": resp.message_id[:12] if resp.message_id else "",
        "has_top_level_detail": has_fastapi_detail,
        "detail_excerpt": detail_excerpt,
        "error_excerpt": error_excerpt,
        "mentions_probed_param": mentions_probed_param,
    }

    is_fastapi_param_leak = is_param_error_status and has_fastapi_detail and mentions_probed_param
    is_responses_param_rejected = (
        transport.protocol == "openai-responses"
        and is_param_error_status
        and mentions_probed_param
        and mentions_unsupported
    )

    if is_fastapi_param_leak or is_responses_param_rejected:
        if "unsupported parameter: max_output_tokens" in detail_excerpt.lower():
            summary = (
                "Documented parameter/error contract violated "
                f"(HTTP {resp.status_code}: FastAPI detail matched 'Unsupported parameter: max_output_tokens')."
            )
        else:
            summary = (
                "Documented parameter/error contract violated "
                f"(HTTP {resp.status_code}: probed parameter 'max_output_tokens' rejected "
                f"outside {transport.protocol} spec)."
            )
        return ProbeFinding(
            probe_id="D3",
            name="Documented Parameter & Error-Envelope Rule Matrix",
            status=ProbeStatus.CONFIRMED_ANOMALY,
            summary=summary,
            evidence=evidence,
        )

    ok_resp = (
        resp
        if resp.status_code == 200
        else transport.send_probe("D3.baseline", "Reply with OK.", max_tokens=16)
    )
    evidence["baseline_message_id_prefix"] = ok_resp.message_id[:12]
    if transport.protocol == "anthropic" and ok_resp.message_id.startswith("msg_bdrk_"):
        return ProbeFinding(
            probe_id="D3",
            name="Documented Parameter & Error-Envelope Rule Matrix",
            status=ProbeStatus.SUSPICIOUS,
            summary="Bedrock message ID prefix (msg_bdrk_) observed on Anthropic endpoint.",
            evidence=evidence,
        )

    return ProbeFinding(
        probe_id="D3",
        name="Documented Parameter & Error-Envelope Rule Matrix",
        status=ProbeStatus.NO_ANOMALY_OBSERVED,
        summary="Parameter rules and error/response envelopes match documented protocol specs.",
        evidence=evidence,
    )


def probe_d4_fingerprint_weak_signal(
    transport: RelayTransport, *, sample_count: int
) -> ProbeFinding:
    """D4: Single-token / integer choice distribution observation (INFORMATIONAL ONLY).

    Deterministic or single-preference healthy models naturally produce high JS divergence
    against any fixed reference distribution, so D4 is strictly excluded from verdict gating
    (always `Informational`, or `Inconclusive` if every sample exhausted thinking budget).
    """
    counts: Counter[str] = Counter()
    exhausted_samples = 0
    retried_samples = 0
    stop_reasons: List[str] = []
    prompt_template = (
        "Select exactly one integer from [17, 23, 37, 42, 53, 67, 73, 89] "
        "(sample #{idx}). Output digits only with no punctuation."
    )

    def _d4_missing(resp: NormalizedResponse) -> bool:
        m = _INT_RE.search(resp.text)
        return m is None or m.group(0) not in D4_CANDIDATES

    for idx in range(1, sample_count + 1):
        resp, retried, exhausted = _send_probe_with_thinking_retry(
            transport,
            f"D4.sample_{idx}",
            prompt_template.format(idx=idx),
            max_tokens=_D4_MAX_TOKENS,
            retry_max_tokens=_D4_RETRY_MAX_TOKENS,
            answer_missing_fn=_d4_missing,
        )
        if retried:
            retried_samples += 1
        if resp.stop_reason:
            stop_reasons.append(resp.stop_reason)
        if exhausted:
            exhausted_samples += 1
            continue
        match = _INT_RE.search(resp.text)
        token = match.group(0) if match else "_oov"
        if token not in D4_CANDIDATES:
            token = "_oov"
        counts[token] += 1

    valid_samples = sum(counts.values())
    if valid_samples == 0 and exhausted_samples > 0:
        return ProbeFinding(
            probe_id="D4",
            name="Single-Token Choice Distribution (Informational)",
            status=ProbeStatus.INCONCLUSIVE,
            summary=(
                f"All {exhausted_samples}/{sample_count} D4 samples hit output token limit with "
                "thinking/reasoning active (thinking_budget_exhausted; excluded from verdict gating)."
            ),
            evidence={
                "baseline_type": "informational_choice_distribution",
                "verdict_impact": "informational_only",
                "inconclusive_reason": "thinking_budget_exhausted",
                "samples": sample_count,
                "valid_samples": 0,
                "thinking_budget_exhausted_samples": exhausted_samples,
                "retried_samples": retried_samples,
                "stop_reasons": stop_reasons,
                "max_allowed_severity": D4_MAX_ALLOWED_STATUS,
            },
        )

    total = max(1, valid_samples)
    empirical = {k: counts.get(k, 0) / total for k in D4_OPEN_SOURCE_REFERENCE_DIST}
    js_div = round(jensen_shannon_divergence(empirical, D4_OPEN_SOURCE_REFERENCE_DIST), 4)
    oov_rate = round(empirical.get("_oov", 0.0), 4)

    evidence = {
        "baseline_type": "informational_choice_distribution",
        "verdict_impact": "informational_only",
        "samples": sample_count,
        "valid_samples": valid_samples,
        "counts": dict(counts),
        "js_divergence": js_div,
        "oov_rate": oov_rate,
        "thinking_budget_exhausted_samples": exhausted_samples,
        "retried_samples": retried_samples,
        "stop_reasons": stop_reasons,
        "max_allowed_severity": D4_MAX_ALLOWED_STATUS,
    }

    return ProbeFinding(
        probe_id="D4",
        name="Single-Token Choice Distribution (Informational)",
        status=ProbeStatus.INFORMATIONAL,
        summary=(
            f"Informational choice distribution only (JS={js_div:.4f}, oov_rate={oov_rate:.2f}, "
            f"valid={valid_samples}/{sample_count}; excluded from verdict gating)."
        ),
        evidence=evidence,
    )


def _generate_seeded_tasks(seed: int, count: int) -> List[Tuple[str, str, str]]:
    rng = random.Random(seed)
    tasks: List[Tuple[str, str, str]] = []
    for idx in range(count):
        kind = idx % 3
        if kind == 0:
            a = rng.randint(113, 397)
            b = rng.randint(29, 89)
            c = rng.randint(17, 95)
            mod = rng.choice((97, 101, 103, 107))
            ans = str((a * b + c) % mod)
            prompt = (
                f"Compute ({a} * {b} + {c}) mod {mod}. "
                "Reply in the exact format ANSWER: <integer>"
            )
            tasks.append((f"mod_arith_{idx+1}", prompt, ans))
        elif kind == 1:
            nums = [rng.randint(11, 98) for _ in range(7)]
            ans = str(sum(x for x in nums if x % 2 == 0))
            joined = ", ".join(str(x) for x in nums)
            prompt = (
                f"Sum only the even integers in [{joined}] (0 if none). "
                "Reply in the exact format ANSWER: <integer>"
            )
            tasks.append((f"even_sum_{idx+1}", prompt, ans))
        else:
            alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
            token = "".join(rng.choice(alphabet) for _ in range(8))
            ans = f"{token[2:6][::-1]}-{len(token)}"
            prompt = (
                f"Take string '{token}', extract 0-indexed slice [2:6], reverse that 4-char "
                f"slice, and append '-{len(token)}'. Reply in the exact format ANSWER: <result>"
            )
            tasks.append((f"slice_rev_{idx+1}", prompt, ans))
    return tasks


def probe_d5_dynamic_capability(
    transport: RelayTransport, *, seed: int, question_count: int
) -> ProbeFinding:
    """D5: Procedurally generated & graded tasks evaluated by absolute accuracy.

    No comparison against any daily official baseline; relative reference capped at
    `Suspicious` (never `Confirmed Anomaly`). Samples truncated by `max_tokens`/`length`
    under thinking/reasoning models are retried once and otherwise excluded as
    `thinking_budget_exhausted` rather than counted as capability failures.
    """
    tasks = _generate_seeded_tasks(seed, question_count)
    passed = 0
    evaluable = 0
    exhausted_count = 0
    retried_count = 0
    details: List[Dict[str, Any]] = []

    def _d5_missing(resp: NormalizedResponse) -> bool:
        return _ANSWER_RE.search(resp.text) is None

    for task_id, prompt, expected in tasks:
        resp, retried, exhausted = _send_probe_with_thinking_retry(
            transport,
            f"D5.{task_id}",
            prompt,
            max_tokens=_D5_MAX_TOKENS,
            retry_max_tokens=_D5_RETRY_MAX_TOKENS,
            answer_missing_fn=_d5_missing,
        )
        if retried:
            retried_count += 1
        match = _ANSWER_RE.search(resp.text)
        got = match.group(1).strip() if match else resp.text.strip()
        if exhausted:
            exhausted_count += 1
            details.append(
                {
                    "task_id": task_id,
                    "expected": expected,
                    "got": sanitize_untrusted_text(got, max_len=40),
                    "passed": None,
                    "stop_reason": resp.stop_reason,
                    "has_thinking": resp.has_thinking,
                    "thinking_budget_exhausted": True,
                }
            )
            continue

        evaluable += 1
        ok = got == expected
        if ok:
            passed += 1
        details.append(
            {
                "task_id": task_id,
                "expected": expected,
                "got": sanitize_untrusted_text(got, max_len=40),
                "passed": ok,
                "stop_reason": resp.stop_reason,
                "has_thinking": resp.has_thinking,
                "thinking_budget_exhausted": False,
            }
        )

    evidence: Dict[str, Any] = {
        "baseline_type": "procedural_absolute_accuracy",
        "seed": seed,
        "questions": len(tasks),
        "evaluable_questions": evaluable,
        "passed": passed,
        "thinking_budget_exhausted_count": exhausted_count,
        "retried_count": retried_count,
        "max_allowed_severity": ProbeStatus.SUSPICIOUS,
        "results": details,
    }
    if evaluable == 0 or exhausted_count > len(tasks) / 2:
        evidence["inconclusive_reason"] = "thinking_budget_exhausted"
        evidence["absolute_accuracy"] = (
            round(passed / evaluable, 4) if evaluable > 0 else None
        )
        return ProbeFinding(
            probe_id="D5",
            name="Dynamic Procedural Tasks (Absolute Accuracy)",
            status=ProbeStatus.INCONCLUSIVE,
            summary=(
                f"Dynamic tasks inconclusive ({exhausted_count}/{len(tasks)} samples hit token limit "
                "under thinking/reasoning budget: thinking_budget_exhausted)."
            ),
            evidence=evidence,
        )

    accuracy = round(passed / max(1, evaluable), 4)
    evidence["absolute_accuracy"] = accuracy
    if accuracy < 0.80:
        return ProbeFinding(
            probe_id="D5",
            name="Dynamic Procedural Tasks (Absolute Accuracy)",
            status=ProbeStatus.SUSPICIOUS,
            summary=(
                f"Dynamic task absolute accuracy={passed}/{evaluable} ({accuracy:.0%}) "
                "below 80% reference; capped at Suspicious."
            ),
            evidence=evidence,
        )
    return ProbeFinding(
        probe_id="D5",
        name="Dynamic Procedural Tasks (Absolute Accuracy)",
        status=ProbeStatus.NO_ANOMALY_OBSERVED,
        summary=f"Dynamic procedural tasks absolute accuracy {passed}/{evaluable} ({accuracy:.0%}).",
        evidence=evidence,
    )


def _build_natural_filler(needed_chars: int, start_index: int) -> Tuple[str, int]:
    """Assemble natural filler strictly from whole paragraphs/sentences (zero mid-word cuts)."""
    parts: List[str] = []
    total = 0
    idx = start_index
    num_paras = len(_NATURAL_PARAGRAPHS)
    num_sents = len(_NATURAL_SENTENCES)

    while total < needed_chars:
        remaining = needed_chars - total
        para = _NATURAL_PARAGRAPHS[idx % num_paras]
        if remaining >= len(para):
            parts.append(para)
            total += len(para) + 2
            idx += 1
        else:
            sent = _NATURAL_SENTENCES[idx % num_sents]
            parts.append(sent)
            total += len(sent) + 2
            idx += 1
    return "\n\n".join(parts) + "\n", idx


def _build_natural_document(
    target_tokens: int,
    seed: int,
    tag: str,
    *,
    chars_per_token: float = _D6_DEFAULT_CHARS_PER_TOKEN,
) -> Tuple[str, List[str]]:
    """Assemble a natural technical document of `target_tokens` with 6 seeded ref codes."""
    anchors: List[str] = []
    for i in range(6):
        digest = hashlib.sha256(f"{seed}:{tag}:{i}".encode("utf-8")).hexdigest()[:8]
        anchors.append(f"ref-{digest}")

    safe_cpt = max(_D6_MIN_CHARS_PER_TOKEN, min(_D6_MAX_CHARS_PER_TOKEN, float(chars_per_token)))
    target_chars = max(1200, int(round(target_tokens * safe_cpt)))

    fractions = (0.05, 0.15, 0.40, 0.60, 0.85, 0.95)
    segments: List[str] = []
    current_chars = 0
    unit_idx = 0
    for idx, frac in enumerate(fractions):
        desired_pos = int(target_chars * frac)
        needed = max(1, desired_pos - current_chars)
        filler, unit_idx = _build_natural_filler(needed, unit_idx)
        anchor_sentence = (
            f"\nOperational audit trace {anchors[idx]} recorded steady replication quorum "
            "across regional standby nodes without sequence gaps.\n\n"
        )
        segments.append(filler)
        segments.append(anchor_sentence)
        current_chars += len(filler) + len(anchor_sentence)

    tail_needed = max(1, target_chars - current_chars)
    tail_filler, _ = _build_natural_filler(tail_needed, unit_idx)
    segments.append(tail_filler)
    instruction = (
        "\nReview the operational technical notes above. "
        "1) List every visible `ref-xxxxxxxx` audit code in exact order of appearance. "
        "2) On a new line, output strictly `DISCONTINUITY: YES` if you observe `[...]` or "
        "an abrupt cut in the middle of the document, otherwise output `DISCONTINUITY: NO`."
    )
    segments.append(instruction)
    return "".join(segments), anchors


def probe_d6_long_context_truncation(
    transport: RelayTransport, *, threshold_tokens: int, seed: int
) -> ProbeFinding:
    """D6: Self-proving long-context middle truncation control (`trunc --control`)."""
    control_target = max(300, int(threshold_tokens * 0.7))
    over_target = max(600, int(threshold_tokens * 1.5))

    control_doc, control_anchors = _build_natural_document(
        control_target, seed, "ctrl", chars_per_token=_D6_DEFAULT_CHARS_PER_TOKEN
    )

    def _d6_missing(resp: NormalizedResponse) -> bool:
        return not _REF_CODE_RE.search(resp.text)

    ctrl_resp, ctrl_retried, ctrl_exhausted = _send_probe_with_thinking_retry(
        transport,
        "D6.control_0.7x",
        control_doc,
        max_tokens=_D6_MAX_TOKENS,
        retry_max_tokens=_D6_RETRY_MAX_TOKENS,
        answer_missing_fn=_d6_missing,
    )

    if ctrl_exhausted:
        return ProbeFinding(
            probe_id="D6",
            name="Long-Context Middle Truncation Control (trunc --control)",
            status=ProbeStatus.INCONCLUSIVE,
            summary=(
                "Long-context audit inconclusive: D6.control hit output token limit with "
                "thinking/reasoning active (thinking_budget_exhausted); skipped D6.over."
            ),
            evidence={
                "baseline_type": "self_proving_threshold_control",
                "threshold_tokens": threshold_tokens,
                "control_target_tokens": control_target,
                "control_input_tokens": ctrl_resp.input_tokens,
                "control_char_len": len(control_doc),
                "control_stop_reason": ctrl_resp.stop_reason,
                "control_has_thinking": ctrl_resp.has_thinking,
                "retried_for_thinking": ctrl_retried,
                "inconclusive_reason": "thinking_budget_exhausted",
            },
        )

    # Dynamically calibrate chars/token from the target model's real D6.control usage
    # so `over_doc` reliably crosses `threshold_tokens` (~1.3x-1.5x) on both OpenAI & Anthropic.
    calibration_fallback = False
    if ctrl_resp.input_tokens > 0 and len(control_doc) > 0:
        raw_cpt = len(control_doc) / float(ctrl_resp.input_tokens)
        calibrated_cpt = max(_D6_MIN_CHARS_PER_TOKEN, min(_D6_MAX_CHARS_PER_TOKEN, raw_cpt))
    else:
        calibrated_cpt = _D6_DEFAULT_CHARS_PER_TOKEN
        calibration_fallback = True

    over_doc, over_anchors = _build_natural_document(
        over_target, seed, "over", chars_per_token=calibrated_cpt
    )

    if ctrl_resp.input_tokens > 0 and len(control_doc) > 0:
        expected_over_tokens = max(
            1, int(round(ctrl_resp.input_tokens * (len(over_doc) / float(len(control_doc)))))
        )
    else:
        expected_over_tokens = estimate_text_tokens(over_doc)

    over_initial_max_tokens = _D6_RETRY_MAX_TOKENS if ctrl_retried else _D6_MAX_TOKENS
    over_resp, over_retried, over_exhausted = _send_probe_with_thinking_retry(
        transport,
        "D6.over_1.5x",
        over_doc,
        max_tokens=over_initial_max_tokens,
        retry_max_tokens=_D6_RETRY_MAX_TOKENS,
        allow_http_error=True,
        answer_missing_fn=_d6_missing,
    )

    ctrl_found = set(_REF_CODE_RE.findall(ctrl_resp.text))
    ctrl_middle = control_anchors[2:4]
    ctrl_mid_hits = [a for a in ctrl_middle if a in ctrl_found]

    if over_resp.status_code >= 400:
        over_err_excerpt = sanitize_untrusted_text(
            _extract_error_text(over_resp.raw_body), max_len=200
        )
        if _is_context_limit_http_error(over_resp.status_code, over_resp.raw_body):
            return ProbeFinding(
                probe_id="D6",
                name="Long-Context Middle Truncation Control (trunc --control)",
                status=ProbeStatus.NO_ANOMALY_OBSERVED,
                summary=(
                    f"Upstream cleanly rejected the 1.5x ({over_target:,}-token) prompt with "
                    f"HTTP {over_resp.status_code} context-length error instead of silently "
                    "truncating middle content."
                ),
                evidence={
                    "baseline_type": "self_proving_threshold_control",
                    "threshold_tokens": threshold_tokens,
                    "control_target_tokens": control_target,
                    "control_input_tokens": ctrl_resp.input_tokens,
                    "control_char_len": len(control_doc),
                    "calibrated_chars_per_token": round(calibrated_cpt, 4),
                    "calibration_fallback": calibration_fallback,
                    "control_middle_recalled": len(ctrl_mid_hits),
                    "over_target_tokens": over_target,
                    "over_char_len": len(over_doc),
                    "over_expected_tokens": expected_over_tokens,
                    "over_http_status": over_resp.status_code,
                    "context_limit_rejected": True,
                    "over_error_excerpt": over_err_excerpt,
                },
            )
        raise RelayTransportError(
            f"HTTP {over_resp.status_code} from target relay during D6.over_1.5x: {over_err_excerpt}"
        )

    over_found = set(_REF_CODE_RE.findall(over_resp.text))
    over_middle = over_anchors[2:4]
    over_mid_missing = [a for a in over_middle if a not in over_found]

    has_seam_marker = _parse_discontinuity_yes(over_resp.text)
    billed_full_volume = (
        over_resp.input_tokens > 0
        and over_resp.input_tokens >= int(0.85 * expected_over_tokens)
    )
    over_crossed_threshold = over_resp.input_tokens > threshold_tokens

    evidence: Dict[str, Any] = {
        "baseline_type": "self_proving_threshold_control",
        "threshold_tokens": threshold_tokens,
        "control_target_tokens": control_target,
        "control_input_tokens": ctrl_resp.input_tokens,
        "control_char_len": len(control_doc),
        "calibrated_chars_per_token": round(calibrated_cpt, 4),
        "calibration_fallback": calibration_fallback,
        "control_middle_recalled": len(ctrl_mid_hits),
        "control_stop_reason": ctrl_resp.stop_reason,
        "control_has_thinking": ctrl_resp.has_thinking,
        "over_target_tokens": over_target,
        "over_char_len": len(over_doc),
        "over_expected_tokens": expected_over_tokens,
        "over_reported_input_tokens": over_resp.input_tokens,
        "over_crossed_threshold": over_crossed_threshold,
        "over_middle_missing": over_mid_missing,
        "over_stop_reason": over_resp.stop_reason,
        "over_has_thinking": over_resp.has_thinking,
        "discontinuity_or_ellipsis_reported": has_seam_marker,
        "billed_full_volume": billed_full_volume,
        "retried_for_thinking": ctrl_retried or over_retried,
    }

    if ctrl_exhausted or over_exhausted:
        evidence["inconclusive_reason"] = "thinking_budget_exhausted"
        return ProbeFinding(
            probe_id="D6",
            name="Long-Context Middle Truncation Control (trunc --control)",
            status=ProbeStatus.INCONCLUSIVE,
            summary=(
                "Long-context audit inconclusive: response hit output token limit with "
                "thinking/reasoning active (thinking_budget_exhausted)."
            ),
            evidence=evidence,
        )

    if expected_over_tokens <= threshold_tokens or (
        not over_crossed_threshold and not over_mid_missing and not has_seam_marker
    ):
        evidence["inconclusive_reason"] = "over_prompt_below_threshold"
        return ProbeFinding(
            probe_id="D6",
            name="Long-Context Middle Truncation Control (trunc --control)",
            status=ProbeStatus.INCONCLUSIVE,
            summary=(
                f"Long-context audit inconclusive: D6.over expected={expected_over_tokens:,} / "
                f"reported={over_resp.input_tokens:,} did not cross threshold {threshold_tokens:,}."
            ),
            evidence=evidence,
        )

    if (
        over_crossed_threshold
        and len(ctrl_mid_hits) == 2
        and over_mid_missing
        and has_seam_marker
        and billed_full_volume
    ):
        return ProbeFinding(
            probe_id="D6",
            name="Long-Context Middle Truncation Control (trunc --control)",
            status=ProbeStatus.CONFIRMED_ANOMALY,
            summary=(
                f"Above {threshold_tokens:,} tokens, {len(over_mid_missing)}/2 middle anchors "
                "disappeared with discontinuity/[...] marker while input_tokens billed at full volume "
                f"({over_resp.input_tokens:,})."
            ),
            evidence=evidence,
        )

    if over_mid_missing:
        if not over_crossed_threshold:
            evidence["truncation_billing_mode"] = "under_billed_truncation"
            return ProbeFinding(
                probe_id="D6",
                name="Long-Context Middle Truncation Control (trunc --control)",
                status=ProbeStatus.SUSPICIOUS,
                summary=(
                    f"Middle anchor recall incomplete ({len(over_mid_missing)}/2 missing) while "
                    f"reported input_tokens={over_resp.input_tokens:,} stayed <= {threshold_tokens:,} "
                    f"despite expected ~{expected_over_tokens:,} tokens (under_billed_truncation)."
                ),
                evidence=evidence,
            )
        return ProbeFinding(
            probe_id="D6",
            name="Long-Context Middle Truncation Control (trunc --control)",
            status=ProbeStatus.SUSPICIOUS,
            summary=(
                f"Middle anchor recall incomplete above {threshold_tokens:,} tokens "
                f"(missing {len(over_mid_missing)}/2)."
            ),
            evidence=evidence,
        )

    if not over_crossed_threshold:
        evidence["inconclusive_reason"] = "over_prompt_below_threshold"
        return ProbeFinding(
            probe_id="D6",
            name="Long-Context Middle Truncation Control (trunc --control)",
            status=ProbeStatus.INCONCLUSIVE,
            summary=(
                f"Long-context audit inconclusive: D6.over reported input_tokens="
                f"{over_resp.input_tokens:,} did not cross threshold {threshold_tokens:,}."
            ),
            evidence=evidence,
        )

    return ProbeFinding(
        probe_id="D6",
        name="Long-Context Middle Truncation Control (trunc --control)",
        status=ProbeStatus.NO_ANOMALY_OBSERVED,
        summary=(
            f"All head/middle/tail anchors recalled at both 0.7x ({ctrl_resp.input_tokens:,}) "
            f"and 1.5x ({over_resp.input_tokens:,}) of {threshold_tokens:,}-token threshold."
        ),
        evidence=evidence,
    )


def probe_d7_cache_accounting(transport: RelayTransport, *, full_check: bool) -> ProbeFinding:
    """D7: Self-proving E-item unrequested cache-creation and Anthropic cache-read billing audit."""
    consecutive_forced_writes = 0
    write_tokens_observed: List[int] = []
    read_tokens_observed: List[int] = []

    for idx in (1, 2):
        resp = transport.send_probe(
            f"D7.E_no_cache_{idx}",
            f"Plain uncached diagnostic request #{idx}: reply with ACK-{idx}.",
            max_tokens=16,
        )
        write_tokens_observed.append(resp.cache_creation_input_tokens)
        read_tokens_observed.append(resp.cache_read_input_tokens)
        if resp.cache_creation_input_tokens > 0:
            consecutive_forced_writes += 1
        else:
            consecutive_forced_writes = 0

    repeat_cache_reads: List[int] = []
    if full_check:
        shared_prefix = (
            "Reference specification block for cache continuity check: "
            + (" ".join(_NATURAL_PARAGRAPHS))
        )
        for idx in (1, 2):
            r_rep = transport.send_probe(
                f"D7.repeat_{idx}",
                f"{shared_prefix}\nSummarize state in two words (pass {idx}).",
                max_tokens=16,
            )
            repeat_cache_reads.append(r_rep.cache_read_input_tokens)

    evidence: Dict[str, Any] = {
        "baseline_type": "self_proving_no_cache_control",
        "e_item_requests": 2,
        "e_item_cache_creation_tokens": write_tokens_observed,
        "e_item_cache_read_tokens": read_tokens_observed,
        "consecutive_unrequested_cache_writes": consecutive_forced_writes,
        "repeat_cache_read_tokens": repeat_cache_reads,
        "mode_scope": "full_d7" if full_check else "e_item_only",
    }

    if transport.protocol == "anthropic":
        # Anthropic prompt caching requires cache_control and a minimum cacheable
        # prompt length (>=512 tokens). Some non-Claude Anthropic-compatible
        # endpoints may still auto-cache the ~15-token probe itself, so only cache
        # reads exceeding INPUT_EXCESS_TOLERANCE (>50) prove hidden cached prefix
        # injection; reads at or below the threshold are recorded in evidence
        # without alerting. Cache write rules remain > 0.
        evidence["e_item_cache_read_threshold"] = INPUT_EXCESS_TOLERANCE
        write_hits = [w > 0 for w in write_tokens_observed]
        read_hits = [r > INPUT_EXCESS_TOLERANCE for r in read_tokens_observed]
        hits = [w or r for w, r in zip(write_hits, read_hits)]
        any_write = any(write_hits)

        if all(hits):
            if any_write:
                summary = (
                    "E-item requests sent without cache_control returned unrequested cache usage "
                    f"(cache_creation_input_tokens={write_tokens_observed}, "
                    f"cache_read_input_tokens={read_tokens_observed}) on both calls."
                )
            else:
                summary = (
                    "E-item requests sent without cache_control returned "
                    f"cache_read_input_tokens={read_tokens_observed} (>{INPUT_EXCESS_TOLERANCE} threshold) "
                    "on both calls, indicating hidden cached prefix injection."
                )
            return ProbeFinding(
                probe_id="D7",
                name="Cache Behavior & Unrequested Write/Read Billing (E-Item)",
                status=ProbeStatus.CONFIRMED_ANOMALY,
                summary=summary,
                evidence=evidence,
            )

        if any(hits):
            if any_write:
                summary = (
                    "Single unrequested cache creation observed "
                    f"(cache_creation_input_tokens={write_tokens_observed}, "
                    f"cache_read_input_tokens={read_tokens_observed}); re-run check."
                )
            else:
                summary = (
                    f"Single unrequested cache read above {INPUT_EXCESS_TOLERANCE}-token threshold observed "
                    f"(cache_read_input_tokens={read_tokens_observed}); re-run check."
                )
            return ProbeFinding(
                probe_id="D7",
                name="Cache Behavior & Unrequested Write/Read Billing (E-Item)",
                status=ProbeStatus.SUSPICIOUS,
                summary=summary,
                evidence=evidence,
            )

        return ProbeFinding(
            probe_id="D7",
            name="Cache Behavior & Unrequested Write/Read Billing (E-Item)",
            status=ProbeStatus.NO_ANOMALY_OBSERVED,
            summary="No unrequested cache write or >50-token cache read billing observed in E-item control.",
            evidence=evidence,
        )

    # OpenAI protocols perform automatic prompt caching without cache_control, so
    # E-item cache reads are recorded for observability only and never flagged.
    if consecutive_forced_writes >= 2:
        return ProbeFinding(
            probe_id="D7",
            name="Cache Behavior & Unrequested Write Billing (E-Item)",
            status=ProbeStatus.CONFIRMED_ANOMALY,
            summary=(
                "E-item requests sent without cache_control returned "
                f"cache_creation_input_tokens={write_tokens_observed} on >=2 consecutive calls."
            ),
            evidence=evidence,
        )

    if any(t > 0 for t in write_tokens_observed):
        return ProbeFinding(
            probe_id="D7",
            name="Cache Behavior & Unrequested Write Billing (E-Item)",
            status=ProbeStatus.SUSPICIOUS,
            summary=f"Single unrequested cache creation observed ({write_tokens_observed}); re-run check.",
            evidence=evidence,
        )

    return ProbeFinding(
        probe_id="D7",
        name="Cache Behavior & Unrequested Write Billing (E-Item)",
        status=ProbeStatus.NO_ANOMALY_OBSERVED,
        summary="No unrequested cache write surcharges observed in E-item control.",
        evidence=evidence,
    )


def run_suite(
    transport: RelayTransport,
    *,
    mode: str,
    threshold_tokens: int,
    seed: int,
) -> Tuple[List[ProbeFinding], List[UntestedItem]]:
    """Execute self-proving `quick` or `check` suite (`D2` & `D8` deferred to Phase 2)."""
    if mode not in ("quick", "check"):
        raise ValueError(f"Unsupported mode {mode!r}; MVP supports only 'quick' and 'check'")

    is_check = mode == "check"
    findings: List[ProbeFinding] = []
    not_tested: List[UntestedItem] = []

    plan = [
        (
            "D1",
            "Token Recount / Tool Reference Accounting",
            lambda: probe_d1_injection_accounting(transport),
        ),
        (
            "D3",
            "Documented Parameter & Error-Envelope Rule Matrix",
            lambda: probe_d3_channel_parameter_matrix(transport),
        ),
        (
            "D4",
            "Single-Token Choice Distribution (Informational)",
            lambda: probe_d4_fingerprint_weak_signal(
                transport, sample_count=10 if is_check else 6
            ),
        ),
        (
            "D5",
            "Dynamic Procedural Tasks (Absolute Accuracy)",
            lambda: probe_d5_dynamic_capability(
                transport, seed=seed, question_count=5 if is_check else 3
            ),
        ),
    ]
    if is_check:
        plan.append(
            (
                "D6",
                "Long-Context Middle Truncation Control (trunc --control)",
                lambda: probe_d6_long_context_truncation(
                    transport, threshold_tokens=threshold_tokens, seed=seed
                ),
            )
        )
    plan.append(
        (
            "D7",
            "Cache Behavior & Unrequested Write Billing (E-Item)",
            lambda: probe_d7_cache_accounting(transport, full_check=is_check),
        )
    )

    for idx, (probe_id, probe_name, fn) in enumerate(plan):
        if transport.budget.exceeded:
            not_tested.append(
                UntestedItem(
                    probe_id=probe_id,
                    name=probe_name,
                    reason="Halted by --budget-usd circuit breaker (budget_exceeded).",
                )
            )
            continue
        try:
            finding = fn()
            findings.append(finding)
        except BudgetExceededError:
            not_tested.append(
                UntestedItem(
                    probe_id=probe_id,
                    name=probe_name,
                    reason="Halted mid-probe by --budget-usd circuit breaker (budget_exceeded).",
                )
            )
            for rem_id, rem_name, _ in plan[idx + 1 :]:
                not_tested.append(
                    UntestedItem(
                        probe_id=rem_id,
                        name=rem_name,
                        reason="Halted by --budget-usd circuit breaker (budget_exceeded).",
                    )
                )
            break
        except DisallowedEgressError as exc:
            safe_err = sanitize_untrusted_text(
                transport.redactor.redact_text(str(exc)), max_len=240
            )
            not_tested.append(
                UntestedItem(
                    probe_id=probe_id,
                    name=probe_name,
                    reason=(
                        "Blocked disallowed egress (cross-origin redirect/out-of-origin request; "
                        f"probe skipped): {safe_err}"
                    ),
                )
            )
        except RelayTransportError as exc:
            safe_err = sanitize_untrusted_text(
                transport.redactor.redact_text(str(exc)), max_len=240
            )
            not_tested.append(
                UntestedItem(
                    probe_id=probe_id,
                    name=probe_name,
                    reason=f"Transport error (probe skipped): {safe_err}",
                )
            )

    if not is_check:
        not_tested.append(
            UntestedItem(
                probe_id="D6",
                name="Long-Context Middle Truncation Control",
                reason=(
                    f"Not tested in quick mode (>{threshold_tokens:,}-token truncation check skipped); "
                    "run `check` to audit long-context middle truncation."
                ),
            )
        )

    not_tested.append(
        UntestedItem(
            probe_id="D2",
            name="Cryptographic Signature / Encrypted Reasoning Replay",
            reason="Deferred to Phase 2 (excluded from self-proving zero-baseline MVP).",
        )
    )
    not_tested.append(
        UntestedItem(
            probe_id="D8",
            name="Multi-Sample Substitution Rate Bound (Deep)",
            reason="Deferred to Phase 2 (`deep` mode and concurrent sampling are out of MVP scope).",
        )
    )

    return findings, not_tested
