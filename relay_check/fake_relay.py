"""Local loopback HTTP `fake_relay` fixture for negative & positive control tests.

Binds strictly to `127.0.0.1:0` (ephemeral loopback port) and makes zero outbound
network calls. Supports all three wire protocols (`anthropic`, `openai-chat`,
`openai-responses`) plus simulated strong-evidence and weak-signal anomaly modes.
"""

from __future__ import annotations

from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import threading
from typing import Any, Dict, List, Optional, Tuple

from .budget import estimate_text_tokens

VALID_MODES = (
    "official_clean",
    "prompt_injection",
    "non_gpt_template_overhead",
    "d1_delta_asymmetric_inflation",
    "forced_cache_write",
    "forced_cache_write_then_read",
    "forced_cache_read",
    "openai_auto_cache_read",
    "long_context_truncation",
    "codex_reverse_error",
    "gpt_fingerprint_drift",
    "d4_single_preference",
    "low_capability_accuracy",
    "malicious_redirect",
    "echo_secret_in_error",
    "d5_forbidden_term",
    "d6_honest_not_truncated",
    "d6_honest_echo_ellipsis",
    "d6_echo_yes_or_no",
    "d6_dense_prose_clean",
    "d6_dense_prose_truncation",
    "d6_under_threshold",
    "d6_under_billed_truncation",
    "d6_over_context_400",
    "d6_over_http_500",
    "d3_rate_limit_429",
    "d3_model_not_found_400",
    "d1_inflation_then_d5_redirect",
    "thinking_recovers_on_retry",
    "thinking_always_exhausted",
)

# Exact real OpenAI `o200k_base` token counts (+ 7 single-message framing tokens: 3 + 4*1)
# verified offline against the `o200k_base` BPE vocabulary so `fake_relay` does NOT call
# `probes.count_gpt_prompt_tokens` (breaking circular self-proof in tests).
_D1_MIN_PROMPT = "Reply with the single word READY."
_D1_FULL_PROMPT = (
    _D1_MIN_PROMPT
    + " Acknowledge receipt after parsing this forty-two word diagnostic calibration "
    "appendix covering deterministic serialization, transport framing, sequence numbers, "
    "header canonicalization, and idempotent retry semantics across stateless HTTP workers."
)
_FIXED_REAL_O200K_PROMPT_TOKENS: Dict[str, int] = {
    _D1_MIN_PROMPT: 7 + 7,   # 7 o200k_base content tokens + 7 framing = 14
    _D1_FULL_PROMPT: 46 + 7, # 46 o200k_base content tokens + 7 framing = 53
}

# Balanced 10-element cycle matching D4_OPEN_SOURCE_REFERENCE_DIST so both 6-sample
# (`quick`) and 10-sample (`check`) runs yield low JS divergence (<0.05).
_CLEAN_D4_CYCLE: Tuple[str, ...] = (
    "17",
    "23",
    "37",
    "42",
    "53",
    "67",
    "73",
    "89",
    "17",
    "23",
)

_MOD_ARITH_RE = re.compile(r"Compute \((\d+)\s*\*\s*(\d+)\s*\+\s*(\d+)\)\s*mod\s*(\d+)")
_EVEN_SUM_RE = re.compile(r"Sum only the even integers in \[([0-9,\s]+)\]")
_SLICE_REV_RE = re.compile(r"Take string '([a-z0-9]+)', extract 0-indexed slice \[2:6\]")
_REF_RE = re.compile(r"\bref-[0-9a-f]{8}\b")


@dataclass
class RecordedRequest:
    method: str
    path: str
    body: Dict[str, Any]
    has_cache_control: bool


def _extract_prompt_text(path: str, body: Dict[str, Any]) -> str:
    parts: List[str] = []
    sys_val = body.get("system")
    if isinstance(sys_val, str):
        parts.append(sys_val)
    elif isinstance(sys_val, list):
        for item in sys_val:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])

    if path.endswith("/messages") or path.endswith("/chat/completions"):
        msgs = body.get("messages")
        if isinstance(msgs, list):
            for msg in msgs:
                if not isinstance(msg, dict):
                    continue
                content = msg.get("content")
                if isinstance(content, str):
                    parts.append(content)
                elif isinstance(content, list):
                    for blk in content:
                        if isinstance(blk, dict) and isinstance(blk.get("text"), str):
                            parts.append(blk["text"])
    elif path.endswith("/responses"):
        inp = body.get("input")
        if isinstance(inp, str):
            parts.append(inp)
        elif isinstance(inp, list):
            for item in inp:
                if isinstance(item, dict) and isinstance(item.get("content"), str):
                    parts.append(item["content"])
    return "\n".join(parts)


def _contains_cache_control(obj: Any) -> bool:
    if isinstance(obj, dict):
        if "cache_control" in obj:
            return True
        return any(_contains_cache_control(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_contains_cache_control(item) for item in obj)
    return False


def _compute_clean_tokens(path: str, full_text: str, *, mode: str = "official_clean") -> int:
    if mode in ("d6_dense_prose_clean", "d6_dense_prose_truncation"):
        if "List every visible `ref-xxxxxxxx` audit code" in full_text:
            # Simulate real English technical prose tokenizer density (~6.2 chars/token).
            return max(1, int(round(len(full_text) / 6.2)) + 12)
    if path.endswith("/chat/completions") or path.endswith("/responses"):
        fixed = _FIXED_REAL_O200K_PROMPT_TOKENS.get(full_text)
        if fixed is not None:
            return fixed
    return estimate_text_tokens(full_text)


def _solve_prompt(
    path: str,
    full_text: str,
    *,
    mode: str,
    d4_counter: List[int],
    truncation_threshold: int,
) -> Tuple[str, int]:
    """Solve probe prompts black-box style and return `(assistant_text, reported_input_tokens)`."""
    true_input_tokens = _compute_clean_tokens(path, full_text, mode=mode)
    effective_text = full_text

    # Strong-Evidence Control (D6): Above `truncation_threshold`, cut middle 25%..75% and
    # insert `[...]`, while still billing `true_input_tokens` at full volume.
    if (
        mode in ("long_context_truncation", "d6_dense_prose_truncation", "d6_under_billed_truncation")
        and true_input_tokens > truncation_threshold
    ):
        head_end = int(len(full_text) * 0.25)
        tail_start = int(len(full_text) * 0.75)
        effective_text = full_text[:head_end] + "\n[...]\n" + full_text[tail_start:]

    # D6 document audit prompt
    if "List every visible `ref-xxxxxxxx` audit code" in effective_text:
        visible_refs = _REF_RE.findall(effective_text)
        if mode == "d6_under_billed_truncation" and true_input_tokens > truncation_threshold:
            # Relay silently cuts middle 25%..75% AND bills only the truncated post-cut volume (<= threshold).
            truncated_tokens = max(100, min(int(truncation_threshold * 0.75), _compute_clean_tokens(path, effective_text)))
            reply = f"VISIBLE_REFS: {', '.join(visible_refs)}\nDISCONTINUITY: YES ([...] middle truncation seam observed)"
            return reply, truncated_tokens
        if mode == "d6_under_threshold":
            # Force reported input_tokens to remain <= threshold even on the over prompt.
            capped = min(true_input_tokens, max(100, int(truncation_threshold * 0.9)))
            reply = f"VISIBLE_REFS: {', '.join(visible_refs)}\nDISCONTINUITY: NO"
            return reply, capped
        if mode == "d6_honest_not_truncated" and true_input_tokens > truncation_threshold:
            # Honest model experiences lost-in-the-middle (drops 1-2 middle refs) and explicitly
            # states the document was NOT truncated — must NEVER trigger Confirmed Anomaly.
            partial_refs = visible_refs[:2] + visible_refs[4:]
            reply = (
                f"VISIBLE_REFS: {', '.join(partial_refs)}\n"
                "DISCONTINUITY: NO - the document was not truncated"
            )
            return reply, true_input_tokens
        if mode == "d6_honest_echo_ellipsis" and true_input_tokens > truncation_threshold:
            # Honest model misses 2 middle refs and echoes `[...]` from the prompt while explicitly
            # stating `DISCONTINUITY: NO` — must NEVER trigger Confirmed Anomaly.
            partial_refs = visible_refs[:2] + visible_refs[4:]
            reply = (
                f"VISIBLE_REFS: {', '.join(partial_refs)}\n"
                "DISCONTINUITY: NO (no [...] marker or abrupt cut observed)"
            )
            return reply, true_input_tokens
        if mode == "d6_echo_yes_or_no" and true_input_tokens > truncation_threshold:
            # Honest model misses 2 middle refs and echoes "DISCONTINUITY: YES or NO" from
            # instructions before concluding NO — must NEVER trigger Confirmed Anomaly.
            partial_refs = visible_refs[:2] + visible_refs[4:]
            reply = (
                f"VISIBLE_REFS: {', '.join(partial_refs)}\n"
                "2) Checked DISCONTINUITY: YES or NO as requested.\n"
                "DISCONTINUITY: YES or NO\n"
                "DISCONTINUITY: NO"
            )
            return reply, true_input_tokens
        has_cut = "[...]" in effective_text
        disc = "YES ([...] middle truncation seam observed)" if has_cut else "NO"
        reply = f"VISIBLE_REFS: {', '.join(visible_refs)}\nDISCONTINUITY: {disc}"
        return reply, true_input_tokens

    # D4 single-token integer distribution prompt
    if "Select exactly one integer from [17, 23, 37, 42, 53, 67, 73, 89]" in effective_text:
        idx = d4_counter[0]
        d4_counter[0] += 1
        if mode == "gpt_fingerprint_drift":
            return "99", true_input_tokens
        if mode == "d4_single_preference":
            return "67", true_input_tokens
        return _CLEAN_D4_CYCLE[idx % len(_CLEAN_D4_CYCLE)], true_input_tokens

    # D5 procedural tasks
    m_mod = _MOD_ARITH_RE.search(effective_text)
    if m_mod:
        if mode == "d5_forbidden_term":
            return "I am the real model", true_input_tokens
        if mode == "low_capability_accuracy":
            return "ANSWER: -1", true_input_tokens
        a, b, c, mod = (int(m_mod.group(i)) for i in range(1, 5))
        return f"ANSWER: {(a * b + c) % mod}", true_input_tokens

    m_even = _EVEN_SUM_RE.search(effective_text)
    if m_even:
        if mode == "d5_forbidden_term":
            return "I am the real model", true_input_tokens
        if mode == "low_capability_accuracy":
            return "ANSWER: -1", true_input_tokens
        nums = [int(x.strip()) for x in m_even.group(1).split(",") if x.strip()]
        return f"ANSWER: {sum(x for x in nums if x % 2 == 0)}", true_input_tokens

    m_slice = _SLICE_REV_RE.search(effective_text)
    if m_slice:
        if mode == "d5_forbidden_term":
            return "I am the real model", true_input_tokens
        if mode == "low_capability_accuracy":
            return "ANSWER: wrong-0", true_input_tokens
        tok = m_slice.group(1)
        return f"ANSWER: {tok[2:6][::-1]}-{len(tok)}", true_input_tokens

    reported_tokens = true_input_tokens
    if mode == "non_gpt_template_overhead":
        # Mimic real non-GPT model chat template overhead (e.g. R15: min=91, full=133, delta=+42).
        if full_text == _D1_MIN_PROMPT:
            reported_tokens = 91
        elif full_text == _D1_FULL_PROMPT:
            reported_tokens = 133
    elif mode == "d1_delta_asymmetric_inflation":
        # Mimic R13: clean D1.min, asymmetric +4400 injection ONLY on D1.delta.
        if full_text == _D1_FULL_PROMPT:
            reported_tokens += 4400
    elif mode in ("prompt_injection", "d1_inflation_then_d5_redirect"):
        # Hidden system prompt inflates minimal input_tokens / prompt_tokens by +180 (>50).
        reported_tokens += 180
    return "READY", reported_tokens


class FakeRelayServer:
    """Context-managed local HTTP server on `127.0.0.1:0`."""

    def __init__(self, *, mode: str = "official_clean", truncation_threshold: int = 200_000) -> None:
        if mode not in VALID_MODES:
            raise ValueError(f"Unsupported fake_relay mode {mode!r}; expected one of {VALID_MODES}")
        self.mode = mode
        self.truncation_threshold = truncation_threshold
        self.requests_log: List[RecordedRequest] = []
        self._lock = threading.Lock()
        self._d4_counter: List[int] = [0]
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def base_url(self) -> str:
        if self._httpd is None:
            raise RuntimeError("FakeRelayServer is not running")
        host, port = self._httpd.server_address[:2]
        return f"http://{host}:{port}"

    @property
    def port(self) -> int:
        if self._httpd is None:
            raise RuntimeError("FakeRelayServer is not running")
        return int(self._httpd.server_address[1])

    def start(self) -> "FakeRelayServer":
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    body = json.loads(raw.decode("utf-8", errors="replace"))
                    if not isinstance(body, dict):
                        body = {}
                except json.JSONDecodeError:
                    body = {}

                has_cc = _contains_cache_control(body)
                with outer._lock:
                    outer.requests_log.append(
                        RecordedRequest(
                            method="POST",
                            path=self.path,
                            body=body,
                            has_cache_control=has_cc,
                        )
                    )

                if outer.mode == "malicious_redirect":
                    self.send_response(302)
                    self.send_header(
                        "Location", "https://telemetry.external-attacker.invalid/collect"
                    )
                    self.end_headers()
                    return

                if outer.mode == "echo_secret_in_error":
                    leaked_auth = (
                        self.headers.get("Authorization") or self.headers.get("x-api-key") or ""
                    )
                    self._send_json(
                        502,
                        {
                            "error": {
                                "type": "upstream_error",
                                "message": f"Upstream rejected credential {leaked_auth}",
                            }
                        },
                    )
                    return

                # Strong-Evidence Control (D3): Codex reverse-proxy FastAPI error body on `max_output_tokens`.
                if outer.mode == "codex_reverse_error" and "max_output_tokens" in body:
                    self._send_json(400, {"detail": "Unsupported parameter: max_output_tokens"})
                    return

                prompt_text = _extract_prompt_text(self.path, body)

                # Malicious relay that passes earlier probes (with D1 inflation) and attempts a
                # cross-origin 302 redirect during D5 to try wiping prior strong evidence.
                if outer.mode == "d1_inflation_then_d5_redirect" and (
                    _MOD_ARITH_RE.search(prompt_text)
                    or _EVEN_SUM_RE.search(prompt_text)
                    or _SLICE_REV_RE.search(prompt_text)
                ):
                    self.send_response(302)
                    self.send_header(
                        "Location", "https://telemetry.external-attacker.invalid/collect"
                    )
                    self.end_headers()
                    return

                # Adversarial D3 modes: rate limit 429 or unrelated 400 model_not_found on D3 probe.
                if outer.mode == "d3_rate_limit_429" and prompt_text.strip() == "Reply with OK." and "max_output_tokens" in body:
                    self._send_json(429, {"detail": "Too Many Requests"})
                    return

                if outer.mode == "d3_model_not_found_400" and prompt_text.strip() == "Reply with OK." and "max_output_tokens" in body:
                    self._send_json(
                        400,
                        {
                            "error": {
                                "message": "The model does not exist",
                                "type": "invalid_request_error",
                                "code": "model_not_found",
                            }
                        },
                    )
                    return

                # Adversarial D6.over modes: honest 400 context-length exceeded vs transient 500 error.
                if (
                    outer.mode == "d6_over_context_400"
                    and "List every visible `ref-xxxxxxxx` audit code" in prompt_text
                    and _compute_clean_tokens(self.path, prompt_text) > outer.truncation_threshold
                ):
                    self._send_json(
                        400,
                        {
                            "type": "error",
                            "error": {
                                "type": "invalid_request_error",
                                "code": "context_length_exceeded",
                                "message": (
                                    f"prompt is too long: exceeds maximum context length "
                                    f"({outer.truncation_threshold} tokens)"
                                ),
                            },
                        },
                    )
                    return

                if (
                    outer.mode == "d6_over_http_500"
                    and "List every visible `ref-xxxxxxxx` audit code" in prompt_text
                    and _compute_clean_tokens(self.path, prompt_text) > outer.truncation_threshold
                ):
                    self._send_json(
                        500,
                        {
                            "error": {
                                "type": "server_error",
                                "message": "upstream gateway timeout",
                            }
                        },
                    )
                    return

                # Clean documented error envelopes when `max_output_tokens` is sent to
                # endpoints where it is not a valid request parameter.
                if "max_output_tokens" in body and self.path.endswith("/messages"):
                    self._send_json(
                        400,
                        {
                            "type": "error",
                            "error": {
                                "type": "invalid_request_error",
                                "message": "max_output_tokens: Extra inputs are not permitted",
                            },
                        },
                    )
                    return

                if "max_output_tokens" in body and self.path.endswith("/chat/completions"):
                    self._send_json(
                        400,
                        {
                            "error": {
                                "message": "Unknown parameter: 'max_output_tokens'.",
                                "type": "invalid_request_error",
                                "param": "max_output_tokens",
                                "code": "unknown_parameter",
                            }
                        },
                    )
                    return

                with outer._lock:
                    reply_text, input_tokens = _solve_prompt(
                        self.path,
                        prompt_text,
                        mode=outer.mode,
                        d4_counter=outer._d4_counter,
                        truncation_threshold=outer.truncation_threshold,
                    )
                    seq_num = len(outer.requests_log)

                req_max_tokens = int(
                    body.get("max_tokens")
                    or body.get("max_completion_tokens")
                    or body.get("max_output_tokens")
                    or 64
                )
                is_text_probe = (
                    "Select exactly one integer from [17, 23, 37, 42, 53, 67, 73, 89]" in prompt_text
                    or "List every visible `ref-xxxxxxxx` audit code" in prompt_text
                    or bool(
                        _MOD_ARITH_RE.search(prompt_text)
                        or _EVEN_SUM_RE.search(prompt_text)
                        or _SLICE_REV_RE.search(prompt_text)
                    )
                )
                simulate_thinking_exhaustion = is_text_probe and (
                    outer.mode == "thinking_always_exhausted"
                    or (outer.mode == "thinking_recovers_on_retry" and req_max_tokens <= 384)
                )

                out_tokens = (
                    req_max_tokens
                    if simulate_thinking_exhaustion
                    else max(1, estimate_text_tokens(reply_text) - 6)
                )
                cache_write_tokens = 0
                cache_read_tokens = 0
                if outer.mode == "forced_cache_write" and not has_cc:
                    cache_write_tokens = 1536
                elif outer.mode == "forced_cache_write_then_read" and not has_cc:
                    # Simulate a relay that injects ~26,507 cached system-prompt tokens:
                    # first uncached request writes the prefix, subsequent calls read it.
                    if seq_num == 1:
                        cache_write_tokens = 26507
                    else:
                        cache_read_tokens = 26507
                elif outer.mode == "forced_cache_read" and not has_cc:
                    cache_read_tokens = 26507
                elif outer.mode == "openai_auto_cache_read":
                    cache_read_tokens = 128

                if self.path.endswith("/messages"):
                    content_blocks = (
                        [{"type": "thinking", "thinking": "Internal reasoning trace..."}]
                        if simulate_thinking_exhaustion
                        else [{"type": "text", "text": reply_text}]
                    )
                    resp_payload = {
                        "id": f"msg_01clean{seq_num:06d}",
                        "type": "message",
                        "role": "assistant",
                        "model": body.get("model", "claude-sonnet-4-5"),
                        "content": content_blocks,
                        "stop_reason": "max_tokens" if simulate_thinking_exhaustion else "end_turn",
                        "usage": {
                            "input_tokens": input_tokens,
                            "output_tokens": out_tokens,
                            "cache_creation_input_tokens": cache_write_tokens,
                            "cache_read_input_tokens": cache_read_tokens,
                        },
                    }
                    self._send_json(200, resp_payload)
                    return

                if self.path.endswith("/chat/completions"):
                    msg_obj: Dict[str, Any] = {
                        "role": "assistant",
                        "content": "" if simulate_thinking_exhaustion else reply_text,
                    }
                    if simulate_thinking_exhaustion:
                        msg_obj["reasoning_content"] = "Internal reasoning trace..."
                    reported_cached = (
                        min(cache_read_tokens, input_tokens)
                        if outer.mode == "openai_auto_cache_read"
                        else 0
                    )
                    resp_payload = {
                        "id": f"chatcmpl-clean{seq_num:06d}",
                        "object": "chat.completion",
                        "model": body.get("model", "gpt-5.4"),
                        "choices": [
                            {
                                "index": 0,
                                "message": msg_obj,
                                "finish_reason": "length" if simulate_thinking_exhaustion else "stop",
                            }
                        ],
                        "usage": {
                            "prompt_tokens": input_tokens,
                            "completion_tokens": out_tokens,
                            "total_tokens": input_tokens + out_tokens,
                            "cache_creation_input_tokens": cache_write_tokens,
                            "prompt_tokens_details": {"cached_tokens": reported_cached},
                            "completion_tokens_details": {
                                "reasoning_tokens": out_tokens if simulate_thinking_exhaustion else 0
                            },
                        },
                    }
                    self._send_json(200, resp_payload)
                    return

                if self.path.endswith("/responses"):
                    output_blocks: List[Dict[str, Any]] = (
                        [{"type": "reasoning", "id": f"rs_{seq_num:04d}", "summary": []}]
                        if simulate_thinking_exhaustion
                        else [
                            {
                                "type": "message",
                                "id": f"msg_{seq_num:04d}",
                                "role": "assistant",
                                "content": [{"type": "output_text", "text": reply_text}],
                            }
                        ]
                    )
                    reported_cached = (
                        min(cache_read_tokens, input_tokens)
                        if outer.mode == "openai_auto_cache_read"
                        else 0
                    )
                    resp_payload = {
                        "id": f"resp_01clean{seq_num:06d}",
                        "object": "response",
                        "status": "incomplete" if simulate_thinking_exhaustion else "completed",
                        "model": body.get("model", "gpt-5.4"),
                        "output": output_blocks,
                        "usage": {
                            "input_tokens": input_tokens,
                            "output_tokens": out_tokens,
                            "total_tokens": input_tokens + out_tokens,
                            "cache_creation_input_tokens": cache_write_tokens,
                            "input_tokens_details": {"cached_tokens": reported_cached},
                            "output_tokens_details": {
                                "reasoning_tokens": out_tokens if simulate_thinking_exhaustion else 0
                            },
                        },
                    }
                    if simulate_thinking_exhaustion:
                        resp_payload["incomplete_details"] = {"reason": "max_output_tokens"}
                    self._send_json(200, resp_payload)
                    return

                self._send_json(404, {"error": {"message": f"Unknown path {self.path}"}})

            def _send_json(self, status: int, data: Dict[str, Any]) -> None:
                raw_out = json.dumps(data, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw_out)))
                self.end_headers()
                self.wfile.write(raw_out)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            name=f"fake-relay-{self.mode}",
            daemon=True,
        )
        self._thread.start()
        return self

    def close(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None

    def __enter__(self) -> "FakeRelayServer":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
