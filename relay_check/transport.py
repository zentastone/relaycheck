"""Zero-telemetry stdlib HTTP transport pinned strictly to target `base_url`."""

from __future__ import annotations

from dataclasses import dataclass
import json
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request

from . import __version__
from .budget import BudgetTracker, estimate_text_tokens
from .redact import SecretRedactor

SUPPORTED_PROTOCOLS = ("anthropic", "openai-chat", "openai-responses")

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class DisallowedEgressError(RuntimeError):
    """Raised if any request or redirect attempts to leave `base_url` origin."""


class RelayTransportError(RuntimeError):
    """Redacted transport or protocol error."""


def _normalize_origin(parsed: urllib.parse.SplitResult) -> Tuple[str, str, int]:
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme {scheme!r}; expected http or https")
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise ValueError("Target --base-url must include a valid hostname")
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, hostname, port)


class _SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Blocks redirects to any origin other than the user-specified `base_url`."""

    def __init__(self, allowed_origin: Tuple[str, str, int], redactor: SecretRedactor) -> None:
        super().__init__()
        self._allowed_origin = allowed_origin
        self._redactor = redactor

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        parsed = urllib.parse.urlsplit(resolved)
        try:
            target_origin = _normalize_origin(parsed)
        except ValueError as exc:
            raise DisallowedEgressError(
                self._redactor.redact_text(f"Blocked invalid redirect target {newurl!r}: {exc}")
            ) from exc
        if target_origin != self._allowed_origin:
            raise DisallowedEgressError(
                self._redactor.redact_text(
                    f"Blocked cross-origin redirect from {self._allowed_origin[1]} "
                    f"to {target_origin[0]}://{target_origin[1]}:{target_origin[2]}"
                )
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


@dataclass
class NormalizedResponse:
    status_code: int
    raw_body: Dict[str, Any]
    headers: Dict[str, str]
    text: str
    message_id: str
    input_tokens: int
    output_tokens: int
    cache_creation_input_tokens: int
    cache_read_input_tokens: int
    reasoning_tokens: int
    thinking_signature: Optional[str]
    encrypted_reasoning: Optional[str]
    cost_usd: float
    latency_ms: float
    stop_reason: str = ""
    has_thinking: bool = False
    uncached_input_tokens: int = 0


class RelayTransport:
    """HTTP client that connects exclusively to `base_url` with automatic redaction."""

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        protocol: str,
        model: str,
        budget: BudgetTracker,
        redactor: SecretRedactor,
        timeout_sec: float = 30.0,
    ) -> None:
        if protocol not in SUPPORTED_PROTOCOLS:
            raise ValueError(f"Unsupported protocol {protocol!r}; expected one of {SUPPORTED_PROTOCOLS}")
        parsed = urllib.parse.urlsplit(base_url.strip())
        self._allowed_origin = _normalize_origin(parsed)
        # Strip credentials/query from stored base URL.
        port_part = f":{parsed.port}" if parsed.port is not None else ""
        clean_path = parsed.path.rstrip("/")
        self._clean_base_url = f"{self._allowed_origin[0]}://{self._allowed_origin[1]}{port_part}{clean_path}"
        self._api_key = api_key
        self.protocol = protocol
        self.model = model
        self.budget = budget
        self.redactor = redactor
        self.timeout_sec = timeout_sec
        self.request_count = 0

        handlers: List[Any] = [_SameOriginRedirectHandler(self._allowed_origin, self.redactor)]
        if self._allowed_origin[1] in _LOOPBACK_HOSTS:
            # Never route local loopback traffic through external HTTP(S)_PROXY env vars.
            handlers.insert(0, urllib.request.ProxyHandler({}))
        self._opener = urllib.request.build_opener(*handlers)

    @property
    def safe_base_url(self) -> str:
        return self.redactor.redact_text(self._clean_base_url)

    def _endpoint_url(self) -> str:
        parsed = urllib.parse.urlsplit(self._clean_base_url)
        base_path = parsed.path.rstrip("/")
        has_v1 = base_path.endswith("/v1")
        if self.protocol == "anthropic":
            suffix = "/messages" if has_v1 else "/v1/messages"
        elif self.protocol == "openai-chat":
            suffix = "/chat/completions" if has_v1 else "/v1/chat/completions"
        else:
            suffix = "/responses" if has_v1 else "/v1/responses"
        full_url = f"{self._clean_base_url}{suffix}"
        self._assert_allowed_url(full_url)
        return full_url

    def _assert_allowed_url(self, url: str) -> None:
        parsed = urllib.parse.urlsplit(url)
        origin = _normalize_origin(parsed)
        if origin != self._allowed_origin:
            raise DisallowedEgressError(
                f"Refused outbound request to non-target origin {origin[0]}://{origin[1]}:{origin[2]}"
            )

    def _build_payload(
        self,
        prompt: str,
        *,
        system: Optional[str],
        max_tokens: int,
        extra_body: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        if self.protocol == "anthropic":
            payload: Dict[str, Any] = {
                "model": self.model,
                "max_tokens": max_tokens,
                "messages": [{"role": "user", "content": prompt}],
            }
            if system:
                payload["system"] = system
        elif self.protocol == "openai-chat":
            messages = []
            if system:
                messages.append({"role": "system", "content": system})
            messages.append({"role": "user", "content": prompt})
            payload = {
                "model": self.model,
                "max_completion_tokens": max_tokens,
                "messages": messages,
            }
        else:
            input_items = []
            if system:
                input_items.append({"role": "system", "content": system})
            input_items.append({"role": "user", "content": prompt})
            payload = {
                "model": self.model,
                "store": False,
                "max_output_tokens": max(16, max_tokens),
                "input": input_items,
            }
        if extra_body:
            payload.update(extra_body)
        return payload

    def _build_headers(self) -> Dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": f"steadygateway-relay-check/{__version__}",
        }
        if self.protocol == "anthropic":
            headers["x-api-key"] = self._api_key
            headers["anthropic-version"] = "2023-06-01"
        else:
            headers["Authorization"] = f"Bearer {self._api_key}"
        return headers

    def send_probe(
        self,
        probe_id: str,
        prompt: str,
        *,
        system: Optional[str] = None,
        max_tokens: int = 64,
        extra_body: Optional[Dict[str, Any]] = None,
        allow_http_error: bool = False,
    ) -> NormalizedResponse:
        url = self._endpoint_url()
        payload = self._build_payload(
            prompt, system=system, max_tokens=max_tokens, extra_body=extra_body
        )
        est_input = estimate_text_tokens(f"{system or ''}\n{prompt}")
        # Hard pre-request budget check BEFORE opening any network connection.
        self.budget.check_pre_request(est_input, max_tokens)

        encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            url=url,
            data=encoded,
            headers=self._build_headers(),
            method="POST",
        )

        started = time.perf_counter()
        status_code = 200
        resp_headers: Dict[str, str] = {}
        raw_bytes = b""
        try:
            with self._opener.open(req, timeout=self.timeout_sec) as resp:
                self.request_count += 1
                status_code = int(getattr(resp, "status", 200))
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                raw_bytes = resp.read()
        except DisallowedEgressError:
            raise
        except urllib.error.HTTPError as exc:
            self.request_count += 1
            status_code = int(exc.code)
            resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            try:
                raw_bytes = exc.read()
            except Exception:
                raw_bytes = b""
            if not allow_http_error:
                decoded_err = self.redactor.redact_text(raw_bytes.decode("utf-8", errors="replace"))
                raise RelayTransportError(
                    f"HTTP {status_code} from target relay during {probe_id}: {decoded_err[:400]}"
                ) from None
        except Exception as exc:
            safe_msg = self.redactor.redact_text(str(exc))
            raise RelayTransportError(
                f"Transport error during {probe_id}: {safe_msg}"
            ) from None

        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
        decoded_text = raw_bytes.decode("utf-8", errors="replace")
        try:
            parsed_json = json.loads(decoded_text)
            if not isinstance(parsed_json, dict):
                parsed_json = {"_json_value": parsed_json}
        except json.JSONDecodeError:
            parsed_json = {"_raw_text": decoded_text[:1000]}

        safe_body = self.redactor.redact_obj(parsed_json)
        safe_headers = self.redactor.redact_obj(resp_headers)

        if status_code >= 400:
            return NormalizedResponse(
                status_code=status_code,
                raw_body=safe_body,
                headers=safe_headers,
                text="",
                message_id="",
                input_tokens=0,
                output_tokens=0,
                cache_creation_input_tokens=0,
                cache_read_input_tokens=0,
                reasoning_tokens=0,
                thinking_signature=None,
                encrypted_reasoning=None,
                cost_usd=0.0,
                latency_ms=latency_ms,
                stop_reason="",
                has_thinking=False,
            )

        extracted = _extract_protocol_fields(self.protocol, safe_body)
        # Anthropic reports input_tokens excluding cache write/read tokens; pass the
        # uncached portion to BudgetTracker alongside cache_write/cache_read so cached
        # tokens are billed once at their respective cache rates rather than twice.
        budget_input_tokens = (
            extracted["uncached_input_tokens"]
            if self.protocol == "anthropic"
            else extracted["input_tokens"]
        )
        cost_usd = self.budget.record_post_request(
            probe_id=probe_id,
            estimated_input_tokens=est_input,
            reported_input_tokens=budget_input_tokens,
            reported_output_tokens=extracted["output_tokens"],
            cache_write_tokens=extracted["cache_creation_input_tokens"],
            cache_read_tokens=extracted["cache_read_input_tokens"],
        )

        return NormalizedResponse(
            status_code=status_code,
            raw_body=safe_body,
            headers=safe_headers,
            text=extracted["text"],
            message_id=extracted["message_id"],
            input_tokens=extracted["input_tokens"],
            output_tokens=extracted["output_tokens"],
            cache_creation_input_tokens=extracted["cache_creation_input_tokens"],
            cache_read_input_tokens=extracted["cache_read_input_tokens"],
            reasoning_tokens=extracted["reasoning_tokens"],
            thinking_signature=extracted["thinking_signature"],
            encrypted_reasoning=extracted["encrypted_reasoning"],
            cost_usd=round(cost_usd, 8),
            latency_ms=latency_ms,
            stop_reason=extracted["stop_reason"],
            has_thinking=extracted["has_thinking"],
            uncached_input_tokens=extracted["uncached_input_tokens"],
        )


def _int_field(mapping: Any, key: str) -> int:
    if not isinstance(mapping, dict):
        return 0
    val = mapping.get(key, 0)
    if isinstance(val, bool):
        return 0
    try:
        parsed = int(val or 0)
    except (TypeError, ValueError):
        return 0
    return parsed if parsed > 0 else 0


def _extract_protocol_fields(protocol: str, body: Dict[str, Any]) -> Dict[str, Any]:
    usage = body.get("usage") if isinstance(body.get("usage"), dict) else {}
    message_id = str(body.get("id") or "")
    text_parts: List[str] = []
    thinking_sig: Optional[str] = None
    encrypted_reasoning: Optional[str] = None
    stop_reason = ""
    has_thinking = False
    uncached_input_tokens = 0
    input_tokens = 0
    output_tokens = 0
    cache_write = 0
    cache_read = 0
    reasoning_tokens = 0

    if protocol == "anthropic":
        raw_stop = body.get("stop_reason")
        if isinstance(raw_stop, str):
            stop_reason = raw_stop.strip()
        content = body.get("content")
        if isinstance(content, list):
            for block in content:
                if not isinstance(block, dict):
                    continue
                btype = block.get("type")
                if btype == "text" and isinstance(block.get("text"), str):
                    text_parts.append(block["text"])
                elif btype in ("thinking", "redacted_thinking"):
                    has_thinking = True
                    sig = block.get("signature")
                    if isinstance(sig, str) and sig:
                        thinking_sig = sig
        uncached_input_tokens = _int_field(usage, "input_tokens")
        output_tokens = _int_field(usage, "output_tokens")
        cache_write = _int_field(usage, "cache_creation_input_tokens")
        cache_read = _int_field(usage, "cache_read_input_tokens")
        # Anthropic Messages API reports input_tokens AFTER the last cache breakpoint
        # only; total processed input is uncached + cache_creation + cache_read.
        input_tokens = uncached_input_tokens + cache_write + cache_read
        reasoning_tokens = max(
            _int_field(usage, "thinking_tokens"),
            _int_field(usage, "reasoning_tokens"),
        )
        if reasoning_tokens > 0:
            has_thinking = True
    elif protocol == "openai-chat":
        choices = body.get("choices")
        if isinstance(choices, list) and choices:
            first = choices[0] if isinstance(choices[0], dict) else {}
            raw_finish = first.get("finish_reason")
            if isinstance(raw_finish, str):
                stop_reason = raw_finish.strip()
            msg = first.get("message") if isinstance(first.get("message"), dict) else {}
            if isinstance(msg.get("content"), str):
                text_parts.append(msg["content"])
            for r_key in ("reasoning_content", "reasoning", "thinking"):
                r_val = msg.get(r_key)
                if isinstance(r_val, str) and r_val.strip():
                    has_thinking = True
                elif isinstance(r_val, list) and r_val:
                    has_thinking = True
        # OpenAI prompt_tokens already includes cached_tokens; do not add cache_read again.
        input_tokens = _int_field(usage, "prompt_tokens")
        output_tokens = _int_field(usage, "completion_tokens")
        cache_write = _int_field(usage, "cache_creation_input_tokens")
        p_details = usage.get("prompt_tokens_details")
        c_details = usage.get("completion_tokens_details")
        cache_read = _int_field(p_details, "cached_tokens")
        uncached_input_tokens = max(0, input_tokens - cache_read)
        reasoning_tokens = _int_field(c_details, "reasoning_tokens")
        if reasoning_tokens > 0:
            has_thinking = True
    else:
        incomplete = body.get("incomplete_details")
        if isinstance(incomplete, dict) and isinstance(incomplete.get("reason"), str):
            stop_reason = incomplete["reason"].strip()
        elif isinstance(body.get("stop_reason"), str) and body.get("stop_reason"):
            stop_reason = str(body["stop_reason"]).strip()
        elif isinstance(body.get("status"), str):
            stop_reason = str(body["status"]).strip()

        output_items = body.get("output")
        if isinstance(output_items, list):
            for item in output_items:
                if not isinstance(item, dict):
                    continue
                itype = item.get("type")
                if itype == "reasoning":
                    has_thinking = True
                    enc = item.get("encrypted_content")
                    if isinstance(enc, str) and enc:
                        encrypted_reasoning = enc
                elif itype == "message":
                    c_list = item.get("content")
                    if isinstance(c_list, list):
                        for part in c_list:
                            if isinstance(part, dict) and isinstance(part.get("text"), str):
                                text_parts.append(part["text"])
        if not text_parts and isinstance(body.get("output_text"), str):
            text_parts.append(body["output_text"])
        # OpenAI Responses input_tokens already includes cached_tokens; do not add cache_read again.
        input_tokens = _int_field(usage, "input_tokens")
        output_tokens = _int_field(usage, "output_tokens")
        cache_write = _int_field(usage, "cache_creation_input_tokens")
        in_details = usage.get("input_tokens_details")
        out_details = usage.get("output_tokens_details")
        cache_read = _int_field(in_details, "cached_tokens")
        uncached_input_tokens = max(0, input_tokens - cache_read)
        reasoning_tokens = _int_field(out_details, "reasoning_tokens")
        if reasoning_tokens > 0:
            has_thinking = True

    return {
        "message_id": message_id,
        "text": "\n".join(text_parts).strip(),
        "stop_reason": stop_reason,
        "has_thinking": has_thinking,
        "thinking_signature": thinking_sig,
        "encrypted_reasoning": encrypted_reasoning,
        "uncached_input_tokens": uncached_input_tokens,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "cache_creation_input_tokens": cache_write,
        "cache_read_input_tokens": cache_read,
        "reasoning_tokens": reasoning_tokens,
    }
