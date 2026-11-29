"""Automatic secret redaction for logs, reports, JSON artifacts, and errors."""

from __future__ import annotations

import re
from typing import Any, Iterable, List

REDACTED_TOKEN = "[REDACTED]"
REDACTED_SK = "sk-[REDACTED]"

_SK_PATTERN = re.compile(r"\bsk-[A-Za-z0-9._\-]{4,}\b")
_BEARER_PATTERN = re.compile(r"(?i)(\bBearer\s+)([^\s\"'`,;}{\\]+)")
_AUTH_HEADER_PATTERN = re.compile(
    r"(?i)(\b(?:authorization|x-api-key|api-key|anthropic-api-key|openai-api-key)\s*[:=]\s*[\"']?)([^\s\"'`,;}{\\]+)"
)
_JSON_SECRET_FIELD_PATTERN = re.compile(
    r'(?i)("(?:api_key|apikey|x-api-key|authorization|access_token|secret|token)"\s*:\s*")([^"]+)(")'
)
_URL_USERINFO_PATTERN = re.compile(r"(https?://[^/\s:@]+:)([^@\s/]+)(@)")
_URL_QUERY_SECRET_PATTERN = re.compile(
    r"(?i)([?&](?:key|api_key|apikey|token|access_token)=)([^&#\s\"']+)"
)

_SENSITIVE_DICT_KEYS = frozenset(
    {
        "authorization",
        "x-api-key",
        "api-key",
        "api_key",
        "apikey",
        "access_token",
        "secret",
        "openai_api_key",
        "anthropic_api_key",
    }
)


class SecretRedactor:
    """Scrubs raw API keys, `sk-...` tokens, bearer headers, and URL secrets."""

    def __init__(self, extra_secrets: Iterable[str] = ()) -> None:
        cleaned: List[str] = []
        for secret in extra_secrets:
            if not secret:
                continue
            stripped = secret.strip()
            if stripped:
                cleaned.append(stripped)
        # Replace longer secrets first so partial overlaps never leak suffixes.
        self._literal_secrets = sorted(set(cleaned), key=len, reverse=True)

    def redact_text(self, text: str) -> str:
        if not text:
            return text
        out = text
        for secret in self._literal_secrets:
            if secret in out:
                mask = REDACTED_SK if secret.startswith("sk-") else REDACTED_TOKEN
                out = out.replace(secret, mask)
        out = _URL_USERINFO_PATTERN.sub(r"\1" + REDACTED_TOKEN + r"\3", out)
        out = _URL_QUERY_SECRET_PATTERN.sub(r"\1" + REDACTED_TOKEN, out)
        out = _BEARER_PATTERN.sub(r"\1" + REDACTED_TOKEN, out)
        out = _JSON_SECRET_FIELD_PATTERN.sub(r"\1" + REDACTED_TOKEN + r"\3", out)
        out = _AUTH_HEADER_PATTERN.sub(r"\1" + REDACTED_TOKEN, out)
        out = _SK_PATTERN.sub(REDACTED_SK, out)
        return out

    def redact_obj(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, dict):
            sanitized = {}
            for k, v in value.items():
                key_str = str(k)
                safe_key = self.redact_text(key_str)
                if key_str.lower() in _SENSITIVE_DICT_KEYS:
                    sanitized[safe_key] = REDACTED_TOKEN
                else:
                    sanitized[safe_key] = self.redact_obj(v)
            return sanitized
        if isinstance(value, list):
            return [self.redact_obj(item) for item in value]
        if isinstance(value, tuple):
            return [self.redact_obj(item) for item in value]
        return value
