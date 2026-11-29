"""Official-price estimator and hard budget circuit breaker (`--budget-usd`)."""

from __future__ import annotations

from dataclasses import dataclass, field
import math
from typing import Dict, List, Tuple


class BudgetExceededError(RuntimeError):
    """Raised immediately when estimated official spend reaches `--budget-usd`."""

    def __init__(self, spent_usd: float, projected_usd: float, budget_usd: float, stage: str) -> None:
        self.spent_usd = round(spent_usd, 6)
        self.projected_usd = round(projected_usd, 6)
        self.budget_usd = round(budget_usd, 6)
        self.stage = stage
        super().__init__(
            f"Budget circuit breaker triggered ({stage}): "
            f"projected=${self.projected_usd:.6f}, spent=${self.spent_usd:.6f}, "
            f"budget_usd=${self.budget_usd:.6f}"
        )


@dataclass(frozen=True)
class ModelRate:
    """Official list rate in USD per 1,000,000 tokens."""

    input_per_1m: float
    output_per_1m: float
    cache_write_per_1m: float
    cache_read_per_1m: float


# Reference official pricing table (USD per 1M tokens) used solely for local
# pre/post-request safety estimation. Conservative fallbacks protect unknown IDs.
_MODEL_PREFIX_RATES: Tuple[Tuple[str, ModelRate], ...] = (
    ("claude-opus", ModelRate(15.0, 75.0, 18.75, 1.50)),
    ("claude-sonnet", ModelRate(3.0, 15.0, 3.75, 0.30)),
    ("claude-haiku", ModelRate(1.0, 5.0, 1.25, 0.10)),
    ("gpt-6", ModelRate(5.0, 20.0, 5.0, 0.50)),
    ("gpt-5", ModelRate(2.5, 10.0, 2.5, 0.25)),
    ("gpt-4.1", ModelRate(2.0, 8.0, 2.0, 0.50)),
    ("gpt-4o", ModelRate(2.5, 10.0, 2.5, 1.25)),
    ("o3", ModelRate(2.0, 8.0, 2.0, 0.50)),
    ("o4-mini", ModelRate(1.1, 4.4, 1.1, 0.275)),
)

_DEFAULT_ANTHROPIC_RATE = ModelRate(3.0, 15.0, 3.75, 0.30)
_DEFAULT_OPENAI_RATE = ModelRate(5.0, 15.0, 5.0, 0.50)


def resolve_model_rate(model: str, protocol: str) -> ModelRate:
    lower = (model or "").strip().lower()
    for prefix, rate in _MODEL_PREFIX_RATES:
        if lower.startswith(prefix) or prefix in lower:
            return rate
    if protocol == "anthropic":
        return _DEFAULT_ANTHROPIC_RATE
    return _DEFAULT_OPENAI_RATE


def estimate_text_tokens(text: str) -> int:
    if not text:
        return 1
    # Conservative ~3.8 chars/token heuristic for English/code/JSON payloads.
    return max(1, int(math.ceil(len(text) / 3.8)) + 8)


@dataclass
class LedgerEntry:
    probe_id: str
    input_tokens: int
    output_tokens: int
    cache_write_tokens: int
    cache_read_tokens: int
    cost_usd: float


@dataclass
class BudgetTracker:
    """Tracks cumulative official-price USD spend and trips hard at `budget_usd`."""

    budget_usd: float
    model: str
    protocol: str
    spent_usd: float = 0.0
    exceeded: bool = False
    halt_reason: str = ""
    entries: List[LedgerEntry] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not math.isfinite(self.budget_usd) or self.budget_usd <= 0:
            raise ValueError("--budget-usd must be a finite number greater than 0")
        self._rate = resolve_model_rate(self.model, self.protocol)

    def compute_cost_usd(
        self,
        input_tokens: int,
        output_tokens: int,
        cache_write_tokens: int = 0,
        cache_read_tokens: int = 0,
    ) -> float:
        cost = (
            max(0, input_tokens) * self._rate.input_per_1m
            + max(0, output_tokens) * self._rate.output_per_1m
            + max(0, cache_write_tokens) * self._rate.cache_write_per_1m
            + max(0, cache_read_tokens) * self._rate.cache_read_per_1m
        ) / 1_000_000.0
        return cost

    def check_pre_request(self, estimated_input_tokens: int, max_output_tokens: int) -> float:
        """Enforce hard ceiling before opening an HTTP request."""
        if self.exceeded or self.spent_usd >= self.budget_usd:
            self.exceeded = True
            if not self.halt_reason:
                self.halt_reason = "budget_exceeded"
            raise BudgetExceededError(self.spent_usd, self.spent_usd, self.budget_usd, "pre_request")

        # Reserve full max_output_tokens so thinking/retry budgets cannot overshoot --budget-usd.
        expected_out = max(1, max_output_tokens)
        est_cost = self.compute_cost_usd(estimated_input_tokens, expected_out)
        projected = self.spent_usd + est_cost
        if projected > self.budget_usd:
            self.exceeded = True
            self.halt_reason = "budget_exceeded"
            raise BudgetExceededError(self.spent_usd, projected, self.budget_usd, "pre_request")
        return est_cost

    def record_post_request(
        self,
        probe_id: str,
        estimated_input_tokens: int,
        reported_input_tokens: int,
        reported_output_tokens: int,
        cache_write_tokens: int = 0,
        cache_read_tokens: int = 0,
    ) -> float:
        """Account actual/floor usage after response and trip if ceiling is reached."""
        # Use max(estimated, reported) so zeroed-out fake usage cannot bypass budget safety.
        effective_in = max(estimated_input_tokens, reported_input_tokens)
        effective_out = max(1, reported_output_tokens)
        actual_cost = self.compute_cost_usd(
            effective_in,
            effective_out,
            cache_write_tokens=cache_write_tokens,
            cache_read_tokens=cache_read_tokens,
        )
        self.spent_usd += actual_cost
        self.entries.append(
            LedgerEntry(
                probe_id=probe_id,
                input_tokens=effective_in,
                output_tokens=effective_out,
                cache_write_tokens=max(0, cache_write_tokens),
                cache_read_tokens=max(0, cache_read_tokens),
                cost_usd=round(actual_cost, 8),
            )
        )
        if self.spent_usd >= self.budget_usd:
            self.exceeded = True
            self.halt_reason = "budget_exceeded"
        return actual_cost

    def to_dict(self) -> Dict[str, object]:
        return {
            "budget_usd": round(self.budget_usd, 6),
            "spent_usd": round(self.spent_usd, 6),
            "budget_exceeded": self.exceeded,
            "halt_reason": self.halt_reason or None,
            "requests_recorded": len(self.entries),
            "rate_per_1m_usd": {
                "input": self._rate.input_per_1m,
                "output": self._rate.output_per_1m,
                "cache_write": self._rate.cache_write_per_1m,
                "cache_read": self._rate.cache_read_per_1m,
            },
        }
