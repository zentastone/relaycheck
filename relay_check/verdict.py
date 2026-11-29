"""Evidence-tiered verdict engine and Markdown/JSON report formatters.

Self-Proving & Neutrality Rules:
1. Zero reliance on SteadyGateway official live baselines.
2. NEVER emit binary authenticity labels ("True"/"False", "Real"/"Fake", "真"/"假").
3. Output strictly one of four evidence outcomes:
   - `Confirmed Anomaly`
   - `Suspicious`
   - `No Anomaly Observed`
   - `Inconclusive` (when no decisive probe completed or evidence is insufficient)
   Plus `Informational` at the probe level for non-gating observations (`D4`).
4. HARD ALLOWLIST FOR `Confirmed Anomaly` (ONLY 4 self-proving items qualify):
   - `D6`: Long-context middle truncation (`trunc --control` + self-calibrated usage reconciliation)
   - `D7`: Unrequested cache write billing (`E-item` no-cache control)
   - `D1` (OpenAI protocols `openai-chat` / `openai-responses` + OpenAI GPT/o-series
     model family ONLY): Local tokenizer `prompt_tokens` recount vs reported usage
   - `D3`: Documented parameter & error-envelope rule matrix
   Relative-reference items (`D1` on `anthropic`, `D1` on OpenAI protocols for non-GPT
   models, `D5` dynamic task absolute accuracy) and deferred items (`D2`) are strictly
   capped at `Suspicious` and MUST NEVER produce `Confirmed Anomaly`.
   `D4` (single-token choice distribution) is strictly `Informational` and NEVER escalates
   the overall verdict.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
import json
import re
from typing import Any, Dict, Iterable, List, Tuple

from .redact import REDACTED_TOKEN, SecretRedactor

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
_WHITESPACE_RE = re.compile(r"\s+")
_BACKTICK_RUN_RE = re.compile(r"`+")
_OPENAI_O200K_MODEL_RE = re.compile(
    r"^(?:openai/)?(?:gpt-(?:4o|4\.1|5|6)|o[134])(?:$|[-._])",
    re.IGNORECASE,
)
_ANTHROPIC_CLAUDE_MODEL_RE = re.compile(
    r"^(?:[a-z0-9._/-]+[:/\.])?claude(?:$|[-._@])",
    re.IGNORECASE,
)

SELF_PROVING_DISCLAIMER_ZH = (
    "本工具不依赖官方基线，以下几项为相对参考或仅作观测："
    "D1（Claude 极简请求参考基线与非 GPT 差分审计）、D5（动态题绝对正确率）；"
    "D4（工具固定参考分布）仅作 Informational 观测，不参与 Verdict 判定。"
)

SELF_PROVING_DISCLAIMER_EN = (
    "Self-proving policy (no official baseline dependency): only D6, D7, D1 (OpenAI protocols "
    "+ GPT/o-series model family local tokenizer recount), and D3 (documented parameter/error "
    "rules) may emit Confirmed Anomaly; D1 (Claude minimal-prompt reference baseline or "
    "non-GPT/non-Claude differential audit) and D5 (dynamic task absolute accuracy) are "
    "relative references capped at Suspicious; D4 (fixed tool-defined reference distribution) "
    "is Informational only (excluded from verdict gating)."
)

CONFIRMED_ANOMALY_ALLOWLIST = (
    "D6",
    "D7",
    "D1:openai-chat:gpt",
    "D1:openai-responses:gpt",
    "D3",
)


class VerdictLevel:
    CONFIRMED_ANOMALY = "Confirmed Anomaly"
    SUSPICIOUS = "Suspicious"
    NO_ANOMALY_OBSERVED = "No Anomaly Observed"
    INCONCLUSIVE = "Inconclusive"

    ALL = (CONFIRMED_ANOMALY, SUSPICIOUS, NO_ANOMALY_OBSERVED, INCONCLUSIVE)


class ProbeStatus:
    CONFIRMED_ANOMALY = VerdictLevel.CONFIRMED_ANOMALY
    SUSPICIOUS = VerdictLevel.SUSPICIOUS
    NO_ANOMALY_OBSERVED = VerdictLevel.NO_ANOMALY_OBSERVED
    INCONCLUSIVE = VerdictLevel.INCONCLUSIVE
    INFORMATIONAL = "Informational"
    NOT_TESTED = "Not Tested"


# Guardrail vocabulary check: never emit binary authenticity claims.
_FORBIDDEN_BINARY_TERMS = (
    "verdict: true",
    "verdict: false",
    "genuine model",
    "counterfeit model",
    "fake model",
    "real model",
    "真模型",
    "假模型",
    "判定为真",
    "判定为假",
)


@dataclass(frozen=True)
class ProbeFinding:
    probe_id: str
    name: str
    status: str
    summary: str
    evidence: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class UntestedItem:
    probe_id: str
    name: str
    reason: str


@dataclass
class AuditReport:
    tool_version: str
    timestamp_utc: str
    mode: str
    protocol: str
    model: str
    base_url: str
    api_key_env: str
    threshold_tokens: int
    seed: int
    verdict: str
    findings: List[ProbeFinding]
    not_tested: List[UntestedItem]
    budget: Dict[str, Any]
    budget_exceeded: bool = False


def is_openai_gpt_model(model: str) -> bool:
    """Return True only for OpenAI GPT/o-series models that use o200k-compatible tokenization."""
    cleaned = (model or "").strip()
    if not cleaned:
        return False
    return bool(_OPENAI_O200K_MODEL_RE.match(cleaned))


def is_anthropic_claude_model(model: str) -> bool:
    """Return True only for Anthropic Claude model identifiers (with optional provider prefix)."""
    cleaned = (model or "").strip()
    if not cleaned:
        return False
    return bool(_ANTHROPIC_CLAUDE_MODEL_RE.match(cleaned))


def is_confirmed_anomaly_allowed(probe_id: str, protocol: str, model: str = "") -> bool:
    """Return True ONLY for the 4 self-proving strong-evidence checks."""
    pid = probe_id.strip().upper()
    proto = protocol.strip().lower()
    if pid in ("D3", "D6", "D7"):
        return True
    if pid == "D1" and proto in ("openai-chat", "openai-responses") and is_openai_gpt_model(model):
        return True
    return False


def enforce_probe_guardrails(
    finding: ProbeFinding, *, protocol: str, model: str = ""
) -> ProbeFinding:
    """Enforce the 4-item strong-evidence allowlist and D4 informational-only rule."""
    pid = finding.probe_id.strip().upper()
    if pid == "D4" and finding.status in (ProbeStatus.CONFIRMED_ANOMALY, ProbeStatus.SUSPICIOUS):
        capped_evidence = dict(finding.evidence)
        capped_evidence["informational_only_cap_applied"] = True
        return replace(
            finding,
            status=ProbeStatus.INFORMATIONAL,
            summary=f"{finding.summary} (capped at Informational: D4 is excluded from verdict gating)",
            evidence=capped_evidence,
        )
    if finding.status == ProbeStatus.CONFIRMED_ANOMALY and not is_confirmed_anomaly_allowed(
        finding.probe_id, protocol, model=model
    ):
        capped_evidence = dict(finding.evidence)
        capped_evidence["strong_evidence_allowlist_cap_applied"] = True
        return replace(
            finding,
            status=ProbeStatus.SUSPICIOUS,
            summary=(
                f"{finding.summary} "
                f"(capped at Suspicious: {finding.probe_id} on {protocol} is a relative/non-strong signal)"
            ),
            evidence=capped_evidence,
        )
    return finding


def compute_verdict(
    findings: Iterable[ProbeFinding], *, protocol: str = "anthropic", model: str = ""
) -> Tuple[str, List[ProbeFinding]]:
    """Apply guardrails and compute the evidence verdict (`Inconclusive` if zero decisive probes)."""
    normalized = [enforce_probe_guardrails(f, protocol=protocol, model=model) for f in findings]
    statuses = [f.status for f in normalized]
    if ProbeStatus.CONFIRMED_ANOMALY in statuses:
        overall = VerdictLevel.CONFIRMED_ANOMALY
    elif ProbeStatus.SUSPICIOUS in statuses:
        overall = VerdictLevel.SUSPICIOUS
    elif ProbeStatus.NO_ANOMALY_OBSERVED in statuses:
        overall = VerdictLevel.NO_ANOMALY_OBSERVED
    else:
        overall = VerdictLevel.INCONCLUSIVE
    return overall, normalized


def sanitize_untrusted_text(text: str, *, max_len: int = 160) -> str:
    """Normalize untrusted relay text into a single-line, bounded, safe excerpt."""
    cleaned = _CONTROL_CHARS_RE.sub(" ", text or "")
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()
    if max_len > 0 and len(cleaned) > max_len:
        return cleaned[: max(1, max_len - 1)].rstrip() + "…"
    return cleaned


def _md_escape_table_cell(text: str) -> str:
    return sanitize_untrusted_text(text, max_len=320).replace("|", "\\|")


def _md_code_span(text: str) -> str:
    """Wrap arbitrary text in a CommonMark-safe inline code span."""
    runs = _BACKTICK_RUN_RE.findall(text)
    fence_len = max((len(r) for r in runs), default=0) + 1
    fence = "`" * fence_len
    if text.startswith("`") or text.endswith("`") or (text.startswith(" ") and text.endswith(" ") and text.strip()):
        return f"{fence} {text} {fence}"
    return f"{fence}{text}{fence}"


def assert_no_binary_authenticity_terms(text: str) -> None:
    lower = text.lower()
    for term in _FORBIDDEN_BINARY_TERMS:
        if term in lower:
            raise AssertionError(f"Forbidden binary authenticity term {term!r} found in output")


def _assert_tool_copy_clean(segments: Iterable[str]) -> None:
    """Validate only tool-authored static copy/metadata, never untrusted relay text."""
    assert_no_binary_authenticity_terms("\n".join(segments))


def render_terminal_summary(report: AuditReport, redactor: SecretRedactor) -> str:
    safe_model = sanitize_untrusted_text(report.model, max_len=120)
    safe_base_url = sanitize_untrusted_text(report.base_url, max_len=240)
    static_copy: List[str] = [
        "SteadyGateway Relay Check (Self-Proving Diagnostics · Zero Upload)",
        f"Mode            : {report.mode}",
        f"Protocol        : {report.protocol}",
        f"Overall Verdict : {report.verdict}",
        f"Note: {SELF_PROVING_DISCLAIMER_ZH}",
    ]
    lines = [
        "========================================================================",
        "SteadyGateway Relay Check (Self-Proving Diagnostics · Zero Upload)",
        "========================================================================",
        f"Mode            : {report.mode}",
        f"Protocol        : {report.protocol}",
        f"Model           : {safe_model}",
        f"Target Base URL : {safe_base_url}",
        f"API Key Source  : env:{report.api_key_env} ({REDACTED_TOKEN})",
        f"Overall Verdict : {report.verdict}",
        (
            f"Budget Status   : ${report.budget.get('spent_usd', 0.0):.6f} / "
            f"${report.budget.get('budget_usd', 0.0):.6f} USD"
            + (" [budget_exceeded]" if report.budget_exceeded else " [within_budget]")
        ),
        "------------------------------------------------------------------------",
        f"Note: {SELF_PROVING_DISCLAIMER_ZH}",
        "------------------------------------------------------------------------",
        f"{'Probe':<6} | {'Status':<20} | Summary",
        "------------------------------------------------------------------------",
    ]
    for f in report.findings:
        static_copy.extend((f.probe_id, f.name, f.status))
        safe_summary = sanitize_untrusted_text(f.summary, max_len=320)
        lines.append(f"{f.probe_id:<6} | {f.status:<20} | {safe_summary}")
    for item in report.not_tested:
        static_copy.extend((item.probe_id, item.name, ProbeStatus.NOT_TESTED))
        safe_reason = sanitize_untrusted_text(item.reason, max_len=320)
        lines.append(f"{item.probe_id:<6} | {ProbeStatus.NOT_TESTED:<20} | {safe_reason}")
    lines.append("------------------------------------------------------------------------")
    if report.budget_exceeded:
        notice = (
            "NOTICE: budget_exceeded — pre-check blocked a request whose estimate would exceed "
            "--budget-usd, or post-response accounting reached/exceeded it; remaining probes "
            "were skipped (the last executed request or actual provider bill may still exceed it)."
        )
        static_copy.append(notice)
        lines.append(notice)
    if report.not_tested:
        untested_ids = ", ".join(item.probe_id for item in report.not_tested)
        untested_line = f"Untested / Phase 2 : {untested_ids} (see verdict.md for scope boundaries)"
        static_copy.append(untested_line)
        lines.append(untested_line)
    lines.append("========================================================================")
    _assert_tool_copy_clean(static_copy)
    return redactor.redact_text("\n".join(lines))


def render_verdict_markdown(report: AuditReport, redactor: SecretRedactor) -> str:
    safe_model = sanitize_untrusted_text(report.model, max_len=120)
    safe_base_url = sanitize_untrusted_text(report.base_url, max_len=240)
    static_copy: List[str] = [
        "# SteadyGateway Relay Check — Diagnostic Report",
        SELF_PROVING_DISCLAIMER_ZH,
        SELF_PROVING_DISCLAIMER_EN,
        f"Overall Verdict: {report.verdict}",
        f"Mode: {report.mode}",
        f"Protocol: {report.protocol}",
    ]
    lines = [
        "# SteadyGateway Relay Check — Diagnostic Report",
        "",
        f"> **{SELF_PROVING_DISCLAIMER_ZH}**  ",
        f"> *{SELF_PROVING_DISCLAIMER_EN}*",
        "",
        f"- **Overall Verdict**: `{report.verdict}`",
        f"- **Mode**: `{report.mode}`",
        f"- **Protocol**: `{report.protocol}`",
        f"- **Target Model**: {_md_code_span(safe_model)}",
        f"- **Target Base URL**: {_md_code_span(safe_base_url)}",
        f"- **API Key Env**: `{report.api_key_env}` (`{REDACTED_TOKEN}`)",
        f"- **Truncation Threshold**: `{report.threshold_tokens:,}` tokens",
        f"- **Timestamp (UTC)**: `{report.timestamp_utc}`",
        f"- **Estimated Official Spend**: `${report.budget.get('spent_usd', 0.0):.6f}` / `${report.budget.get('budget_usd', 0.0):.6f}` USD",
        f"- **Budget Circuit Breaker**: `{'budget_exceeded' if report.budget_exceeded else 'ok'}`",
        "",
    ]

    if report.budget_exceeded:
        budget_notice = (
            "> **Budget Stop Triggered (`budget_exceeded`)**: Pre-request check blocked the next "
            "request because its estimated cost would exceed `--budget-usd`, or post-response "
            "accounting reached/exceeded `--budget-usd`. Remaining probes were skipped (the last "
            "executed request or your actual provider bill may still exceed `--budget-usd`)."
        )
        static_copy.append(budget_notice)
        lines.extend([budget_notice, ""])

    lines.extend(
        [
            "## Probe Summary",
            "",
            "| Probe | Check | Status | Summary |",
            "|---|---|---|---|",
        ]
    )
    for f in report.findings:
        static_copy.extend((f.probe_id, f.name, f.status))
        safe_summary = _md_escape_table_cell(f.summary)
        lines.append(f"| `{f.probe_id}` | {f.name} | `{f.status}` | {safe_summary} |")

    lines.extend(["", "## Untested & Phase 2 Deferred Items", ""])
    if report.not_tested:
        for item in report.not_tested:
            static_copy.extend((item.probe_id, item.name))
            safe_reason = sanitize_untrusted_text(item.reason, max_len=320)
            lines.append(f"- **`{item.probe_id}` ({item.name})**: {safe_reason}")
    else:
        static_copy.append("All MVP probes were executed.")
        lines.append("- All MVP probes were executed.")

    lines.extend(
        [
            "",
            "## Probe Evidence",
            "",
        ]
    )
    for f in report.findings:
        lines.append(f"### {f.probe_id} — {f.name} (`{f.status}`)")
        lines.append("")
        lines.append(f"- Summary: {sanitize_untrusted_text(f.summary, max_len=320)}")
        if f.evidence:
            evidence_json = json.dumps(
                redactor.redact_obj(f.evidence), ensure_ascii=False, sort_keys=True
            )
            lines.append(f"- Evidence: {_md_code_span(evidence_json)}")
        lines.append("")

    methodology_lines = [
        "## Methodology & Neutrality Notice",
        "",
        f"- **Self-proving baseline policy**: {SELF_PROVING_DISCLAIMER_ZH}",
        "- **Strong-evidence allowlist (`Confirmed Anomaly`)**: Strictly limited to `D6` (long-context middle truncation + self-calibrated usage reconciliation), `D7` (E-item unrequested cache write billing), `D1` on OpenAI protocols with OpenAI GPT/o-series models (`gpt-4o*`, `gpt-4.1*`, `gpt-5*`, `gpt-6*`, `o1*`, `o3*`, `o4*`; local tokenizer `prompt_tokens` recount / conservative heuristic bound), and `D3` (documented parameter/error rules).",
        "- **Evidence outcomes**: Reports emit `Confirmed Anomaly`, `Suspicious`, `No Anomaly Observed`, or `Inconclusive` (when no decisive probe completed or evidence is insufficient), with `Informational` reserved for non-gating observations (`D4`). Pure black-box testing cannot prove 100% model equivalence (arXiv:2504.04715), so binary authenticity claims are never made.",
        "- **Zero telemetry & key/proxy behavior**: RelayCheck makes zero uploads to SteadyGateway; API keys are read from `--api-key-env` in local memory, sent only in authentication headers addressed to `--base-url` (cross-origin redirects blocked; non-loopback requests follow system/environment proxy settings, and `https://` is recommended because `http://` sends credentials in cleartext), and masked (`[REDACTED]`) across all outputs.",
        "",
    ]
    static_copy.extend(methodology_lines)
    lines.extend(methodology_lines)

    _assert_tool_copy_clean(static_copy)
    return redactor.redact_text("\n".join(lines))


def render_raw_json(report: AuditReport, redactor: SecretRedactor) -> str:
    static_copy: List[str] = [
        "relay-check.v1",
        "steadygateway-relay-check",
        SELF_PROVING_DISCLAIMER_ZH,
        report.verdict,
        *CONFIRMED_ANOMALY_ALLOWLIST,
    ]
    for f in report.findings:
        static_copy.extend((f.probe_id, f.name, f.status))
    for item in report.not_tested:
        static_copy.extend((item.probe_id, item.name))
    _assert_tool_copy_clean(static_copy)

    payload: Dict[str, Any] = {
        "schema_version": "relay-check.v1",
        "tool": "steadygateway-relay-check",
        "version": report.tool_version,
        "timestamp_utc": report.timestamp_utc,
        "mode": report.mode,
        "protocol": report.protocol,
        "model": report.model,
        "base_url": report.base_url,
        "api_key_env": report.api_key_env,
        "api_key_masked": REDACTED_TOKEN,
        "threshold_tokens": report.threshold_tokens,
        "seed": report.seed,
        "baseline_policy": SELF_PROVING_DISCLAIMER_ZH,
        "confirmed_anomaly_allowlist": list(CONFIRMED_ANOMALY_ALLOWLIST),
        "verdict": report.verdict,
        "budget_exceeded": report.budget_exceeded,
        "budget": report.budget,
        "probes": [
            {
                "probe_id": f.probe_id,
                "name": f.name,
                "status": f.status,
                "summary": f.summary,
                "evidence": f.evidence,
            }
            for f in report.findings
        ],
        "not_tested": [
            {
                "probe_id": item.probe_id,
                "name": item.name,
                "reason": item.reason,
            }
            for item in report.not_tested
        ],
    }
    scrubbed_obj = redactor.redact_obj(payload)
    return json.dumps(scrubbed_obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
