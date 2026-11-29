"""SteadyGateway Relay Check — self-proving protocol-level LLM API relay diagnostics."""

from .verdict import (
    SELF_PROVING_DISCLAIMER_EN,
    SELF_PROVING_DISCLAIMER_ZH,
    AuditReport,
    ProbeFinding,
    ProbeStatus,
    VerdictLevel,
    compute_verdict,
    is_confirmed_anomaly_allowed,
    render_terminal_summary,
    render_verdict_markdown,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "SELF_PROVING_DISCLAIMER_ZH",
    "SELF_PROVING_DISCLAIMER_EN",
    "VerdictLevel",
    "ProbeStatus",
    "ProbeFinding",
    "AuditReport",
    "is_confirmed_anomaly_allowed",
    "compute_verdict",
    "render_verdict_markdown",
    "render_terminal_summary",
]
