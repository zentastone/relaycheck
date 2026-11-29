"""CLI entrypoint for SteadyGateway Relay Check (`quick` and `check` modes)."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import math
import os
from pathlib import Path
import sys
from typing import List, Optional, TextIO

from . import __version__
from .budget import BudgetTracker
from .probes import run_suite
from .redact import SecretRedactor
from .transport import SUPPORTED_PROTOCOLS, RelayTransport
from .verdict import (
    AuditReport,
    compute_verdict,
    render_raw_json,
    render_terminal_summary,
    render_verdict_markdown,
)

DEFAULT_MODELS = {
    "anthropic": "claude-sonnet-4-5",
    "openai-chat": "gpt-5.4",
    "openai-responses": "gpt-5.4",
}

DEFAULT_BUDGET_USD = {
    "quick": 1.00,
    "check": 5.00,
}


def _add_shared_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--base-url",
        required=True,
        help="Target relay base URL (e.g. https://relay.example.com or http://127.0.0.1:8080).",
    )
    parser.add_argument(
        "--api-key-env",
        default="RELAY_API_KEY",
        help="Environment variable name holding the relay API key (default: RELAY_API_KEY). Never written to disk.",
    )
    parser.add_argument(
        "--protocol",
        choices=SUPPORTED_PROTOCOLS,
        default="anthropic",
        help="Wire protocol to audit: anthropic | openai-chat | openai-responses (default: anthropic).",
    )
    parser.add_argument(
        "--model",
        default=None,
        help="Target model identifier (defaults to protocol flagship baseline if omitted).",
    )
    parser.add_argument(
        "--budget-usd",
        type=float,
        default=None,
        help=(
            "Estimated official-price USD stop threshold (default: $1.00 quick, $5.00 check). "
            "Pre-check blocks new requests and post-response accounting skips remaining probes "
            "once reached; the final executed request or actual provider bill can still exceed it."
        ),
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=200_000,
        help="Token threshold for D6 long-context truncation control (default: 200000).",
    )
    parser.add_argument(
        "--out",
        default="./relay-check-out",
        help="Directory where redacted verdict.md and raw.json are written (default: ./relay-check-out).",
    )
    parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="Skip interactive pre-flight cost confirmation prompt.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=None,
        help="Optional integer seed for reproducible dynamic task generation (default: UTC YYYYMMDD).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Per-request HTTP timeout in seconds (default: 30).",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sg-relay-check",
        description=(
            "SteadyGateway Relay Check — open-source self-proving protocol diagnostics for LLM API relays "
            "(no official baseline dependency; MVP modes: quick, check; zero telemetry upload)."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="mode", required=True)

    quick_p = subparsers.add_parser(
        "quick",
        help="Fast harness check (D1, D3, D4 informational, D5 dynamic tasks, D7 E-item; skips D6).",
    )
    _add_shared_flags(quick_p)

    check_p = subparsers.add_parser(
        "check",
        help="Full self-proving MVP audit (adds D6 long-context >threshold truncation control; D2/D8 Phase 2).",
    )
    _add_shared_flags(check_p)

    return parser


def main(
    argv: Optional[List[str]] = None,
    *,
    stdin: Optional[TextIO] = None,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
) -> int:
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    err_stream = stderr if stderr is not None else sys.stderr

    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    env_name = (args.api_key_env or "").strip()
    if not env_name:
        print("Error: --api-key-env must be a non-empty environment variable name.", file=err_stream)
        return 2

    raw_api_key = os.environ.get(env_name, "").strip()
    redactor = SecretRedactor([raw_api_key] if raw_api_key else [])

    if not raw_api_key:
        print(
            redactor.redact_text(
                f"Error: environment variable {env_name!r} is unset or empty. "
                f"Export your key first (e.g. export {env_name}=...) so secrets stay out of argv and disk."
            ),
            file=err_stream,
        )
        return 2

    if args.threshold < 100:
        print("Error: --threshold must be >= 100 tokens.", file=err_stream)
        return 2

    if not math.isfinite(args.timeout) or args.timeout <= 0:
        print("Error: --timeout must be a finite number greater than 0.", file=err_stream)
        return 2

    budget_usd = (
        args.budget_usd if args.budget_usd is not None else DEFAULT_BUDGET_USD[args.mode]
    )
    if not math.isfinite(budget_usd) or budget_usd <= 0:
        print("Error: --budget-usd must be a finite number greater than 0.", file=err_stream)
        return 2

    model = args.model or DEFAULT_MODELS[args.protocol]
    now = datetime.now(timezone.utc)
    seed = args.seed if args.seed is not None else int(now.strftime("%Y%m%d"))

    try:
        budget = BudgetTracker(budget_usd=budget_usd, model=model, protocol=args.protocol)
        transport = RelayTransport(
            base_url=args.base_url,
            api_key=raw_api_key,
            protocol=args.protocol,
            model=model,
            budget=budget,
            redactor=redactor,
            timeout_sec=args.timeout,
        )
    except Exception as exc:
        print(f"Error: {redactor.redact_text(str(exc))}", file=err_stream)
        return 2

    if not args.yes:
        est_note = "~$0.01–$0.35" if args.mode == "quick" else "~$0.50–$3.00"
        print(
            redactor.redact_text(
                f"Pre-flight: mode={args.mode}, protocol={args.protocol}, model={model}, "
                f"target={transport.safe_base_url}, estimated_official_cost={est_note}, "
                f"budget_stop_threshold=${budget_usd:.4f} USD "
                "(estimated pre-check + post-response stop; final request or provider bill may exceed; zero telemetry upload). "
                "Proceed? [y/N]: "
            ),
            end="",
            flush=True,
            file=out_stream,
        )
        answer = in_stream.readline().strip().lower()
        if answer not in ("y", "yes"):
            print("Aborted by user before sending any requests.", file=err_stream)
            return 1

    try:
        findings, not_tested = run_suite(
            transport,
            mode=args.mode,
            threshold_tokens=args.threshold,
            seed=seed,
        )
        verdict, guarded_findings = compute_verdict(
            findings, protocol=args.protocol, model=model
        )

        report = AuditReport(
            tool_version=__version__,
            timestamp_utc=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            mode=args.mode,
            protocol=args.protocol,
            model=model,
            base_url=transport.safe_base_url,
            api_key_env=env_name,
            threshold_tokens=args.threshold,
            seed=seed,
            verdict=verdict,
            findings=guarded_findings,
            not_tested=not_tested,
            budget=budget.to_dict(),
            budget_exceeded=budget.exceeded,
        )

        out_dir = Path(args.out)
        out_dir.mkdir(parents=True, exist_ok=True)
        verdict_md_path = out_dir / "verdict.md"
        raw_json_path = out_dir / "raw.json"

        verdict_md_path.write_text(render_verdict_markdown(report, redactor), encoding="utf-8")
        raw_json_path.write_text(render_raw_json(report, redactor), encoding="utf-8")

        summary_text = render_terminal_summary(report, redactor)
        print(summary_text, file=out_stream)
        print(
            redactor.redact_text(
                f"Artifacts written: {verdict_md_path} , {raw_json_path}"
            ),
            file=out_stream,
        )
        probe_failures = [
            item
            for item in not_tested
            if item.reason.startswith(("Transport error", "Blocked disallowed egress"))
        ]
        for item in probe_failures:
            print(
                redactor.redact_text(f"Warning ({item.probe_id}): {item.reason}"),
                file=err_stream,
            )
        if not guarded_findings and probe_failures and not budget.exceeded:
            return 1
        return 0
    except Exception as exc:
        print(f"Error: {redactor.redact_text(str(exc))}", file=err_stream)
        return 1
