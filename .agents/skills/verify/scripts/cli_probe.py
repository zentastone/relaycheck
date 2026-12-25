#!/usr/bin/env python3
"""Local loopback CLI verification driver for SteadyGateway Relay Check.

Runs `python3 -m relay_check` as a real subprocess against an ephemeral
`127.0.0.1:0` `FakeRelayServer` (zero outbound network calls, zero external
dependencies, Python >= 3.8 stdlib only), re-reads `raw.json` and `verdict.md`
from disk, and checks output contracts and secret redaction.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
from typing import Dict, List, Optional, Tuple


SYNTHETIC_ENV_NAME = "VERIFY_FAKE_RELAY_TOKEN"
SYNTHETIC_TOKEN_VALUE = "relaycheck-verify-synthetic-token-001"
FIXED_SEED = "20260401"


def _ensure_repo_on_path(repo_root: Path) -> None:
    repo_str = str(repo_root.resolve())
    if repo_str not in sys.path:
        sys.path.insert(0, repo_str)


def _run_cli(
    repo_root: Path,
    args: List[str],
    out_dir: Path,
    *,
    token_value: str = SYNTHETIC_TOKEN_VALUE,
) -> Tuple[int, str, str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPATH"] = str(repo_root.resolve())
    env[SYNTHETIC_ENV_NAME] = token_value
    proc = subprocess.run(
        [sys.executable, "-m", "relay_check"] + args + ["--out", str(out_dir)],
        cwd=str(repo_root),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _save_case_evidence(
    evidence_case_dir: Path,
    *,
    cmd_desc: str,
    rc: int,
    stdout: str,
    stderr: str,
    out_dir: Path,
) -> None:
    evidence_case_dir.mkdir(parents=True, exist_ok=True)
    (evidence_case_dir / "meta.json").write_text(
        json.dumps({"command": cmd_desc, "exit_code": rc}, indent=2) + "\n",
        encoding="utf-8",
    )
    (evidence_case_dir / "stdout.txt").write_text(stdout, encoding="utf-8")
    (evidence_case_dir / "stderr.txt").write_text(stderr, encoding="utf-8")
    for name in ("raw.json", "verdict.md"):
        src = out_dir / name
        if src.is_file():
            shutil.copy2(src, evidence_case_dir / name)


def _assert_redacted(token: str, stdout: str, stderr: str, raw_text: str, md_text: str) -> Optional[str]:
    if token in stdout:
        return "synthetic token leaked in stdout"
    if token in stderr:
        return "synthetic token leaked in stderr"
    if token in raw_text:
        return "synthetic token leaked in raw.json"
    if token in md_text:
        return "synthetic token leaked in verdict.md"
    return None


def _run_case(
    case_id: str,
    repo_root: Path,
    scratch_dir: Path,
    evidence_dir: Path,
) -> Tuple[bool, str]:
    _ensure_repo_on_path(repo_root)
    from relay_check.fake_relay import FakeRelayServer

    out_dir = scratch_dir / case_id
    ev_dir = evidence_dir / "cli_cases" / case_id

    if case_id in (
        "cli_quick_anthropic_clean",
        "cli_quick_openai_chat_clean",
        "cli_quick_openai_responses_clean",
    ):
        proto_map = {
            "cli_quick_anthropic_clean": ("anthropic", "claude-sonnet-4-5"),
            "cli_quick_openai_chat_clean": ("openai-chat", "gpt-5.4"),
            "cli_quick_openai_responses_clean": ("openai-responses", "gpt-5.4"),
        }
        proto, model = proto_map[case_id]
        with FakeRelayServer(mode="official_clean", truncation_threshold=1500) as relay:
            cli_args = [
                "quick",
                "--base-url", relay.base_url,
                "--api-key-env", SYNTHETIC_ENV_NAME,
                "--protocol", proto,
                "--model", model,
                "--budget-usd", "1.0",
                "--seed", FIXED_SEED,
                "-y",
            ]
            rc, stdout, stderr = _run_cli(repo_root, cli_args, out_dir)
        _save_case_evidence(ev_dir, cmd_desc="python3 -m relay_check " + " ".join(cli_args), rc=rc, stdout=stdout, stderr=stderr, out_dir=out_dir)
        if rc != 0:
            return False, f"expected exit 0, got {rc}: {stderr.strip()}"
        raw_path = out_dir / "raw.json"
        md_path = out_dir / "verdict.md"
        if not raw_path.is_file() or not md_path.is_file():
            return False, "missing raw.json or verdict.md"
        raw_text = raw_path.read_text(encoding="utf-8")
        md_text = md_path.read_text(encoding="utf-8")
        raw = json.loads(raw_text)
        if raw.get("verdict") != "No Anomaly Observed":
            return False, f"expected verdict 'No Anomaly Observed', got {raw.get('verdict')!r}"
        not_tested_ids = {item.get("probe_id") for item in raw.get("not_tested", [])}
        if "D6" not in not_tested_ids:
            return False, f"expected D6 in not_tested for quick mode, got {sorted(not_tested_ids)}"
        leak = _assert_redacted(SYNTHETIC_TOKEN_VALUE, stdout, stderr, raw_text, md_text)
        if leak:
            return False, leak
        return True, f"rc=0 verdict={raw['verdict']} probes={len(raw.get('probes', []))} protocol={proto}"

    if case_id == "cli_check_openai_responses_clean":
        with FakeRelayServer(mode="official_clean", truncation_threshold=1500) as relay:
            cli_args = [
                "check",
                "--base-url", relay.base_url,
                "--api-key-env", SYNTHETIC_ENV_NAME,
                "--protocol", "openai-responses",
                "--model", "gpt-5.4",
                "--threshold", "1500",
                "--budget-usd", "5.0",
                "--seed", FIXED_SEED,
                "-y",
            ]
            rc, stdout, stderr = _run_cli(repo_root, cli_args, out_dir)
        _save_case_evidence(ev_dir, cmd_desc="python3 -m relay_check " + " ".join(cli_args), rc=rc, stdout=stdout, stderr=stderr, out_dir=out_dir)
        if rc != 0:
            return False, f"expected exit 0, got {rc}: {stderr.strip()}"
        raw_text = (out_dir / "raw.json").read_text(encoding="utf-8")
        md_text = (out_dir / "verdict.md").read_text(encoding="utf-8")
        raw = json.loads(raw_text)
        if raw.get("verdict") != "No Anomaly Observed":
            return False, f"expected 'No Anomaly Observed', got {raw.get('verdict')!r}"
        probe_ids = {p.get("probe_id") for p in raw.get("probes", [])}
        if "D6" not in probe_ids:
            return False, f"expected D6 in probes for check mode, got {sorted(probe_ids)}"
        leak = _assert_redacted(SYNTHETIC_TOKEN_VALUE, stdout, stderr, raw_text, md_text)
        if leak:
            return False, leak
        return True, f"rc=0 verdict={raw['verdict']} probes={sorted(probe_ids)}"

    if case_id == "cli_check_anthropic_truncation":
        with FakeRelayServer(mode="long_context_truncation", truncation_threshold=1500) as relay:
            cli_args = [
                "check",
                "--base-url", relay.base_url,
                "--api-key-env", SYNTHETIC_ENV_NAME,
                "--protocol", "anthropic",
                "--model", "claude-sonnet-4-5",
                "--threshold", "1500",
                "--budget-usd", "5.0",
                "--seed", FIXED_SEED,
                "-y",
            ]
            rc, stdout, stderr = _run_cli(repo_root, cli_args, out_dir)
        _save_case_evidence(ev_dir, cmd_desc="python3 -m relay_check " + " ".join(cli_args), rc=rc, stdout=stdout, stderr=stderr, out_dir=out_dir)
        if rc != 0:
            return False, f"expected exit 0, got {rc}: {stderr.strip()}"
        raw_text = (out_dir / "raw.json").read_text(encoding="utf-8")
        md_text = (out_dir / "verdict.md").read_text(encoding="utf-8")
        raw = json.loads(raw_text)
        if raw.get("verdict") != "Confirmed Anomaly":
            return False, f"expected 'Confirmed Anomaly', got {raw.get('verdict')!r}"
        d6 = [p for p in raw.get("probes", []) if p.get("probe_id") == "D6"]
        if not d6 or d6[0].get("status") != "Confirmed Anomaly":
            return False, f"expected D6 Confirmed Anomaly, got {d6!r}"
        leak = _assert_redacted(SYNTHETIC_TOKEN_VALUE, stdout, stderr, raw_text, md_text)
        if leak:
            return False, leak
        return True, "rc=0 verdict=Confirmed Anomaly D6=Confirmed Anomaly"

    if case_id == "cli_quick_anthropic_cache_write":
        with FakeRelayServer(mode="forced_cache_write", truncation_threshold=1500) as relay:
            cli_args = [
                "quick",
                "--base-url", relay.base_url,
                "--api-key-env", SYNTHETIC_ENV_NAME,
                "--protocol", "anthropic",
                "--model", "claude-sonnet-4-5",
                "--budget-usd", "1.0",
                "--seed", FIXED_SEED,
                "-y",
            ]
            rc, stdout, stderr = _run_cli(repo_root, cli_args, out_dir)
        _save_case_evidence(ev_dir, cmd_desc="python3 -m relay_check " + " ".join(cli_args), rc=rc, stdout=stdout, stderr=stderr, out_dir=out_dir)
        if rc != 0:
            return False, f"expected exit 0, got {rc}: {stderr.strip()}"
        raw_text = (out_dir / "raw.json").read_text(encoding="utf-8")
        md_text = (out_dir / "verdict.md").read_text(encoding="utf-8")
        raw = json.loads(raw_text)
        if raw.get("verdict") != "Confirmed Anomaly":
            return False, f"expected 'Confirmed Anomaly', got {raw.get('verdict')!r}"
        d7 = [p for p in raw.get("probes", []) if p.get("probe_id") == "D7"]
        if not d7 or d7[0].get("status") != "Confirmed Anomaly":
            return False, f"expected D7 Confirmed Anomaly, got {d7!r}"
        leak = _assert_redacted(SYNTHETIC_TOKEN_VALUE, stdout, stderr, raw_text, md_text)
        if leak:
            return False, leak
        return True, "rc=0 verdict=Confirmed Anomaly D7=Confirmed Anomaly"

    if case_id == "cli_quick_redaction_on_error":
        with FakeRelayServer(mode="echo_secret_in_error", truncation_threshold=1500) as relay:
            cli_args = [
                "quick",
                "--base-url", relay.base_url,
                "--api-key-env", SYNTHETIC_ENV_NAME,
                "--protocol", "anthropic",
                "--model", "claude-sonnet-4-5",
                "--budget-usd", "1.0",
                "--seed", FIXED_SEED,
                "-y",
            ]
            rc, stdout, stderr = _run_cli(repo_root, cli_args, out_dir)
        _save_case_evidence(ev_dir, cmd_desc="python3 -m relay_check " + " ".join(cli_args), rc=rc, stdout=stdout, stderr=stderr, out_dir=out_dir)
        raw_path = out_dir / "raw.json"
        md_path = out_dir / "verdict.md"
        if not raw_path.is_file() or not md_path.is_file():
            return False, "missing raw.json or verdict.md on echo_secret_in_error"
        raw_text = raw_path.read_text(encoding="utf-8")
        md_text = md_path.read_text(encoding="utf-8")
        leak = _assert_redacted(SYNTHETIC_TOKEN_VALUE, stdout, stderr, raw_text, md_text)
        if leak:
            return False, leak
        return True, f"rc={rc} synthetic token redacted across stdout/stderr/raw.json/verdict.md"

    if case_id == "cli_quick_closed_port_inconclusive":
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        closed_port = sock.getsockname()[1]
        sock.close()
        cli_args = [
            "quick",
            "--base-url", f"http://127.0.0.1:{closed_port}",
            "--api-key-env", SYNTHETIC_ENV_NAME,
            "--protocol", "anthropic",
            "--timeout", "1.0",
            "--seed", FIXED_SEED,
            "-y",
        ]
        rc, stdout, stderr = _run_cli(repo_root, cli_args, out_dir)
        _save_case_evidence(ev_dir, cmd_desc="python3 -m relay_check " + " ".join(cli_args), rc=rc, stdout=stdout, stderr=stderr, out_dir=out_dir)
        if rc != 1:
            return False, f"expected exit 1 on closed loopback port, got {rc}"
        raw_path = out_dir / "raw.json"
        if not raw_path.is_file():
            return False, "expected raw.json to be written on Inconclusive transport failure"
        raw = json.loads(raw_path.read_text(encoding="utf-8"))
        if raw.get("verdict") != "Inconclusive":
            return False, f"expected verdict 'Inconclusive', got {raw.get('verdict')!r}"
        return True, "rc=1 verdict=Inconclusive raw.json written"

    return False, f"unknown case_id: {case_id}"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run local loopback CLI probe case.")
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--scratch-dir", required=True)
    parser.add_argument("--evidence-dir", required=True)
    parser.add_argument("--case", required=True)
    args = parser.parse_args(argv)

    ok, detail = _run_case(
        args.case,
        Path(args.repo_root),
        Path(args.scratch_dir),
        Path(args.evidence_dir),
    )
    status = "PASS" if ok else "FAIL"
    print(f"{status} {args.case}: {detail}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
