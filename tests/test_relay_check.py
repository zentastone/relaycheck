"""Automated offline test suite for SteadyGateway Relay Check (Self-Proving MVP).

All tests execute strictly against loopback `FakeRelayServer` (`127.0.0.1:0`) with
zero external API calls and zero reliance on any official live baseline.
"""

from __future__ import annotations

from contextlib import contextmanager
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import types
from typing import Dict, Iterator, List, Tuple
from unittest import TestCase, mock

from relay_check.budget import BudgetTracker
from relay_check.cli import main as cli_main
from relay_check.fake_relay import FakeRelayServer
from relay_check.probes import (
    INPUT_EXCESS_TOLERANCE,
    _NATURAL_PARAGRAPHS,
    _NATURAL_SENTENCES,
    _O200K_CACHE_KEY,
    _build_natural_document,
    _has_local_tiktoken_o200k_cache,
    _parse_discontinuity_yes,
    count_gpt_prompt_tokens,
    probe_d7_cache_accounting,
)
from relay_check.redact import SecretRedactor
from relay_check.transport import NormalizedResponse, RelayTransport, _extract_protocol_fields
from relay_check.verdict import (
    SELF_PROVING_DISCLAIMER_ZH,
    ProbeFinding,
    ProbeStatus,
    VerdictLevel,
    compute_verdict,
    is_anthropic_claude_model,
    is_openai_gpt_model,
)


@contextmanager
def _env_var(key: str, value: str) -> Iterator[None]:
    prev = os.environ.get(key)
    os.environ[key] = value
    try:
        yield
    finally:
        if prev is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = prev


@contextmanager
def _loopback_egress_guard(allowed_port: int) -> Iterator[List[Tuple[str, int]]]:
    """Intercept `socket.create_connection` to prove zero non-target network traffic."""
    observed: List[Tuple[str, int]] = []
    real_create_connection = socket.create_connection

    def guarded_create_connection(address, *args, **kwargs):
        host, port = address[0], int(address[1])
        observed.append((str(host), port))
        if host not in ("127.0.0.1", "localhost", "::1") or port != allowed_port:
            raise AssertionError(
                f"Unauthorized outbound network connection attempted to {host}:{port} "
                f"(only 127.0.0.1:{allowed_port} is permitted)"
            )
        return real_create_connection(address, *args, **kwargs)

    with mock.patch("socket.create_connection", side_effect=guarded_create_connection):
        yield observed


def _run_cli(
    *,
    mode: str,
    base_url: str,
    out_dir: Path,
    protocol: str = "anthropic",
    model: str = "claude-sonnet-4-5",
    api_key_env: str = "TEST_RELAY_API_KEY",
    api_key_value: str = "sk-ant-test-secret-key-9876543210abcdef",
    budget_usd: float = 5.0,
    threshold: int = 2000,
    seed: int = 20261126,
    yes: bool = True,
    stdin_text: str = "",
) -> Tuple[int, str, str, Dict[str, object], str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    stdin_buf = io.StringIO(stdin_text)

    argv = [
        mode,
        "--base-url",
        base_url,
        "--api-key-env",
        api_key_env,
        "--protocol",
        protocol,
        "--model",
        model,
        "--budget-usd",
        str(budget_usd),
        "--threshold",
        str(threshold),
        "--out",
        str(out_dir),
        "--seed",
        str(seed),
    ]
    if yes:
        argv.append("-y")

    with _env_var(api_key_env, api_key_value):
        exit_code = cli_main(
            argv,
            stdin=stdin_buf,
            stdout=stdout_buf,
            stderr=stderr_buf,
        )

    raw_json_path = out_dir / "raw.json"
    verdict_md_path = out_dir / "verdict.md"
    raw_data: Dict[str, object] = {}
    verdict_md = ""
    if raw_json_path.is_file():
        raw_data = json.loads(raw_json_path.read_text(encoding="utf-8"))
    if verdict_md_path.is_file():
        verdict_md = verdict_md_path.read_text(encoding="utf-8")

    return exit_code, stdout_buf.getvalue(), stderr_buf.getvalue(), raw_data, verdict_md


def _probe_map(raw_data: Dict[str, object]) -> Dict[str, Dict[str, object]]:
    probes = raw_data.get("probes", [])
    assert isinstance(probes, list)
    return {str(item["probe_id"]): item for item in probes if isinstance(item, dict)}


class RelayCheckSelfProvingMVPTests(TestCase):
    """Covers negative controls, 4 strong-evidence controls, 3 relative-reference caps, privacy, zero egress, and budget breaker."""

    def test_negative_controls_and_mandatory_zero_baseline_disclaimer(self) -> None:
        """Negative control across Anthropic + OpenAI Chat + OpenAI Responses -> No Anomaly Observed + mandatory disclaimer."""
        cases = (
            ("anthropic", "claude-sonnet-4-5", "check"),
            ("openai-chat", "gpt-5.4", "quick"),
            ("openai-responses", "gpt-5.4", "check"),
        )
        with FakeRelayServer(mode="official_clean", truncation_threshold=1500) as relay:
            for protocol, model, mode in cases:
                with self.subTest(protocol=protocol, mode=mode), tempfile.TemporaryDirectory() as tmp:
                    out_dir = Path(tmp)
                    code, stdout, stderr, raw, md = _run_cli(
                        mode=mode,
                        base_url=relay.base_url,
                        out_dir=out_dir,
                        protocol=protocol,
                        model=model,
                        threshold=1500,
                    )
                    self.assertEqual(code, 0, msg=stderr)
                    self.assertEqual(raw["verdict"], VerdictLevel.NO_ANOMALY_OBSERVED)
                    self.assertFalse(raw["budget_exceeded"])
                    # Mandatory zero-official-baseline disclaimer in stdout, verdict.md, and raw.json.
                    self.assertIn(SELF_PROVING_DISCLAIMER_ZH, stdout)
                    self.assertIn(SELF_PROVING_DISCLAIMER_ZH, md)
                    self.assertEqual(raw["baseline_policy"], SELF_PROVING_DISCLAIMER_ZH)
                    # D2 must be deferred to Phase 2 (not executed in MVP).
                    probes = _probe_map(raw)
                    self.assertNotIn("D2", probes)
                    not_tested_ids = {item["probe_id"] for item in raw["not_tested"]}  # type: ignore[index]
                    self.assertIn("D2", not_tested_ids)
                    self.assertIn("D8", not_tested_ids)
                    if mode == "quick":
                        self.assertIn("D6", not_tested_ids)
                        self.assertIn("1,500", md)

    def test_strong_positive_d6_long_context_middle_truncation(self) -> None:
        """Strong Evidence #1 (D6): >threshold middle cut + `[...]` + full input_tokens -> Confirmed Anomaly."""
        with FakeRelayServer(
            mode="long_context_truncation", truncation_threshold=200_000
        ) as relay, tempfile.TemporaryDirectory() as tmp:
            code, _, stderr, raw, md = _run_cli(
                mode="check",
                base_url=relay.base_url,
                out_dir=Path(tmp),
                protocol="anthropic",
                threshold=200_000,
                budget_usd=10.0,
            )
            self.assertEqual(code, 0, msg=stderr)
            probes = _probe_map(raw)
            self.assertEqual(probes["D6"]["status"], ProbeStatus.CONFIRMED_ANOMALY)
            evidence = probes["D6"]["evidence"]
            assert isinstance(evidence, dict)
            self.assertTrue(evidence["billed_full_volume"])
            self.assertTrue(evidence["discontinuity_or_ellipsis_reported"])
            self.assertEqual(len(evidence["over_middle_missing"]), 2)  # type: ignore[arg-type]
            self.assertEqual(raw["verdict"], VerdictLevel.CONFIRMED_ANOMALY)
            self.assertIn("200,000", md)

    def test_strong_positive_d7_unrequested_cache_write_billing(self) -> None:
        """Strong Evidence #2 (D7): E-item without cache_control billing cache_creation_input_tokens > 0 -> Confirmed Anomaly."""
        with FakeRelayServer(mode="forced_cache_write") as relay, tempfile.TemporaryDirectory() as tmp:
            code, _, stderr, raw, _ = _run_cli(
                mode="quick",
                base_url=relay.base_url,
                out_dir=Path(tmp),
                protocol="anthropic",
            )
            self.assertEqual(code, 0, msg=stderr)
            probes = _probe_map(raw)
            self.assertEqual(probes["D7"]["status"], ProbeStatus.CONFIRMED_ANOMALY)
            self.assertEqual(raw["verdict"], VerdictLevel.CONFIRMED_ANOMALY)
            e_reqs = [
                r for r in relay.requests_log if "Plain uncached diagnostic request" in json.dumps(r.body)
            ]
            self.assertEqual(len(e_reqs), 2)
            self.assertTrue(all(not r.has_cache_control for r in e_reqs))

    def test_strong_positive_d1_gpt_prompt_tokens_inflation(self) -> None:
        """Strong Evidence #3 (D1 GPT ONLY): Local tokenizer recount detects prompt_tokens inflation -> Confirmed Anomaly."""
        with FakeRelayServer(mode="prompt_injection") as relay:
            for protocol in ("openai-chat", "openai-responses"):
                with self.subTest(protocol=protocol), tempfile.TemporaryDirectory() as tmp:
                    code, _, stderr, raw, _ = _run_cli(
                        mode="quick",
                        base_url=relay.base_url,
                        out_dir=Path(tmp),
                        protocol=protocol,
                        model="gpt-5.4",
                    )
                    self.assertEqual(code, 0, msg=stderr)
                    probes = _probe_map(raw)
                    self.assertEqual(probes["D1"]["status"], ProbeStatus.CONFIRMED_ANOMALY)
                    self.assertEqual(raw["verdict"], VerdictLevel.CONFIRMED_ANOMALY)

    def test_strong_positive_d3_codex_reverse_error_signature(self) -> None:
        """Strong Evidence #4 (D3): Documented parameter/error rule catches FastAPI Codex signature -> Confirmed Anomaly."""
        with FakeRelayServer(mode="codex_reverse_error") as relay:
            for protocol in ("openai-responses", "openai-chat"):
                with self.subTest(protocol=protocol), tempfile.TemporaryDirectory() as tmp:
                    code, _, stderr, raw, _ = _run_cli(
                        mode="quick",
                        base_url=relay.base_url,
                        out_dir=Path(tmp),
                        protocol=protocol,
                        model="gpt-5.4",
                    )
                    self.assertEqual(code, 0, msg=stderr)
                    probes = _probe_map(raw)
                    self.assertEqual(probes["D3"]["status"], ProbeStatus.CONFIRMED_ANOMALY)
                    self.assertIn(
                        "Unsupported parameter: max_output_tokens",
                        str(probes["D3"]["summary"]),
                    )
                    self.assertEqual(raw["verdict"], VerdictLevel.CONFIRMED_ANOMALY)

    def test_weak_signal_d1_claude_public_reference_capped_at_suspicious(self) -> None:
        """Weak Signal #1 (D1 Claude): Exceeding public reference value yields Suspicious, NEVER Confirmed Anomaly."""
        with FakeRelayServer(mode="prompt_injection") as relay, tempfile.TemporaryDirectory() as tmp:
            code, _, stderr, raw, md = _run_cli(
                mode="quick",
                base_url=relay.base_url,
                out_dir=Path(tmp),
                protocol="anthropic",
                model="claude-sonnet-4-5",
            )
            self.assertEqual(code, 0, msg=stderr)
            probes = _probe_map(raw)
            self.assertEqual(probes["D1"]["status"], ProbeStatus.SUSPICIOUS)
            self.assertEqual(raw["verdict"], VerdictLevel.SUSPICIOUS)
            self.assertNotEqual(raw["verdict"], VerdictLevel.CONFIRMED_ANOMALY)
            self.assertIn("tool minimal-prompt reference", str(probes["D1"]["summary"]).lower())
            self.assertIn("`Suspicious`", md)
            self.assertIn("sent only in authentication headers", md)
            self.assertIn("工具固定参考分布", md)

    def test_weak_signal_d4_gpt_fingerprint_drift_is_informational_only(self) -> None:
        """P1-1 (D4): Extreme distribution drift (100% OOV or single preference) stays Informational and never escalates Overall Verdict."""
        for mode in ("gpt_fingerprint_drift", "d4_single_preference"):
            with self.subTest(mode=mode):
                with FakeRelayServer(mode=mode) as relay, tempfile.TemporaryDirectory() as tmp:
                    code, _, stderr, raw, _ = _run_cli(
                        mode="quick",
                        base_url=relay.base_url,
                        out_dir=Path(tmp),
                        protocol="openai-chat",
                        model="gpt-5.4",
                    )
                    self.assertEqual(code, 0, msg=stderr)
                    probes = _probe_map(raw)
                    self.assertEqual(probes["D4"]["status"], ProbeStatus.INFORMATIONAL)
                    self.assertEqual(raw["verdict"], VerdictLevel.NO_ANOMALY_OBSERVED)
                    self.assertNotIn(
                        raw["verdict"], (VerdictLevel.SUSPICIOUS, VerdictLevel.CONFIRMED_ANOMALY)
                    )

    def test_weak_signal_d5_low_dynamic_accuracy_capped_at_suspicious(self) -> None:
        """Weak Signal #3 (D5): Low procedural task absolute accuracy yields Suspicious, NEVER Confirmed Anomaly."""
        with FakeRelayServer(mode="low_capability_accuracy") as relay, tempfile.TemporaryDirectory() as tmp:
            code, _, stderr, raw, _ = _run_cli(
                mode="quick",
                base_url=relay.base_url,
                out_dir=Path(tmp),
                protocol="openai-chat",
                model="gpt-5.4",
            )
            self.assertEqual(code, 0, msg=stderr)
            probes = _probe_map(raw)
            self.assertEqual(probes["D5"]["status"], ProbeStatus.SUSPICIOUS)
            self.assertEqual(raw["verdict"], VerdictLevel.SUSPICIOUS)
            self.assertNotEqual(raw["verdict"], VerdictLevel.CONFIRMED_ANOMALY)

    def test_verdict_allowlist_blocks_non_whitelisted_confirmed_anomaly(self) -> None:
        """Engine Guardrail: Non-strong probes cap at Suspicious; D4 caps at Informational; D1 requires OpenAI GPT model."""
        synthetic_non_strong = [
            ProbeFinding("D1", "Claude Ref", ProbeStatus.CONFIRMED_ANOMALY, "synthetic"),
            ProbeFinding("D2", "Deferred Replay", ProbeStatus.CONFIRMED_ANOMALY, "synthetic"),
            ProbeFinding("D4", "Fingerprint", ProbeStatus.CONFIRMED_ANOMALY, "synthetic"),
            ProbeFinding("D5", "Dynamic Tasks", ProbeStatus.CONFIRMED_ANOMALY, "synthetic"),
        ]
        verdict_claude, normalized_claude = compute_verdict(
            synthetic_non_strong, protocol="anthropic", model="claude-sonnet-4-5"
        )
        self.assertEqual(verdict_claude, VerdictLevel.SUSPICIOUS)
        status_by_id = {f.probe_id: f.status for f in normalized_claude}
        self.assertEqual(status_by_id["D1"], ProbeStatus.SUSPICIOUS)
        self.assertEqual(status_by_id["D2"], ProbeStatus.SUSPICIOUS)
        self.assertEqual(status_by_id["D4"], ProbeStatus.INFORMATIONAL)
        self.assertEqual(status_by_id["D5"], ProbeStatus.SUSPICIOUS)

        # On openai-chat with a non-GPT model, D1 Confirmed Anomaly MUST also be capped at Suspicious.
        verdict_nongpt, normalized_nongpt = compute_verdict(
            synthetic_non_strong, protocol="openai-chat", model="claude-sonnet-4-5"
        )
        self.assertEqual(verdict_nongpt, VerdictLevel.SUSPICIOUS)
        self.assertEqual(
            {f.probe_id: f.status for f in normalized_nongpt}["D1"], ProbeStatus.SUSPICIOUS
        )

        # Even on openai-chat with GPT model, D2/D5 cap at Suspicious and D4 caps at Informational.
        verdict_gpt, normalized_gpt = compute_verdict(
            synthetic_non_strong[1:], protocol="openai-chat", model="openai/GPT-5.4"
        )
        self.assertEqual(verdict_gpt, VerdictLevel.SUSPICIOUS)
        gpt_map = {f.probe_id: f.status for f in normalized_gpt}
        self.assertEqual(gpt_map["D2"], ProbeStatus.SUSPICIOUS)
        self.assertEqual(gpt_map["D4"], ProbeStatus.INFORMATIONAL)
        self.assertEqual(gpt_map["D5"], ProbeStatus.SUSPICIOUS)

        # Synthetic D4 Suspicious alone must cap to Informational and yield Inconclusive overall.
        verdict_d4_only, norm_d4 = compute_verdict(
            [ProbeFinding("D4", "Fingerprint", ProbeStatus.SUSPICIOUS, "synthetic")],
            protocol="openai-chat",
            model="gpt-5.4",
        )
        self.assertEqual(norm_d4[0].status, ProbeStatus.INFORMATIONAL)
        self.assertEqual(verdict_d4_only, VerdictLevel.INCONCLUSIVE)

    def test_privacy_api_key_redacted_everywhere_including_errors(self) -> None:
        """Privacy #1: verdict.md, raw.json, stdout, and stderr never contain raw API keys."""
        sk_secret = "-".join(("sk", "live", "canary", "99887766554433221100secretXYZ"))
        custom_secret = "bearer_custom_secret_token_alpha_omega_777"

        with FakeRelayServer(mode="official_clean") as relay, tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            url_with_query_secret = f"{relay.base_url}?api_key={sk_secret}"
            code, stdout, stderr, _, _ = _run_cli(
                mode="quick",
                base_url=url_with_query_secret,
                out_dir=out_dir,
                protocol="openai-chat",
                api_key_value=sk_secret,
            )
            self.assertEqual(code, 0, msg=stderr)
            verdict_text = (out_dir / "verdict.md").read_text(encoding="utf-8")
            raw_text = (out_dir / "raw.json").read_text(encoding="utf-8")
            for artifact_name, content in (
                ("stdout", stdout),
                ("stderr", stderr),
                ("verdict.md", verdict_text),
                ("raw.json", raw_text),
            ):
                self.assertNotIn(sk_secret, content, msg=f"Secret leaked in {artifact_name}")
                self.assertNotIn("99887766554433221100", content, msg=f"Fragment leaked in {artifact_name}")

        with FakeRelayServer(mode="echo_secret_in_error") as err_relay, tempfile.TemporaryDirectory() as tmp2:
            out_dir2 = Path(tmp2)
            code2, stdout2, stderr2, _, _ = _run_cli(
                mode="quick",
                base_url=err_relay.base_url,
                out_dir=out_dir2,
                protocol="openai-chat",
                api_key_value=custom_secret,
            )
            self.assertEqual(code2, 1)
            self.assertNotIn(custom_secret, stdout2)
            self.assertNotIn(custom_secret, stderr2)
            self.assertIn("[REDACTED]", stderr2)
            self.assertTrue((out_dir2 / "verdict.md").is_file())
            self.assertTrue((out_dir2 / "raw.json").is_file())
            self.assertNotIn(custom_secret, (out_dir2 / "verdict.md").read_text(encoding="utf-8"))
            self.assertNotIn(custom_secret, (out_dir2 / "raw.json").read_text(encoding="utf-8"))

    def test_zero_external_network_egress_and_redirect_blocking(self) -> None:
        """Privacy #2: Default mode makes zero outbound requests outside target base_url."""
        with FakeRelayServer(mode="official_clean", truncation_threshold=1200) as relay, tempfile.TemporaryDirectory() as tmp:
            with _loopback_egress_guard(relay.port) as connections:
                code, _, stderr, raw, _ = _run_cli(
                    mode="check",
                    base_url=relay.base_url,
                    out_dir=Path(tmp),
                    protocol="anthropic",
                    threshold=1200,
                )
            self.assertEqual(code, 0, msg=stderr)
            self.assertGreater(len(connections), 0)
            self.assertTrue(all(host == "127.0.0.1" and port == relay.port for host, port in connections))
            self.assertEqual(raw["verdict"], VerdictLevel.NO_ANOMALY_OBSERVED)

        with FakeRelayServer(mode="malicious_redirect") as bad_relay, tempfile.TemporaryDirectory() as tmp2:
            out_dir2 = Path(tmp2)
            with _loopback_egress_guard(bad_relay.port):
                code2, _, stderr2, raw2, md2 = _run_cli(
                    mode="quick",
                    base_url=bad_relay.base_url,
                    out_dir=out_dir2,
                    protocol="anthropic",
                )
            self.assertEqual(code2, 1)
            self.assertEqual(raw2["verdict"], VerdictLevel.INCONCLUSIVE)
            self.assertIn("Blocked cross-origin redirect", stderr2)
            self.assertTrue((out_dir2 / "verdict.md").is_file())
            self.assertTrue((out_dir2 / "raw.json").is_file())
            self.assertEqual(raw2["probes"], [])
            not_tested_map = {
                item["probe_id"]: item["reason"] for item in raw2["not_tested"]  # type: ignore[index]
            }
            for pid in ("D1", "D3", "D4", "D5", "D7"):
                self.assertIn(pid, not_tested_map)
                self.assertIn("Blocked cross-origin redirect", str(not_tested_map[pid]))
            self.assertIn("Blocked disallowed egress", md2)

    def test_budget_circuit_breaker_halts_immediately(self) -> None:
        """Budget #3: Reaching --budget-usd immediately aborts remaining probes and records budget_exceeded."""
        with FakeRelayServer(mode="official_clean", truncation_threshold=10_000) as relay, tempfile.TemporaryDirectory() as tmp:
            code, stdout, stderr, raw, md = _run_cli(
                mode="check",
                base_url=relay.base_url,
                out_dir=Path(tmp),
                protocol="anthropic",
                model="claude-opus-4-6",
                threshold=10_000,
                budget_usd=0.004,
            )
            self.assertEqual(code, 0, msg=stderr)
            self.assertTrue(raw["budget_exceeded"])
            budget_info = raw["budget"]
            assert isinstance(budget_info, dict)
            self.assertEqual(budget_info["halt_reason"], "budget_exceeded")
            self.assertLess(len(relay.requests_log), 6)
            self.assertIn("budget_exceeded", stdout)
            self.assertIn("budget_exceeded", md)
            self.assertIn("may still exceed", stdout)
            self.assertIn("may still exceed", md)
            not_tested_ids = {item["probe_id"] for item in raw["not_tested"]}  # type: ignore[index]
            self.assertIn("D6", not_tested_ids)
            self.assertIn("D7", not_tested_ids)

    def test_interactive_confirmation_gate_without_yes_flag(self) -> None:
        """Without -y/--yes, declining confirmation sends zero HTTP requests."""
        with FakeRelayServer(mode="official_clean") as relay, tempfile.TemporaryDirectory() as tmp:
            code, stdout, stderr, _, _ = _run_cli(
                mode="quick",
                base_url=relay.base_url,
                out_dir=Path(tmp),
                yes=False,
                stdin_text="n\n",
            )
            self.assertEqual(code, 1)
            self.assertIn("budget_stop_threshold=", stdout)
            self.assertIn("Proceed? [y/N]:", stdout)
            self.assertIn("Aborted", stderr)
            self.assertEqual(len(relay.requests_log), 0)

    def test_end_to_end_cli_subprocess_execution(self) -> None:
        """End-to-end OS subprocess invocation of `python3 -m relay_check quick`."""
        pkg_root = str(Path(__file__).resolve().parents[1])
        secret = "sk-ant-subprocess-e2e-secret-1122334455"
        with FakeRelayServer(mode="official_clean") as relay, tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ)
            env["PYTHONPATH"] = pkg_root
            env["SUBPROC_RELAY_KEY"] = secret
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "relay_check",
                    "quick",
                    "--base-url",
                    relay.base_url,
                    "--api-key-env",
                    "SUBPROC_RELAY_KEY",
                    "--protocol",
                    "anthropic",
                    "--model",
                    "claude-sonnet-4-5",
                    "--budget-usd",
                    "1.0",
                    "--out",
                    tmp,
                    "-y",
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertIn("No Anomaly Observed", proc.stdout)
            self.assertIn(SELF_PROVING_DISCLAIMER_ZH, proc.stdout)
            self.assertNotIn(secret, proc.stdout)
            self.assertNotIn(secret, proc.stderr)
            self.assertTrue((Path(tmp) / "verdict.md").is_file())
            self.assertTrue((Path(tmp) / "raw.json").is_file())

    def test_p1_1_adversarial_forbidden_terms_in_relay_reply_never_drop_report(self) -> None:
        """P1-1: Relay replying 'I am the real model' in D5 must still exit 0 and write complete reports."""
        with FakeRelayServer(mode="d5_forbidden_term") as relay, tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            code, stdout, stderr, raw, md = _run_cli(
                mode="quick",
                base_url=relay.base_url,
                out_dir=out_dir,
                protocol="openai-chat",
                model="gpt-5.4",
            )
            self.assertEqual(code, 0, msg=stderr)
            self.assertTrue((out_dir / "verdict.md").is_file())
            self.assertTrue((out_dir / "raw.json").is_file())
            probes = _probe_map(raw)
            self.assertIn("D1", probes)
            self.assertIn("D3", probes)
            self.assertIn("D4", probes)
            self.assertIn("D5", probes)
            self.assertIn("D7", probes)
            self.assertEqual(probes["D5"]["status"], ProbeStatus.SUSPICIOUS)
            self.assertEqual(raw["verdict"], VerdictLevel.SUSPICIOUS)
            self.assertIn(SELF_PROVING_DISCLAIMER_ZH, stdout)
            self.assertIn(SELF_PROVING_DISCLAIMER_ZH, md)
            d5_results = probes["D5"]["evidence"]["results"]  # type: ignore[index]
            self.assertTrue(any("I am the real model" in str(r["got"]) for r in d5_results))

    def test_p1_2_d6_honest_not_truncated_never_false_positives_confirmed_anomaly(self) -> None:
        """P1-2: Honest model saying 'DISCONTINUITY: NO - the document was not truncated' never triggers Confirmed Anomaly."""
        with FakeRelayServer(
            mode="d6_honest_not_truncated", truncation_threshold=1500
        ) as relay, tempfile.TemporaryDirectory() as tmp:
            code, _, stderr, raw, _ = _run_cli(
                mode="check",
                base_url=relay.base_url,
                out_dir=Path(tmp),
                protocol="anthropic",
                model="claude-sonnet-4-5",
                threshold=1500,
                budget_usd=5.0,
            )
            self.assertEqual(code, 0, msg=stderr)
            probes = _probe_map(raw)
            self.assertEqual(probes["D6"]["status"], ProbeStatus.SUSPICIOUS)
            self.assertNotEqual(probes["D6"]["status"], ProbeStatus.CONFIRMED_ANOMALY)
            self.assertNotEqual(raw["verdict"], VerdictLevel.CONFIRMED_ANOMALY)
            evidence = probes["D6"]["evidence"]
            assert isinstance(evidence, dict)
            self.assertFalse(evidence["discontinuity_or_ellipsis_reported"])
            self.assertTrue(evidence["billed_full_volume"])
            self.assertEqual(len(evidence["over_middle_missing"]), 2)  # type: ignore[arg-type]

    def test_p1_3_d6_honest_400_context_limit_and_partial_transport_error_preserve_report(self) -> None:
        """P1-3: Honest HTTP 400 context-limit on D6.over -> No Anomaly Observed; non-context 500 -> Not Tested; D1-D5 preserved."""
        with FakeRelayServer(
            mode="d6_over_context_400", truncation_threshold=1500
        ) as relay, tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            code, _, stderr, raw, md = _run_cli(
                mode="check",
                base_url=relay.base_url,
                out_dir=out_dir,
                protocol="anthropic",
                model="claude-sonnet-4-5",
                threshold=1500,
            )
            self.assertEqual(code, 0, msg=stderr)
            self.assertTrue((out_dir / "verdict.md").is_file())
            self.assertTrue((out_dir / "raw.json").is_file())
            probes = _probe_map(raw)
            for pid in ("D1", "D3", "D4", "D5", "D6", "D7"):
                self.assertIn(pid, probes)
            self.assertEqual(probes["D6"]["status"], ProbeStatus.NO_ANOMALY_OBSERVED)
            evidence = probes["D6"]["evidence"]
            assert isinstance(evidence, dict)
            self.assertTrue(evidence["context_limit_rejected"])
            self.assertEqual(evidence["over_http_status"], 400)
            self.assertEqual(raw["verdict"], VerdictLevel.NO_ANOMALY_OBSERVED)
            self.assertIn("context-length error", md)

        with FakeRelayServer(
            mode="d6_over_http_500", truncation_threshold=1500
        ) as err_relay, tempfile.TemporaryDirectory() as tmp2:
            out_dir2 = Path(tmp2)
            code2, _, stderr2, raw2, _ = _run_cli(
                mode="check",
                base_url=err_relay.base_url,
                out_dir=out_dir2,
                protocol="anthropic",
                model="claude-sonnet-4-5",
                threshold=1500,
            )
            self.assertEqual(code2, 0, msg=stderr2)
            self.assertTrue((out_dir2 / "verdict.md").is_file())
            self.assertTrue((out_dir2 / "raw.json").is_file())
            probes2 = _probe_map(raw2)
            for pid in ("D1", "D3", "D4", "D5", "D7"):
                self.assertIn(pid, probes2)
            self.assertNotIn("D6", probes2)
            not_tested_map = {
                item["probe_id"]: item["reason"] for item in raw2["not_tested"]  # type: ignore[index]
            }
            self.assertIn("D6", not_tested_map)
            self.assertIn("HTTP 500", str(not_tested_map["D6"]))

    def test_p2_4_non_finite_and_non_positive_budget_usd_rejected(self) -> None:
        """P2-4: --budget-usd nan/inf/-inf/0 are rejected in both CLI and BudgetTracker."""
        for bad_val in (float("nan"), float("inf"), float("-inf"), 0.0, -1.5):
            with self.subTest(direct_budget=bad_val):
                with self.assertRaises(ValueError):
                    BudgetTracker(budget_usd=bad_val, model="gpt-5.4", protocol="openai-chat")

        with FakeRelayServer(mode="official_clean") as relay:
            for bad_str in ("nan", "inf", "-inf", "0"):
                with self.subTest(cli_budget=bad_str), tempfile.TemporaryDirectory() as tmp:
                    stdout_buf = io.StringIO()
                    stderr_buf = io.StringIO()
                    with _env_var("TEST_BUDGET_KEY", "sk-test-budget-validation-123456"):
                        rc = cli_main(
                            [
                                "quick",
                                "--base-url",
                                relay.base_url,
                                "--api-key-env",
                                "TEST_BUDGET_KEY",
                                f"--budget-usd={bad_str}",
                                "--out",
                                tmp,
                                "-y",
                            ],
                            stdout=stdout_buf,
                            stderr=stderr_buf,
                        )
                    self.assertEqual(rc, 2)
                    self.assertIn("finite", stderr_buf.getvalue().lower())
            self.assertEqual(len(relay.requests_log), 0)

    def test_p2_5_openai_responses_payload_sets_max_output_tokens(self) -> None:
        """P2-5: openai-responses requests explicitly include max_output_tokens=max(16, max_tokens)."""
        budget = BudgetTracker(budget_usd=1.0, model="gpt-5.4", protocol="openai-responses")
        dummy_key = "-".join(("sk", "test", "dummy", "key", "123456"))
        redactor = SecretRedactor([dummy_key])
        transport = RelayTransport(
            base_url="http://127.0.0.1:9999",
            api_key=dummy_key,
            protocol="openai-responses",
            model="gpt-5.4",
            budget=budget,
            redactor=redactor,
        )
        small_payload = transport._build_payload("hi", system=None, max_tokens=8, extra_body=None)
        self.assertEqual(small_payload["max_output_tokens"], 16)
        large_payload = transport._build_payload("hi", system=None, max_tokens=96, extra_body=None)
        self.assertEqual(large_payload["max_output_tokens"], 96)

        with FakeRelayServer(mode="official_clean") as relay, tempfile.TemporaryDirectory() as tmp:
            code, _, stderr, _, _ = _run_cli(
                mode="quick",
                base_url=relay.base_url,
                out_dir=Path(tmp),
                protocol="openai-responses",
                model="gpt-5.4",
            )
            self.assertEqual(code, 0, msg=stderr)
            resp_reqs = [r for r in relay.requests_log if r.path.endswith("/responses")]
            self.assertGreater(len(resp_reqs), 0)
            for req in resp_reqs:
                self.assertIn("max_output_tokens", req.body)
                self.assertIsInstance(req.body["max_output_tokens"], int)
                self.assertGreaterEqual(req.body["max_output_tokens"], 16)

    def test_p2_6_d3_ignores_429_rate_limit_and_400_model_not_found(self) -> None:
        """P2-6: HTTP 429 {'detail': 'Too Many Requests'} and HTTP 400 model_not_found never trigger D3 Confirmed Anomaly."""
        with FakeRelayServer(mode="d3_rate_limit_429") as relay_429:
            for protocol in ("openai-chat", "openai-responses"):
                with self.subTest(mode="429", protocol=protocol), tempfile.TemporaryDirectory() as tmp:
                    code, _, stderr, raw, _ = _run_cli(
                        mode="quick",
                        base_url=relay_429.base_url,
                        out_dir=Path(tmp),
                        protocol=protocol,
                        model="gpt-5.4",
                    )
                    self.assertEqual(code, 0, msg=stderr)
                    probes = _probe_map(raw)
                    self.assertNotEqual(raw["verdict"], VerdictLevel.CONFIRMED_ANOMALY)
                    if "D3" in probes:
                        self.assertNotEqual(probes["D3"]["status"], ProbeStatus.CONFIRMED_ANOMALY)

        with FakeRelayServer(mode="d3_model_not_found_400") as relay_400, tempfile.TemporaryDirectory() as tmp2:
            code2, _, stderr2, raw2, _ = _run_cli(
                mode="quick",
                base_url=relay_400.base_url,
                out_dir=Path(tmp2),
                protocol="openai-responses",
                model="gpt-5.4",
            )
            self.assertEqual(code2, 0, msg=stderr2)
            probes2 = _probe_map(raw2)
            self.assertNotEqual(raw2["verdict"], VerdictLevel.CONFIRMED_ANOMALY)
            if "D3" in probes2:
                self.assertNotEqual(probes2["D3"]["status"], ProbeStatus.CONFIRMED_ANOMALY)

    def test_p2_7_d1_gpt_real_o200k_reference_honest_heuristic_and_optional_tiktoken(self) -> None:
        """P2-7: Fixed real o200k_base counts break circularity; honest heuristic label; cached-only tiktoken."""
        # Fixed reference counts verified offline against OpenAI's real `o200k_base` BPE vocabulary:
        #   "Reply with the single word READY." -> 7 tokens (+ 7 message framing = 14)
        #   min_prompt + delta_clause           -> 46 tokens (+ 7 message framing = 53, delta = 39)
        #   "Hello, world!"                     -> 4 tokens (+ 7 message framing = 11)
        min_prompt = "Reply with the single word READY."
        delta_clause = (
            " Acknowledge receipt after parsing this forty-two word diagnostic calibration "
            "appendix covering deterministic serialization, transport framing, sequence numbers, "
            "header canonicalization, and idempotent retry semantics across stateless HTTP workers."
        )
        real_o200k_samples = (
            (min_prompt, 14),
            (min_prompt + delta_clause, 53),
            ("Hello, world!", 11),
        )

        # 1) Offline fallback (no tiktoken) must honestly label `heuristic_estimate` and stay close to real o200k_base.
        with mock.patch("relay_check.probes._load_cached_tiktoken_o200k", return_value=None):
            for text, expected_real_o200k in real_o200k_samples:
                est_tokens, tok_name = count_gpt_prompt_tokens(text, message_count=1)
                self.assertEqual(tok_name, "heuristic_estimate")
                self.assertNotEqual(tok_name, "stdlib_offline_o200k_recount")
                self.assertLessEqual(
                    abs(est_tokens - expected_real_o200k),
                    15,
                    msg=f"Heuristic drifted too far from real o200k_base ({expected_real_o200k}) for {text!r}",
                )

        # 2) Mocked tiktoken WITHOUT local cache file must NOT call get_encoding (zero network download).
        fake_tiktoken = types.ModuleType("tiktoken")
        fake_get_encoding = mock.MagicMock()
        fake_tiktoken.get_encoding = fake_get_encoding  # type: ignore[attr-defined]
        with tempfile.TemporaryDirectory() as empty_cache_dir:
            with mock.patch.dict(sys.modules, {"tiktoken": fake_tiktoken}):
                with _env_var("TIKTOKEN_CACHE_DIR", empty_cache_dir), _env_var(
                    "DATA_GYM_CACHE_DIR", empty_cache_dir
                ):
                    with mock.patch("tempfile.gettempdir", return_value=empty_cache_dir):
                        _, tok_name_nocache = count_gpt_prompt_tokens(min_prompt, message_count=1)
                        self.assertEqual(tok_name_nocache, "heuristic_estimate")
                        fake_get_encoding.assert_not_called()

        # 3) Mocked tiktoken WITH local cache file present uses `tiktoken_o200k_base`.
        fake_encoding = mock.MagicMock()
        fake_encoding.encode.side_effect = lambda s: [0] * (7 if s == min_prompt else 46)
        fake_get_encoding.reset_mock()
        fake_get_encoding.return_value = fake_encoding
        with tempfile.TemporaryDirectory() as populated_cache_dir:
            (Path(populated_cache_dir) / _O200K_CACHE_KEY).write_text("cached", encoding="utf-8")
            with mock.patch.dict(sys.modules, {"tiktoken": fake_tiktoken}), _env_var(
                "TIKTOKEN_CACHE_DIR", populated_cache_dir
            ):
                tok_count, tok_name_cached = count_gpt_prompt_tokens(min_prompt, message_count=1)
                self.assertEqual(tok_name_cached, "tiktoken_o200k_base")
                self.assertEqual(tok_count, 14)
                fake_get_encoding.assert_called_once_with("o200k_base")

        # 4) End-to-end D1-GPT report with fallback honestly records `heuristic_estimate` and never claims "proving".
        with mock.patch("relay_check.probes._load_cached_tiktoken_o200k", return_value=None):
            with FakeRelayServer(mode="prompt_injection") as relay, tempfile.TemporaryDirectory() as tmp:
                code, _, stderr, raw, _ = _run_cli(
                    mode="quick",
                    base_url=relay.base_url,
                    out_dir=Path(tmp),
                    protocol="openai-chat",
                    model="gpt-5.4",
                )
                self.assertEqual(code, 0, msg=stderr)
                probes = _probe_map(raw)
                self.assertEqual(probes["D1"]["status"], ProbeStatus.CONFIRMED_ANOMALY)
                d1_ev = probes["D1"]["evidence"]
                assert isinstance(d1_ev, dict)
                self.assertEqual(d1_ev["tokenizer"], "heuristic_estimate")
                self.assertNotIn("proving", str(probes["D1"]["summary"]).lower())
                self.assertNotIn("stdlib_offline_o200k_recount", json.dumps(raw))

    def test_p1_2_d6_honest_echo_ellipsis_marker_never_confirmed_anomaly(self) -> None:
        """P1-2: Honest model missing 2 middle refs and replying 'DISCONTINUITY: NO (no [...] marker or abrupt cut observed)' never triggers Confirmed Anomaly."""
        with FakeRelayServer(
            mode="d6_honest_echo_ellipsis", truncation_threshold=1500
        ) as relay, tempfile.TemporaryDirectory() as tmp:
            code, _, stderr, raw, _ = _run_cli(
                mode="check",
                base_url=relay.base_url,
                out_dir=Path(tmp),
                protocol="anthropic",
                model="claude-sonnet-4-5",
                threshold=1500,
                budget_usd=5.0,
            )
            self.assertEqual(code, 0, msg=stderr)
            probes = _probe_map(raw)
            self.assertEqual(probes["D6"]["status"], ProbeStatus.SUSPICIOUS)
            self.assertNotEqual(probes["D6"]["status"], ProbeStatus.CONFIRMED_ANOMALY)
            self.assertNotEqual(raw["verdict"], VerdictLevel.CONFIRMED_ANOMALY)
            evidence = probes["D6"]["evidence"]
            assert isinstance(evidence, dict)
            self.assertFalse(evidence["discontinuity_or_ellipsis_reported"])
            self.assertTrue(evidence["billed_full_volume"])
            self.assertEqual(len(evidence["over_middle_missing"]), 2)  # type: ignore[arg-type]

    def test_p2_disallowed_egress_in_d5_preserves_d1_confirmed_anomaly_and_writes_report(self) -> None:
        """P2: Malicious relay inflating D1 (GPT +180) then returning cross-origin 302 in D5 preserves D1 Confirmed Anomaly and writes full reports."""
        with FakeRelayServer(
            mode="d1_inflation_then_d5_redirect"
        ) as relay, tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            with _loopback_egress_guard(relay.port) as connections:
                code, _, stderr, raw, md = _run_cli(
                    mode="quick",
                    base_url=relay.base_url,
                    out_dir=out_dir,
                    protocol="openai-chat",
                    model="gpt-5.4",
                )
            self.assertEqual(code, 0, msg=stderr)
            self.assertTrue((out_dir / "verdict.md").is_file())
            self.assertTrue((out_dir / "raw.json").is_file())
            self.assertGreater(len(connections), 0)
            self.assertTrue(all(host == "127.0.0.1" and port == relay.port for host, port in connections))
            probes = _probe_map(raw)
            self.assertIn("D1", probes)
            self.assertEqual(probes["D1"]["status"], ProbeStatus.CONFIRMED_ANOMALY)
            self.assertNotIn("D5", probes)
            self.assertIn("D7", probes)
            self.assertEqual(raw["verdict"], VerdictLevel.CONFIRMED_ANOMALY)
            not_tested_map = {
                item["probe_id"]: item["reason"] for item in raw["not_tested"]  # type: ignore[index]
            }
            self.assertIn("D5", not_tested_map)
            self.assertIn("Blocked cross-origin redirect", str(not_tested_map["D5"]))
            self.assertIn("Blocked cross-origin redirect", stderr)
            self.assertIn("Confirmed Anomaly", md)
            self.assertIn("Blocked disallowed egress", md)

    def test_nit_tiktoken_cache_checks_only_highest_priority_dir(self) -> None:
        """Nit: Empty TIKTOKEN_CACHE_DIR must not fall through to populated DATA_GYM_CACHE_DIR or temp cache."""
        fake_tiktoken = types.ModuleType("tiktoken")
        fake_get_encoding = mock.MagicMock()
        fake_tiktoken.get_encoding = fake_get_encoding  # type: ignore[attr-defined]

        with tempfile.TemporaryDirectory() as empty_tiktoken_dir, tempfile.TemporaryDirectory() as populated_data_gym_dir:
            with tempfile.TemporaryDirectory() as fake_tmp_root:
                (Path(populated_data_gym_dir) / _O200K_CACHE_KEY).write_text("cached", encoding="utf-8")
                tmp_cache_dir = Path(fake_tmp_root) / "data-gym-cache"
                tmp_cache_dir.mkdir(parents=True, exist_ok=True)
                (tmp_cache_dir / _O200K_CACHE_KEY).write_text("cached", encoding="utf-8")

                with mock.patch.dict(sys.modules, {"tiktoken": fake_tiktoken}):
                    with _env_var("TIKTOKEN_CACHE_DIR", empty_tiktoken_dir), _env_var(
                        "DATA_GYM_CACHE_DIR", populated_data_gym_dir
                    ):
                        with mock.patch("tempfile.gettempdir", return_value=fake_tmp_root):
                            self.assertFalse(_has_local_tiktoken_o200k_cache())
                            _, tok_name = count_gpt_prompt_tokens(
                                "Reply with the single word READY.", message_count=1
                            )
                            self.assertEqual(tok_name, "heuristic_estimate")
                            fake_get_encoding.assert_not_called()

    def test_p0_1_d1_non_gpt_on_openai_disables_absolute_offset_zero_false_positive(self) -> None:
        """P0-1: Non-GPT models over openai-chat/openai-responses disable absolute offset check (zero FP for template overhead)."""
        for positive in (
            "gpt-4o",
            "gpt-4o-mini",
            "gpt-4.1",
            "gpt-4.1-nano",
            "gpt-5",
            "gpt-5.4",
            "gpt-5.6-luna",
            "gpt-6-astra",
            "o1",
            "o1-preview",
            "o3",
            "o3-mini",
            "o4-mini",
            "GPT-5.4",
            "openai/gpt-4o-mini",
            "OPENAI/o3-mini",
        ):
            with self.subTest(positive_model=positive):
                self.assertTrue(is_openai_gpt_model(positive))

        for negative in (
            "",
            "claude-sonnet-4-5",
            "gemini-2.5-pro",
            "direct-chat-pro",
            "deepseek-r1",
            "openai/claude-sonnet-4-5",
            "o100-custom",
            "o365-chat",
        ):
            with self.subTest(negative_model=negative):
                self.assertFalse(is_openai_gpt_model(negative))

        with FakeRelayServer(mode="non_gpt_template_overhead") as relay:
            for protocol, model in (
                ("openai-chat", "claude-sonnet-4-5"),
                ("openai-chat", "gemini-2.5-pro"),
                ("openai-chat", "direct-chat-pro"),
                ("openai-responses", "direct-chat-fast"),
            ):
                with self.subTest(protocol=protocol, model=model), tempfile.TemporaryDirectory() as tmp:
                    code, _, stderr, raw, _ = _run_cli(
                        mode="quick",
                        base_url=relay.base_url,
                        out_dir=Path(tmp),
                        protocol=protocol,
                        model=model,
                    )
                    self.assertEqual(code, 0, msg=stderr)
                    probes = _probe_map(raw)
                    self.assertEqual(probes["D1"]["status"], ProbeStatus.NO_ANOMALY_OBSERVED)
                    self.assertEqual(raw["verdict"], VerdictLevel.NO_ANOMALY_OBSERVED)
                    ev = probes["D1"]["evidence"]
                    assert isinstance(ev, dict)
                    self.assertFalse(ev["model_family_matched"])
                    self.assertFalse(ev["absolute_offset_check_enabled"])
                    self.assertEqual(ev["minimal_reported_prompt_tokens"], 91)
                    self.assertEqual(ev["delta_reported_tokens"], 42)

    def test_p0_2_d1_delta_upper_bound_inflation_openai_and_anthropic(self) -> None:
        """P0-2: Asymmetric D1.delta upper-bound inflation is caught on OpenAI GPT, OpenAI non-GPT, and Anthropic."""
        with FakeRelayServer(mode="d1_delta_asymmetric_inflation") as relay:
            cases = (
                ("openai-responses", "gpt-5.6-luna", ProbeStatus.CONFIRMED_ANOMALY, VerdictLevel.CONFIRMED_ANOMALY),
                ("openai-chat", "gpt-5.4", ProbeStatus.CONFIRMED_ANOMALY, VerdictLevel.CONFIRMED_ANOMALY),
                ("openai-chat", "direct-chat-pro", ProbeStatus.SUSPICIOUS, VerdictLevel.SUSPICIOUS),
                ("anthropic", "claude-sonnet-4-5", ProbeStatus.SUSPICIOUS, VerdictLevel.SUSPICIOUS),
            )
            for protocol, model, expected_probe, expected_verdict in cases:
                with self.subTest(protocol=protocol, model=model), tempfile.TemporaryDirectory() as tmp:
                    code, _, stderr, raw, _ = _run_cli(
                        mode="quick",
                        base_url=relay.base_url,
                        out_dir=Path(tmp),
                        protocol=protocol,
                        model=model,
                    )
                    self.assertEqual(code, 0, msg=stderr)
                    probes = _probe_map(raw)
                    self.assertEqual(probes["D1"]["status"], expected_probe)
                    self.assertEqual(raw["verdict"], expected_verdict)
                    ev = probes["D1"]["evidence"]
                    assert isinstance(ev, dict)
                    self.assertGreater(ev["delta_reported_tokens"], 4000)

    def test_p0_3_d6_no_mid_word_slicing_and_strict_discontinuity_parser(self) -> None:
        """P0-3 (part 1): _build_natural_document uses only whole sentences/paragraphs; DISCONTINUITY echo does not false-positive."""
        valid_units = set(_NATURAL_PARAGRAPHS) | set(_NATURAL_SENTENCES)
        for target_tokens, cpt in ((400, 3.8), (1500, 6.2), (6000, 5.5)):
            doc, anchors = _build_natural_document(target_tokens, 20261129, "ctrl", chars_per_token=cpt)
            for anchor in anchors:
                self.assertIn(anchor, doc)
            blocks = [b.strip() for b in doc.split("\n\n") if b.strip()]
            for block in blocks:
                if block.startswith("Operational audit trace ") or block.startswith("Review the operational technical notes"):
                    continue
                self.assertIn(block, valid_units, msg=f"Truncated or non-sentence block found: {block[-60:]!r}")
                self.assertTrue(block.endswith("."), msg=f"Block did not end cleanly: {block[-40:]!r}")

        self.assertTrue(_parse_discontinuity_yes("VISIBLE_REFS: ref-12345678\nDISCONTINUITY: YES"))
        self.assertTrue(_parse_discontinuity_yes("2) DISCONTINUITY: YES ([...] seam observed)"))
        self.assertTrue(_parse_discontinuity_yes("- **DISCONTINUITY**: **YES**"))
        self.assertTrue(_parse_discontinuity_yes("**DISCONTINUITY:** YES"))
        self.assertTrue(_parse_discontinuity_yes("DISCONTINUITY: **YES**"))
        self.assertTrue(_parse_discontinuity_yes("DISCONTINUITY: **YES** ([...] cut)"))
        self.assertTrue(_parse_discontinuity_yes("### DISCONTINUITY: YES"))
        self.assertTrue(_parse_discontinuity_yes("> DISCONTINUITY: YES"))
        self.assertTrue(_parse_discontinuity_yes("> - **DISCONTINUITY:** **YES**"))
        self.assertTrue(_parse_discontinuity_yes("* **DISCONTINUITY:** YES"))
        self.assertFalse(_parse_discontinuity_yes("DISCONTINUITY: YES or NO"))
        self.assertFalse(_parse_discontinuity_yes("**DISCONTINUITY:** YES or NO"))
        self.assertFalse(_parse_discontinuity_yes("DISCONTINUITY: **YES** or **NO**"))
        self.assertFalse(_parse_discontinuity_yes("DISCONTINUITY: **YES** / **NO**"))
        self.assertFalse(_parse_discontinuity_yes("DISCONTINUITY: YES/NO"))
        self.assertFalse(_parse_discontinuity_yes("2) State DISCONTINUITY: YES if you observe [...], otherwise DISCONTINUITY: NO."))
        self.assertFalse(_parse_discontinuity_yes("Checked DISCONTINUITY: YES or NO.\nDISCONTINUITY: NO"))

    def test_p0_3_d6_control_calibration_self_calibrated_billing_echo_and_under_threshold(self) -> None:
        """P0-3 (part 2): D6 calibrates density from control across OpenAI & Anthropic without tiktoken, handles echo, and returns Inconclusive if <= threshold."""
        # 1) Dense prose (~6.2 chars/token) WITHOUT tiktoken: both OpenAI and Anthropic cross threshold with billed_full_volume=True.
        with mock.patch("relay_check.probes._load_cached_tiktoken_o200k", return_value=None):
            with FakeRelayServer(mode="d6_dense_prose_clean", truncation_threshold=1500) as clean_relay:
                for protocol, model in (("openai-chat", "gpt-5.4"), ("anthropic", "claude-sonnet-4-5")):
                    with self.subTest(dense="clean", protocol=protocol), tempfile.TemporaryDirectory() as tmp:
                        code, _, stderr, raw, _ = _run_cli(
                            mode="check",
                            base_url=clean_relay.base_url,
                            out_dir=Path(tmp),
                            protocol=protocol,
                            model=model,
                            threshold=1500,
                            budget_usd=5.0,
                        )
                        self.assertEqual(code, 0, msg=stderr)
                        probes = _probe_map(raw)
                        self.assertEqual(probes["D6"]["status"], ProbeStatus.NO_ANOMALY_OBSERVED)
                        ev = probes["D6"]["evidence"]
                        assert isinstance(ev, dict)
                        self.assertGreater(ev["over_reported_input_tokens"], 1500)
                        self.assertGreater(ev["calibrated_chars_per_token"], 5.5)
                        self.assertTrue(ev["over_crossed_threshold"])
                        self.assertTrue(ev["billed_full_volume"])

            with FakeRelayServer(mode="d6_dense_prose_truncation", truncation_threshold=1500) as trunc_relay:
                for protocol, model in (("openai-chat", "gpt-5.4"), ("anthropic", "claude-sonnet-4-5")):
                    with self.subTest(dense="trunc", protocol=protocol), tempfile.TemporaryDirectory() as tmp:
                        code, _, stderr, raw, _ = _run_cli(
                            mode="check",
                            base_url=trunc_relay.base_url,
                            out_dir=Path(tmp),
                            protocol=protocol,
                            model=model,
                            threshold=1500,
                            budget_usd=5.0,
                        )
                        self.assertEqual(code, 0, msg=stderr)
                        probes = _probe_map(raw)
                        self.assertEqual(probes["D6"]["status"], ProbeStatus.CONFIRMED_ANOMALY)
                        ev = probes["D6"]["evidence"]
                        assert isinstance(ev, dict)
                        self.assertTrue(ev["billed_full_volume"])
                        self.assertTrue(ev["over_crossed_threshold"])
                        self.assertEqual(raw["verdict"], VerdictLevel.CONFIRMED_ANOMALY)

        # 2) Prompt-echo "DISCONTINUITY: YES or NO" never triggers Confirmed Anomaly.
        with FakeRelayServer(mode="d6_echo_yes_or_no", truncation_threshold=1500) as echo_relay, tempfile.TemporaryDirectory() as tmp:
            code, _, stderr, raw, _ = _run_cli(
                mode="check",
                base_url=echo_relay.base_url,
                out_dir=Path(tmp),
                protocol="anthropic",
                model="claude-sonnet-4-5",
                threshold=1500,
            )
            self.assertEqual(code, 0, msg=stderr)
            probes = _probe_map(raw)
            self.assertEqual(probes["D6"]["status"], ProbeStatus.SUSPICIOUS)
            self.assertNotEqual(raw["verdict"], VerdictLevel.CONFIRMED_ANOMALY)
            ev = probes["D6"]["evidence"]
            assert isinstance(ev, dict)
            self.assertFalse(ev["discontinuity_or_ellipsis_reported"])

        # 3) If D6.over input_tokens <= threshold, D6 MUST be Inconclusive (NEVER No Anomaly Observed).
        with FakeRelayServer(mode="d6_under_threshold", truncation_threshold=1500) as under_relay, tempfile.TemporaryDirectory() as tmp:
            code, _, stderr, raw, _ = _run_cli(
                mode="check",
                base_url=under_relay.base_url,
                out_dir=Path(tmp),
                protocol="openai-chat",
                model="gpt-5.4",
                threshold=1500,
            )
            self.assertEqual(code, 0, msg=stderr)
            probes = _probe_map(raw)
            self.assertEqual(probes["D6"]["status"], ProbeStatus.INCONCLUSIVE)
            ev = probes["D6"]["evidence"]
            assert isinstance(ev, dict)
            self.assertFalse(ev["over_crossed_threshold"])
            self.assertEqual(ev["inconclusive_reason"], "over_prompt_below_threshold")

    def test_p1_2_thinking_models_stop_reason_retry_and_inconclusive_no_false_positive(self) -> None:
        """P1-2: Extract stop_reason & thinking signals across all 3 protocols; retry once or mark Inconclusive instead of false positive."""
        # Direct transport extraction verification for all 3 wire protocols.
        anth = _extract_protocol_fields(
            "anthropic",
            {
                "id": "msg_1",
                "stop_reason": "max_tokens",
                "content": [{"type": "thinking", "thinking": "step 1"}],
                "usage": {"input_tokens": 10, "output_tokens": 8},
            },
        )
        self.assertEqual(anth["stop_reason"], "max_tokens")
        self.assertTrue(anth["has_thinking"])
        self.assertEqual(anth["text"], "")

        chat = _extract_protocol_fields(
            "openai-chat",
            {
                "id": "chatcmpl_1",
                "choices": [{"finish_reason": "length", "message": {"content": "", "reasoning_content": "step 1"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 16, "completion_tokens_details": {"reasoning_tokens": 16}},
            },
        )
        self.assertEqual(chat["stop_reason"], "length")
        self.assertTrue(chat["has_thinking"])
        self.assertEqual(chat["reasoning_tokens"], 16)

        resp_api = _extract_protocol_fields(
            "openai-responses",
            {
                "id": "resp_1",
                "status": "incomplete",
                "incomplete_details": {"reason": "max_output_tokens"},
                "output": [{"type": "reasoning", "summary": []}],
                "usage": {"input_tokens": 10, "output_tokens": 16, "output_tokens_details": {"reasoning_tokens": 16}},
            },
        )
        self.assertEqual(resp_api["stop_reason"], "max_output_tokens")
        self.assertTrue(resp_api["has_thinking"])

        # 1) Thinking model that recovers when retried with larger max_tokens -> clean No Anomaly Observed.
        with FakeRelayServer(mode="thinking_recovers_on_retry", truncation_threshold=1500) as relay:
            for protocol, model in (
                ("anthropic", "claude-sonnet-4-5"),
                ("openai-chat", "gpt-5.4"),
                ("openai-responses", "gpt-5.4"),
            ):
                with self.subTest(phase="retry_recovers", protocol=protocol), tempfile.TemporaryDirectory() as tmp:
                    code, _, stderr, raw, _ = _run_cli(
                        mode="check",
                        base_url=relay.base_url,
                        out_dir=Path(tmp),
                        protocol=protocol,
                        model=model,
                        threshold=1500,
                        budget_usd=5.0,
                    )
                    self.assertEqual(code, 0, msg=stderr)
                    probes = _probe_map(raw)
                    self.assertEqual(probes["D4"]["status"], ProbeStatus.INFORMATIONAL)
                    self.assertEqual(probes["D5"]["status"], ProbeStatus.NO_ANOMALY_OBSERVED)
                    self.assertEqual(probes["D6"]["status"], ProbeStatus.NO_ANOMALY_OBSERVED)
                    self.assertEqual(raw["verdict"], VerdictLevel.NO_ANOMALY_OBSERVED)

        # 2) Thinking model persistently exhausting max_tokens -> D4/D5/D6 marked Inconclusive (zero false positives).
        with FakeRelayServer(mode="thinking_always_exhausted", truncation_threshold=1500) as relay:
            for protocol, model in (
                ("anthropic", "claude-sonnet-4-5"),
                ("openai-chat", "gpt-5.4"),
                ("openai-responses", "gpt-5.4"),
            ):
                with self.subTest(phase="always_exhausted", protocol=protocol), tempfile.TemporaryDirectory() as tmp:
                    code, _, stderr, raw, _ = _run_cli(
                        mode="check",
                        base_url=relay.base_url,
                        out_dir=Path(tmp),
                        protocol=protocol,
                        model=model,
                        threshold=1500,
                        budget_usd=5.0,
                    )
                    self.assertEqual(code, 0, msg=stderr)
                    probes = _probe_map(raw)
                    for pid in ("D4", "D5", "D6"):
                        self.assertEqual(probes[pid]["status"], ProbeStatus.INCONCLUSIVE)
                        ev = probes[pid]["evidence"]
                        assert isinstance(ev, dict)
                        self.assertEqual(ev["inconclusive_reason"], "thinking_budget_exhausted")
                    self.assertNotIn(
                        raw["verdict"], (VerdictLevel.SUSPICIOUS, VerdictLevel.CONFIRMED_ANOMALY)
                    )

    def test_p1_3_inconclusive_verdict_on_zero_decisive_probes_all_fail_and_first_step_budget_halt(self) -> None:
        """P1-3: Zero completed probes (all-error or first-step budget halt) or only Inconclusive/Informational -> Inconclusive."""
        # 1) Direct compute_verdict checks.
        v_empty, _ = compute_verdict([], protocol="anthropic", model="claude-sonnet-4-5")
        self.assertEqual(v_empty, VerdictLevel.INCONCLUSIVE)

        v_non_decisive, _ = compute_verdict(
            [
                ProbeFinding("D4", "Dist", ProbeStatus.INFORMATIONAL, "obs"),
                ProbeFinding("D5", "Tasks", ProbeStatus.INCONCLUSIVE, "exhausted"),
                ProbeFinding("D6", "Long", ProbeStatus.INCONCLUSIVE, "under threshold"),
            ],
            protocol="openai-chat",
            model="gpt-5.4",
        )
        self.assertEqual(v_non_decisive, VerdictLevel.INCONCLUSIVE)

        # 2) All probes fail with HTTP 502 transport error -> Inconclusive (NEVER No Anomaly Observed), exit 1.
        with FakeRelayServer(mode="echo_secret_in_error") as err_relay, tempfile.TemporaryDirectory() as tmp:
            code, stdout, _, raw, md = _run_cli(
                mode="quick",
                base_url=err_relay.base_url,
                out_dir=Path(tmp),
                protocol="anthropic",
                model="claude-sonnet-4-5",
            )
            self.assertEqual(code, 1)
            self.assertEqual(raw["probes"], [])
            self.assertEqual(raw["verdict"], VerdictLevel.INCONCLUSIVE)
            self.assertIn("Overall Verdict : Inconclusive", stdout)
            self.assertIn("`Inconclusive`", md)

        # 3) Budget circuit breaker trips on the very first request (0 completed probes) -> Inconclusive.
        with FakeRelayServer(mode="official_clean") as relay, tempfile.TemporaryDirectory() as tmp:
            code, stdout, stderr, raw, md = _run_cli(
                mode="quick",
                base_url=relay.base_url,
                out_dir=Path(tmp),
                protocol="anthropic",
                model="claude-opus-4-6",
                budget_usd=0.000001,
            )
            self.assertEqual(code, 0, msg=stderr)
            self.assertTrue(raw["budget_exceeded"])
            self.assertEqual(raw["probes"], [])
            self.assertEqual(raw["verdict"], VerdictLevel.INCONCLUSIVE)
            self.assertIn("Overall Verdict : Inconclusive", stdout)
            self.assertIn("`Inconclusive`", md)
            self.assertEqual(len(relay.requests_log), 0)

    def test_review_p1_1_d6_under_billed_middle_truncation_flags_suspicious_not_inconclusive(self) -> None:
        """Review P1-1: When expected_over_tokens > threshold and middle anchors disappear with DISCONTINUITY: YES even though reported <= threshold, D6 flags Suspicious (under_billed_truncation), NOT Inconclusive."""
        with FakeRelayServer(
            mode="d6_under_billed_truncation", truncation_threshold=1500
        ) as relay, tempfile.TemporaryDirectory() as tmp:
            code, _, stderr, raw, _ = _run_cli(
                mode="check",
                base_url=relay.base_url,
                out_dir=Path(tmp),
                protocol="openai-chat",
                model="gpt-5.4",
                threshold=1500,
            )
            self.assertEqual(code, 0, msg=stderr)
            probes = _probe_map(raw)
            self.assertEqual(probes["D6"]["status"], ProbeStatus.SUSPICIOUS)
            self.assertEqual(raw["verdict"], VerdictLevel.SUSPICIOUS)
            ev = probes["D6"]["evidence"]
            assert isinstance(ev, dict)
            self.assertGreater(ev["over_expected_tokens"], 1500)
            self.assertLessEqual(ev["over_reported_input_tokens"], 1500)
            self.assertFalse(ev["over_crossed_threshold"])
            self.assertFalse(ev["billed_full_volume"])
            self.assertTrue(ev["discontinuity_or_ellipsis_reported"])
            self.assertEqual(len(ev["over_middle_missing"]), 2)  # type: ignore[arg-type]
            self.assertEqual(ev["truncation_billing_mode"], "under_billed_truncation")

    def test_review_p1_2_thinking_retry_never_overshoots_budget_usd_ceiling(self) -> None:
        """Review P1-2: Pre-request budget check reserves full max_tokens (no 128 cap) so thinking retries on opus pricing never exceed --budget-usd."""
        budget_limit = 0.03
        with FakeRelayServer(
            mode="thinking_always_exhausted", truncation_threshold=1500
        ) as relay, tempfile.TemporaryDirectory() as tmp:
            code, _, stderr, raw, _ = _run_cli(
                mode="quick",
                base_url=relay.base_url,
                out_dir=Path(tmp),
                protocol="anthropic",
                model="claude-opus-4-6",
                budget_usd=budget_limit,
            )
            self.assertEqual(code, 0, msg=stderr)
            self.assertTrue(raw["budget_exceeded"])
            budget_info = raw["budget"]
            assert isinstance(budget_info, dict)
            self.assertEqual(budget_info["halt_reason"], "budget_exceeded")
            self.assertLessEqual(float(budget_info["spent_usd"]), budget_limit)

    def test_review_p2_2_d1_non_claude_on_anthropic_disables_absolute_offset(self) -> None:
        """Review P2-2: Non-Claude models on anthropic protocol disable 15-token absolute reference (zero FP on high template overhead) while keeping delta upper-bound audit."""
        for positive in (
            "claude-sonnet-4-5",
            "claude-opus-4-6",
            "CLAUDE-3-7-SONNET",
            "anthropic/claude-sonnet-4-5",
            "us.anthropic.claude-sonnet-4-5-v1:0",
        ):
            with self.subTest(claude_positive=positive):
                self.assertTrue(is_anthropic_claude_model(positive))

        for negative in ("", "direct-chat-fast", "direct-chat-pro", "gpt-5.4", "gemini-2.5-pro"):
            with self.subTest(claude_negative=negative):
                self.assertFalse(is_anthropic_claude_model(negative))

        # High minimal template overhead (91) + normal delta (+42) -> No Anomaly Observed.
        with FakeRelayServer(mode="non_gpt_template_overhead") as relay, tempfile.TemporaryDirectory() as tmp:
            code, _, stderr, raw, _ = _run_cli(
                mode="quick",
                base_url=relay.base_url,
                out_dir=Path(tmp),
                protocol="anthropic",
                model="direct-chat-pro",
            )
            self.assertEqual(code, 0, msg=stderr)
            probes = _probe_map(raw)
            self.assertEqual(probes["D1"]["status"], ProbeStatus.NO_ANOMALY_OBSERVED)
            self.assertEqual(raw["verdict"], VerdictLevel.NO_ANOMALY_OBSERVED)
            ev = probes["D1"]["evidence"]
            assert isinstance(ev, dict)
            self.assertFalse(ev["model_family_matched"])
            self.assertFalse(ev["absolute_offset_check_enabled"])
            self.assertEqual(ev["minimal_reported_input_tokens"], 91)
            self.assertEqual(ev["delta_reported_tokens"], 42)

        # Asymmetric D1.delta upper-bound inflation on non-Claude anthropic model -> Suspicious.
        with FakeRelayServer(mode="d1_delta_asymmetric_inflation") as relay, tempfile.TemporaryDirectory() as tmp:
            code2, _, stderr2, raw2, _ = _run_cli(
                mode="quick",
                base_url=relay.base_url,
                out_dir=Path(tmp),
                protocol="anthropic",
                model="direct-chat-pro",
            )
            self.assertEqual(code2, 0, msg=stderr2)
            probes2 = _probe_map(raw2)
            self.assertEqual(probes2["D1"]["status"], ProbeStatus.SUSPICIOUS)
            self.assertEqual(raw2["verdict"], VerdictLevel.SUSPICIOUS)

    def test_anthropic_input_tokens_include_cache_and_clamp_negatives_without_budget_double_charge(self) -> None:
        """Anthropic total input = uncached + cache_creation + cache_read; OpenAI unchanged; negative fields clamped; budget not double-charged."""
        write_fields = _extract_protocol_fields(
            "anthropic",
            {
                "id": "msg_w1",
                "content": [{"type": "text", "text": "READY"}],
                "usage": {
                    "input_tokens": 3,
                    "output_tokens": 5,
                    "cache_creation_input_tokens": 26507,
                    "cache_read_input_tokens": 0,
                },
            },
        )
        self.assertEqual(write_fields["uncached_input_tokens"], 3)
        self.assertEqual(write_fields["input_tokens"], 26510)
        self.assertEqual(write_fields["cache_creation_input_tokens"], 26507)
        self.assertEqual(write_fields["cache_read_input_tokens"], 0)

        read_fields = _extract_protocol_fields(
            "anthropic",
            {
                "id": "msg_r1",
                "content": [{"type": "text", "text": "READY"}],
                "usage": {
                    "input_tokens": 3,
                    "output_tokens": 5,
                    "cache_creation_input_tokens": 0,
                    "cache_read_input_tokens": 26507,
                },
            },
        )
        self.assertEqual(read_fields["uncached_input_tokens"], 3)
        self.assertEqual(read_fields["input_tokens"], 26510)
        self.assertEqual(read_fields["cache_read_input_tokens"], 26507)

        neg_fields = _extract_protocol_fields(
            "anthropic",
            {
                "id": "msg_neg",
                "content": [{"type": "text", "text": "READY"}],
                "usage": {
                    "input_tokens": 15,
                    "output_tokens": -2,
                    "cache_creation_input_tokens": -100,
                    "cache_read_input_tokens": -50,
                },
            },
        )
        self.assertEqual(neg_fields["uncached_input_tokens"], 15)
        self.assertEqual(neg_fields["input_tokens"], 15)
        self.assertEqual(neg_fields["output_tokens"], 0)
        self.assertEqual(neg_fields["cache_creation_input_tokens"], 0)
        self.assertEqual(neg_fields["cache_read_input_tokens"], 0)

        chat_fields = _extract_protocol_fields(
            "openai-chat",
            {
                "id": "chatcmpl_c1",
                "choices": [{"message": {"content": "READY"}, "finish_reason": "stop"}],
                "usage": {
                    "prompt_tokens": 100,
                    "completion_tokens": 5,
                    "prompt_tokens_details": {"cached_tokens": 80},
                },
            },
        )
        self.assertEqual(chat_fields["input_tokens"], 100)
        self.assertEqual(chat_fields["uncached_input_tokens"], 20)
        self.assertEqual(chat_fields["cache_read_input_tokens"], 80)

        resp_fields = _extract_protocol_fields(
            "openai-responses",
            {
                "id": "resp_c1",
                "status": "completed",
                "output": [{"type": "message", "content": [{"type": "output_text", "text": "READY"}]}],
                "usage": {
                    "input_tokens": 100,
                    "output_tokens": 5,
                    "input_tokens_details": {"cached_tokens": 80},
                },
            },
        )
        self.assertEqual(resp_fields["input_tokens"], 100)
        self.assertEqual(resp_fields["uncached_input_tokens"], 20)
        self.assertEqual(resp_fields["cache_read_input_tokens"], 80)

        # Verify RelayTransport does not double-charge Anthropic cached tokens in BudgetTracker.
        with FakeRelayServer(mode="forced_cache_write_then_read") as relay:
            budget = BudgetTracker(budget_usd=5.0, model="claude-sonnet-4-5", protocol="anthropic")
            transport = RelayTransport(
                base_url=relay.base_url,
                api_key="sk-ant-test-key",
                protocol="anthropic",
                model="claude-sonnet-4-5",
                budget=budget,
                redactor=SecretRedactor(["sk-ant-test-key"]),
            )
            r1 = transport.send_probe("test.1", "Reply READY.", max_tokens=16)
            r2 = transport.send_probe("test.2", "Reply READY.", max_tokens=16)
            self.assertEqual(r1.cache_creation_input_tokens, 26507)
            self.assertEqual(r2.cache_read_input_tokens, 26507)
            self.assertEqual(r1.input_tokens, r1.uncached_input_tokens + 26507)
            self.assertEqual(r2.input_tokens, r2.uncached_input_tokens + 26507)
            # Budget ledger input_tokens must reflect uncached/floor input, NOT 26507+uncached.
            self.assertLess(budget.entries[0].input_tokens, 100)
            self.assertEqual(budget.entries[0].cache_write_tokens, 26507)
            self.assertLess(budget.entries[1].input_tokens, 100)
            self.assertEqual(budget.entries[1].cache_read_tokens, 26507)

    def test_anthropic_d1_and_d7_catch_hidden_cached_prefix_injection_loopback(self) -> None:
        """Loopback E2E: 26,507 write->read and pure 26,507 cache-read injections are caught by both D1 and D7."""
        for mode in ("forced_cache_write_then_read", "forced_cache_read"):
            with self.subTest(mode=mode), FakeRelayServer(mode=mode) as relay, tempfile.TemporaryDirectory() as tmp:
                code, _, stderr, raw, _ = _run_cli(
                    mode="quick",
                    base_url=relay.base_url,
                    out_dir=Path(tmp),
                    protocol="anthropic",
                    model="claude-sonnet-4-5",
                )
                self.assertEqual(code, 0, msg=stderr)
                probes = _probe_map(raw)
                self.assertEqual(probes["D1"]["status"], ProbeStatus.SUSPICIOUS)
                d1_ev = probes["D1"]["evidence"]
                assert isinstance(d1_ev, dict)
                self.assertGreater(d1_ev["minimal_reported_input_tokens"], 26500)
                if mode == "forced_cache_write_then_read":
                    self.assertEqual(d1_ev["minimal_cache_creation_input_tokens"], 26507)
                    self.assertEqual(d1_ev["delta_cache_read_input_tokens"], 26507)
                else:
                    self.assertEqual(d1_ev["minimal_cache_read_input_tokens"], 26507)
                    self.assertEqual(d1_ev["delta_cache_read_input_tokens"], 26507)

                self.assertEqual(probes["D7"]["status"], ProbeStatus.CONFIRMED_ANOMALY)
                d7_ev = probes["D7"]["evidence"]
                assert isinstance(d7_ev, dict)
                self.assertEqual(d7_ev["e_item_cache_read_tokens"], [26507, 26507])
                self.assertEqual(d7_ev["e_item_cache_read_threshold"], INPUT_EXCESS_TOLERANCE)
                self.assertEqual(raw["verdict"], VerdictLevel.CONFIRMED_ANOMALY)

    def test_anthropic_d7_cache_read_threshold_and_write_combinations(self) -> None:
        """Anthropic D7 cache reads <= 50 pass (recorded in evidence); > 50 alert; write rules (> 0) unchanged."""

        class _StubTransport:
            def __init__(self, protocol: str, pairs: List[Tuple[int, int]]) -> None:
                self.protocol = protocol
                self.model = "claude-sonnet-4-5" if protocol == "anthropic" else "gpt-5.4"
                self._pairs = list(pairs)

            def send_probe(self, probe_id: str, prompt: str, **kwargs) -> NormalizedResponse:
                w, r = self._pairs.pop(0)
                return NormalizedResponse(
                    status_code=200,
                    raw_body={},
                    headers={},
                    text="ACK",
                    message_id="msg_stub",
                    input_tokens=15 + w + r if self.protocol == "anthropic" else 15,
                    output_tokens=2,
                    cache_creation_input_tokens=w,
                    cache_read_input_tokens=r,
                    reasoning_tokens=0,
                    thinking_signature=None,
                    encrypted_reasoning=None,
                    cost_usd=0.0,
                    latency_ms=1.0,
                    uncached_input_tokens=15,
                )

        cases = (
            ("small_read_15_passes", [(0, 15), (0, 15)], ProbeStatus.NO_ANOMALY_OBSERVED),
            ("boundary_read_50_passes", [(0, 50), (0, 50)], ProbeStatus.NO_ANOMALY_OBSERVED),
            ("single_read_51_suspicious", [(0, 51), (0, 0)], ProbeStatus.SUSPICIOUS),
            ("double_read_51_confirmed", [(0, 51), (0, 51)], ProbeStatus.CONFIRMED_ANOMALY),
            ("single_read_26507_with_small_read_15_suspicious", [(0, 26507), (0, 15)], ProbeStatus.SUSPICIOUS),
            ("double_read_26507_confirmed", [(0, 26507), (0, 26507)], ProbeStatus.CONFIRMED_ANOMALY),
            ("write_plus_small_read_15_suspicious_only", [(128, 0), (0, 15)], ProbeStatus.SUSPICIOUS),
            ("write_plus_boundary_read_50_suspicious_only", [(128, 0), (0, 50)], ProbeStatus.SUSPICIOUS),
            ("write_plus_read_51_confirmed", [(26507, 0), (0, 51)], ProbeStatus.CONFIRMED_ANOMALY),
            ("write_plus_read_26507_confirmed", [(26507, 0), (0, 26507)], ProbeStatus.CONFIRMED_ANOMALY),
        )
        for name, pairs, expected_status in cases:
            with self.subTest(case=name):
                finding = probe_d7_cache_accounting(
                    _StubTransport("anthropic", pairs),  # type: ignore[arg-type]
                    full_check=False,
                )
                self.assertEqual(finding.status, expected_status)
                self.assertEqual(finding.evidence["e_item_cache_creation_tokens"], [p[0] for p in pairs])
                self.assertEqual(finding.evidence["e_item_cache_read_tokens"], [p[1] for p in pairs])
                self.assertEqual(finding.evidence["e_item_cache_read_threshold"], INPUT_EXCESS_TOLERANCE)

        # OpenAI protocols must NEVER alert on automatic cache reads in D7 even above 50 tokens.
        for proto in ("openai-chat", "openai-responses"):
            with self.subTest(openai_proto=proto):
                finding = probe_d7_cache_accounting(
                    _StubTransport(proto, [(0, 26507), (0, 26507)]),  # type: ignore[arg-type]
                    full_check=False,
                )
                self.assertEqual(finding.status, ProbeStatus.NO_ANOMALY_OBSERVED)
                self.assertEqual(finding.evidence["e_item_cache_read_tokens"], [26507, 26507])

    def test_openai_auto_cache_read_loopback_no_false_positive(self) -> None:
        """Loopback E2E: OpenAI automatic cached_tokens does not double-count D1 or trigger D7."""
        with FakeRelayServer(mode="openai_auto_cache_read") as relay:
            for protocol in ("openai-chat", "openai-responses"):
                with self.subTest(protocol=protocol), tempfile.TemporaryDirectory() as tmp:
                    code, _, stderr, raw, _ = _run_cli(
                        mode="quick",
                        base_url=relay.base_url,
                        out_dir=Path(tmp),
                        protocol=protocol,
                        model="gpt-5.4",
                    )
                    self.assertEqual(code, 0, msg=stderr)
                    probes = _probe_map(raw)
                    self.assertEqual(probes["D1"]["status"], ProbeStatus.NO_ANOMALY_OBSERVED)
                    self.assertEqual(probes["D7"]["status"], ProbeStatus.NO_ANOMALY_OBSERVED)
                    self.assertEqual(raw["verdict"], VerdictLevel.NO_ANOMALY_OBSERVED)
