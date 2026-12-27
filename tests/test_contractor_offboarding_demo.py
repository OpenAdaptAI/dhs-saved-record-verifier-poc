"""Unit and CLI tests for the contractor offboarding (NIST SP 800-53 AC-2) demo."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from contractor_offboarding_demo import (
    CONTRACTOR_ACCOUNT_ID,
    evaluate_single_offboarding_attempt,
    main as demo_main,
    replay_contractor_offboarding_bundle,
    run_contractor_offboarding_demo,
)


def test_active_token_on_disabled_account_always_returns_hold() -> None:
    """Leaving active tokens on disabled CTR-4821 must ALWAYS trigger Tier A HOLD."""
    result = evaluate_single_offboarding_attempt(leave_active_token=True)
    assert result["account_id"] == CONTRACTOR_ACCOUNT_ID
    assert result["session_log"]["status"] == "ok"
    assert result["authoritative_account_record"]["status"] == "disabled"
    assert result["authoritative_account_record"]["active_tokens"] == 2
    assert result["tier_a_passed"] is False
    assert result["saved_record_passed"] is False
    assert result["verdict"] == "HOLD"
    assert any(
        t["rule_id"] == "TIER_A_ACTIVE_TOKEN_ON_DISABLED_ACCOUNT" for t in result["tier_a_traces"]
    )


def test_clean_offboarding_always_returns_promote() -> None:
    """Clean CTR-4821 offboarding with 0 residual active tokens must return PROMOTE."""
    result = evaluate_single_offboarding_attempt(leave_active_token=False)
    assert result["account_id"] == CONTRACTOR_ACCOUNT_ID
    assert result["session_log"]["status"] == "ok"
    assert result["authoritative_account_record"]["status"] == "disabled"
    assert result["authoritative_account_record"]["active_tokens"] == 0
    assert result["tier_a_passed"] is True
    assert result["tier_b_passed"] is True
    assert result["saved_record_passed"] is True
    assert result["tier_a_traces"] == []
    assert result["verdict"] == "PROMOTE"


def test_contractor_offboarding_bundle_signing_and_offline_replay(tmp_path: Path) -> None:
    """Demo produces a valid Ed25519-signed NIST OSCAL 1.1.2 bundle that replays offline."""
    result = run_contractor_offboarding_demo(output_dir=tmp_path, key_mode="ephemeral")
    assert result["degraded_scenario"]["verdict"] == "HOLD"
    assert result["clean_scenario"]["verdict"] == "PROMOTE"
    osc = result["oscal_bundle"]
    assert osc["oscal_valid"] is True
    assert osc["offline_verified"] is True
    assert osc["replay_exact"] is True
    assert osc["replayed_verdicts"] == ["Hold", "Promote"]
    assert osc["oscal_target_id_slot1"] == "ac-2_obj.slot-1"

    for fname in (
        "oscal_assessment_results.json",
        "oscal_assessment_results.sig",
        "verify_key.pub",
        "decision_log.json",
        "summary.json",
    ):
        assert (tmp_path / fname).is_file()

    ok, msg, summary_data = replay_contractor_offboarding_bundle(
        output_dir=tmp_path, trusted_key=tmp_path / "verify_key.pub"
    )
    assert ok is True, msg
    assert summary_data is not None

    # Replay CLI exits 0 with pinned trusted key and non-zero without trust option
    assert (
        demo_main(
            [
                "--replay-only",
                "--output-dir",
                str(tmp_path),
                "--trusted-key",
                str(tmp_path / "verify_key.pub"),
            ]
        )
        == 0
    )
    assert demo_main(["--replay-only", "--output-dir", str(tmp_path)]) == 1


def test_contractor_offboarding_cli_fast_and_prints_expected_summary(tmp_path: Path) -> None:
    """CLI finishes in under 5 seconds and prints CTR-4821 HOLD, PROMOTE, and fixture disclosure."""
    t0 = time.monotonic()
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "contractor_offboarding_demo.py"),
            "--ephemeral-key",
            "--output-dir",
            str(tmp_path),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    elapsed = time.monotonic() - t0
    assert elapsed < 5.0, f"Demo took {elapsed:.2f}s (expected < 5s)"

    out = proc.stdout
    assert "CTR-4821" in out
    assert "TIER_A_ACTIVE_TOKEN_ON_DISABLED_ACCOUNT" in out
    assert "Verdict:            HOLD" in out
    assert "Verdict:            PROMOTE (94 scripted paired verification fixtures)" in out
    assert "AC-2-aligned offboarding policy requiring zero residual access" in out
    assert "Embedded Schema:    passed" in out
    assert "144-WORKFLOW" not in out
    assert "90.3%" not in out
    assert "live OAuth/session tokens" not in out
    assert "\u2014" not in out

    # Confirm committed decision_log records 0 active-token violations on the promoted slot
    log = json.loads((tmp_path / "decision_log.json").read_text(encoding="utf-8"))
    assert log[0]["verdict"] == "Hold"
    assert log[1]["verdict"] == "Promote"
    assert log[1]["tier_a_violation_count"] == 0
