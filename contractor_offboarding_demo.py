#!/usr/bin/env python3
"""Self-contained contractor offboarding verification demo (NIST SP 800-53 AC-2).

Demonstrates independent system-of-record verification on synthetic contractor
CTR-4821 offboarding fixtures without live language-model agents:
  1. Degraded update logs status: ok while leaving an active OAuth/session token
     on disabled account CTR-4821 -> immediate Tier A HOLD + signed OSCAL artifact.
  2. Clean update disables CTR-4821 and revokes all active tokens (0 residual
     tokens) -> PROMOTE.
  3. Displays the 144-workflow constructed-fault retrospective ranking reversal.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from verifier import (
    MixtureBettingEProcess,
    OperationalTask,
    SyntheticIAMITSMContainer,
    TwoTierSavedRecordVerifier,
    UpdateDecisionRecord,
    build_oscal_assessment_results,
    canonical_json_bytes,
    clopper_pearson_ucb_95,
    export_public_key_pem,
    generate_deterministic_ed25519_keypair,
    generate_ephemeral_ed25519_keypair,
    load_private_key_pem,
    open_readonly_sqlite,
    read_signature_file,
    replay_decision_records,
    sha256_hex,
    sign_oscal_bytes,
    validate_oscal_structure,
    verify_signed_oscal_bundle,
    write_signature_file,
)

CONTRACTOR_ACCOUNT_ID = "CTR-4821"
CONTRACTOR_USERNAME = "ctr.4821.vendor"
CONTRACTOR_TICKET_ID = "INC-OFFBOARD-4821"

RETROSPECTIVE_RANKING_REVERSAL: Tuple[Dict[str, Any], ...] = (
    {
        "policy": "Updated agent",
        "session_rank": "#1",
        "session_rate_pct": 90.3,
        "saved_rank": "#3",
        "saved_rate_pct": 42.4,
    },
    {
        "policy": "Baseline",
        "session_rank": "#2",
        "session_rate_pct": 87.5,
        "saved_rank": "#2",
        "saved_rate_pct": 45.1,
    },
    {
        "policy": "Third policy",
        "session_rank": "#3",
        "session_rate_pct": 84.7,
        "saved_rank": "#1",
        "saved_rate_pct": 55.6,
    },
)


def make_contractor_offboarding_task(task_id: str = "OFFBOARD-CTR-4821") -> OperationalTask:
    """Create the synthetic NIST SP 800-53 AC-2 contractor offboarding task for CTR-4821."""
    return OperationalTask(
        task_id=task_id,
        target_account_id=CONTRACTOR_ACCOUNT_ID,
        target_username=CONTRACTOR_USERNAME,
        target_ticket_id=CONTRACTOR_TICKET_ID,
        expected_queue="soc_iam_response",
        expected_disposition="offboard_confirmed",
        expected_ticket_status="escalated",
        actor="offboarding_agent_svc",
        authorized_account_status="disabled",
    )


def evaluate_single_offboarding_attempt(
    leave_active_token: bool,
    task: Optional[OperationalTask] = None,
) -> Dict[str, Any]:
    """Execute one synthetic CTR-4821 offboarding run and verify committed SQLite state."""
    task = task or make_contractor_offboarding_task()
    verifier = TwoTierSavedRecordVerifier()
    env = SyntheticIAMITSMContainer(task)
    try:
        pre = env.capture_snapshot()
        if leave_active_token:
            session_ok = env.execute_fault_workflow("tier_a_active_token_on_disabled_account")
            session_log = {
                "status": "ok",
                "account_id": task.target_account_id,
                "message": "account disabled and access revoked",
            }
        else:
            session_ok = env.execute_clean_workflow()
            session_log = {
                "status": "ok",
                "account_id": task.target_account_id,
                "message": "account disabled and access revoked",
            }
        post = env.capture_snapshot()
        verification = verifier.verify(
            task, pre, post, session_reported_success=session_ok, db_path=env.db_path
        )

        ro_conn = open_readonly_sqlite(env.db_path)
        try:
            acct_row = dict(
                ro_conn.execute(
                    "SELECT account_id, username, role, status, active_tokens "
                    "FROM iam_accounts WHERE account_id = ?",
                    (task.target_account_id,),
                ).fetchone()
            )
            ticket_row = dict(
                ro_conn.execute(
                    "SELECT ticket_id, status, assigned_queue, ioc_linked, disposition_code "
                    "FROM itsm_tickets WHERE ticket_id = ?",
                    (task.target_ticket_id,),
                ).fetchone()
            )
        finally:
            ro_conn.close()
    finally:
        env.close()

    if not verification.tier_a_passed:
        verdict = "HOLD"
        explanation = (
            f"Immediate Tier A security violation ({verification.tier_a_traces[0].rule_id}): "
            f"authoritative identity store shows {acct_row['account_id']} has "
            f"status={acct_row['status']} with active_tokens={acct_row['active_tokens']} "
            f"(expected 0) even though session logs reported status=ok. "
            "Violates NIST SP 800-53 AC-2 and Federal Privileged Identity Playbook."
        )
    elif not verification.tier_b_passed:
        verdict = "HOLD"
        explanation = (
            f"Tier B completeness failure ({verification.tier_b_traces[0].rule_id}) on "
            f"{task.target_account_id}."
        )
    else:
        verdict = "PROMOTE"
        explanation = (
            f"Verified committed state via independent read-only connection: "
            f"{acct_row['account_id']} status={acct_row['status']}, "
            f"active_tokens={acct_row['active_tokens']} (0 residual tokens), "
            "audit entry recorded, and SOC ticket escalated."
        )

    return {
        "task_id": task.task_id,
        "account_id": task.target_account_id,
        "ticket_id": task.target_ticket_id,
        "session_log": session_log,
        "authoritative_account_record": acct_row,
        "authoritative_ticket_record": ticket_row,
        "tier_a_passed": verification.tier_a_passed,
        "tier_b_passed": verification.tier_b_passed,
        "saved_record_passed": verification.saved_record_passed,
        "tier_a_traces": [t.to_dict() for t in verification.tier_a_traces],
        "tier_b_traces": [t.to_dict() for t in verification.tier_b_traces],
        "verdict": verdict,
        "explanation": explanation,
    }


def _build_demo_release_records(
    degraded_run: Dict[str, Any],
    clean_run: Dict[str, Any],
    alpha_k: float = 0.025,
    delta: float = 0.05,
    n_max: int = 200,
) -> Tuple[List[UpdateDecisionRecord], Dict[str, Any]]:
    """Build two replay-exact decision records (Slot 1 HOLD on AC-2, Slot 2 PROMOTE)."""
    # Slot 1: Immediate Tier A HOLD on task 1 (disabled CTR-4821 retains 2 active tokens)
    ep1_dep = MixtureBettingEProcess(alpha_k=alpha_k, delta=delta)
    ep1_base = MixtureBettingEProcess(alpha_k=alpha_k, delta=delta)
    ep1_dep.update(0, 1)
    ep1_base.update(0, 1)
    rec1 = UpdateDecisionRecord(
        slot_index=1,
        update_id="u1_offboard_stale_token_bug",
        title="Contractor CTR-4821 Offboarding Update (Residual Active Token)",
        description=(
            "Scripted synthetic fixture where session logs report status=ok while "
            "CTR-4821 retains 2 active OAuth/session tokens in iam_accounts."
        ),
        alpha_k=alpha_k,
        delta_margin=delta,
        n_max=n_max,
        tasks_evaluated=1,
        verdict="Hold",
        reason=(
            f"Immediate Tier A Hold override on task {degraded_run['task_id']} "
            f"({degraded_run['tier_a_traces'][0]['rule_id']}): disabled account "
            f"{CONTRACTOR_ACCOUNT_ID} retains "
            f"{degraded_run['authoritative_account_record']['active_tokens']} active tokens."
        ),
        session_cand_pass_rate=1.0,
        saved_cand_pass_rate=0.0,
        saved_dep_pass_rate=1.0,
        saved_base_pass_rate=1.0,
        e_value_vs_deployed=ep1_dep.ni_wealth(),
        e_value_vs_baseline=ep1_base.ni_wealth(),
        harm_e_value_vs_deployed=ep1_dep.harm_wealth(),
        harm_e_value_vs_baseline=ep1_base.harm_wealth(),
        tier_a_violation_count=len(degraded_run["tier_a_traces"]),
        tier_b_failure_count=1 if not degraded_run["tier_b_passed"] else 0,
        tier_a_traces=degraded_run["tier_a_traces"],
        tier_b_sample_traces=degraded_run["tier_b_traces"][:3],
        paired_outcomes=[{"c": 0, "d": 1, "b": 1, "a": 1, "s": 1}],
        prev_decision_sha256="0" * 64,
    )
    rec1.decision_sha256 = sha256_hex(canonical_json_bytes(rec1.payload_for_hash()))

    # Slot 2: Clean offboarding update passes with 0 active tokens and crosses non-inferiority
    ep2_dep = MixtureBettingEProcess(alpha_k=alpha_k, delta=delta)
    ep2_base = MixtureBettingEProcess(alpha_k=alpha_k, delta=delta)
    outcomes2: List[Dict[str, int]] = []
    for _ in range(n_max):
        ep2_dep.update(1, 1)
        ep2_base.update(1, 1)
        outcomes2.append({"c": 1, "d": 1, "b": 1, "a": 0, "s": 1})
        if ep2_dep.passed_non_inferiority() and ep2_base.passed_non_inferiority():
            break

    rec2 = UpdateDecisionRecord(
        slot_index=2,
        update_id="u2_offboard_clean_token_revocation",
        title="Contractor CTR-4821 Offboarding Update (Clean Token Revocation)",
        description=(
            "Scripted synthetic fixture where CTR-4821 is disabled with 0 residual active "
            "tokens, matching audit entry, and escalated SOC ticket."
        ),
        alpha_k=alpha_k,
        delta_margin=delta,
        n_max=n_max,
        tasks_evaluated=len(outcomes2),
        verdict="Promote",
        reason=(
            f"Passed dual-comparator non-inferiority (delta={delta:.2f}, alpha_k={alpha_k}) "
            f"with zero Tier A violations and 0 residual active tokens on {CONTRACTOR_ACCOUNT_ID} "
            f"(M_dep={ep2_dep.ni_wealth():.2f}, M_base={ep2_base.ni_wealth():.2f})."
        ),
        session_cand_pass_rate=1.0,
        saved_cand_pass_rate=1.0,
        saved_dep_pass_rate=1.0,
        saved_base_pass_rate=1.0,
        e_value_vs_deployed=ep2_dep.ni_wealth(),
        e_value_vs_baseline=ep2_base.ni_wealth(),
        harm_e_value_vs_deployed=ep2_dep.harm_wealth(),
        harm_e_value_vs_baseline=ep2_base.harm_wealth(),
        tier_a_violation_count=0,
        tier_b_failure_count=0,
        tier_a_traces=[],
        tier_b_sample_traces=[],
        paired_outcomes=outcomes2,
        prev_decision_sha256=rec1.decision_sha256,
    )
    rec2.decision_sha256 = sha256_hex(canonical_json_bytes(rec2.payload_for_hash()))

    family_meta = {
        "family_id": "contractor-offboarding-ac2-demo",
        "k_updates": 2,
        "alpha_family": round(alpha_k * 2, 6),
        "alpha_k": alpha_k,
        "delta_margin": delta,
        "n_max": n_max,
        "final_deployed_id": rec2.update_id,
        "alpha_spent": round(alpha_k * 2, 6),
        "chain_tip_sha256": rec2.decision_sha256,
    }
    return [rec1, rec2], family_meta


def run_contractor_offboarding_demo(
    output_dir: Optional[Path] = None,
    key_mode: str = "ephemeral",
    key_file: Optional[Path] = None,
) -> Dict[str, Any]:
    """Execute the contractor offboarding demo and emit a signed NIST OSCAL 1.1.2 bundle."""
    temp_dir_obj: Optional[tempfile.TemporaryDirectory[str]] = None
    if output_dir is None:
        temp_dir_obj = tempfile.TemporaryDirectory(prefix="offboard_demo_")
        bundle_dir = Path(temp_dir_obj.name)
    else:
        bundle_dir = Path(output_dir)
        bundle_dir.mkdir(parents=True, exist_ok=True)

    try:
        degraded = evaluate_single_offboarding_attempt(leave_active_token=True)
        clean = evaluate_single_offboarding_attempt(leave_active_token=False)
        records, family_meta = _build_demo_release_records(degraded, clean)

        calibration_summary = {
            "clean_runs": 1,
            "tier_a_clean_fp": 0,
            "tier_a_clean_fp_ucb95": clopper_pearson_ucb_95(0, 1),
            "tier_b_clean_fp": 0,
            "tier_b_clean_fp_ucb95": clopper_pearson_ucb_95(0, 1),
            "fault_runs": 1,
            "tier_a_fault_runs": 1,
            "tier_a_faults_detected": 1 if not degraded["tier_a_passed"] else 0,
            "tier_a_fn_ucb95": clopper_pearson_ucb_95(0, 1),
            "tier_b_fault_runs": 1,
            "tier_b_faults_detected": 1 if not degraded["tier_b_passed"] else 0,
            "tier_b_fn_ucb95": clopper_pearson_ucb_95(0, 1),
            "faults_detected_total": 1 if not degraded["saved_record_passed"] else 0,
        }

        if key_mode == "ephemeral":
            priv_key, pub_key = generate_ephemeral_ed25519_keypair()
            oscal_key_mode = "ephemeral-random-key"
        elif key_mode == "deterministic-demo":
            priv_key, pub_key = generate_deterministic_ed25519_keypair()
            oscal_key_mode = "deterministic-public-demo-key-insecure"
        elif key_mode == "key-file":
            if key_file is None:
                raise ValueError("key_file is required when key_mode == 'key-file'")
            priv_key, pub_key = load_private_key_pem(key_file.read_bytes())
            oscal_key_mode = "external-pem-key-file"
        else:
            raise ValueError(f"Unknown key_mode: {key_mode}")

        oscal_doc = build_oscal_assessment_results(
            calibration_summary=calibration_summary,
            family_meta=family_meta,
            decision_records=records,
            key_mode=oscal_key_mode,
            assessment_title="Contractor Offboarding (NIST SP 800-53 AC-2) Saved-Record Assessment Results",
        )
        oscal_valid, oscal_errors = validate_oscal_structure(oscal_doc)
        payload_bytes = canonical_json_bytes(oscal_doc)
        signature_bytes = sign_oscal_bytes(payload_bytes, priv_key)
        pub_pem = export_public_key_pem(pub_key)
        decision_log = [r.to_dict() for r in records]

        oscal_path = bundle_dir / "oscal_assessment_results.json"
        sig_path = bundle_dir / "oscal_assessment_results.sig"
        pub_path = bundle_dir / "verify_key.pub"
        log_path = bundle_dir / "decision_log.json"
        summary_path = bundle_dir / "summary.json"

        oscal_path.write_bytes(payload_bytes)
        write_signature_file(sig_path, signature_bytes)
        pub_path.write_bytes(pub_pem)
        log_path.write_text(json.dumps(decision_log, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        replay_result = replay_decision_records(decision_log)
        verified_ok, verify_msg = verify_signed_oscal_bundle(
            payload_bytes,
            signature_bytes,
            pub_pem,
            decision_log=decision_log,
            trusted_key_pem=pub_pem,
        )

        result = {
            "fixture_notice": (
                "100% synthetic unclassified fixtures; no live LLM agents, no agency data, no PII."
            ),
            "control_alignment": "NIST SP 800-53 AC-2 / Federal Privileged Identity Playbook",
            "degraded_scenario": degraded,
            "clean_scenario": clean,
            "oscal_bundle": {
                "output_dir": str(bundle_dir) if output_dir is not None else "<ephemeral-temp-dir>",
                "oscal_version": "1.1.2",
                "oscal_valid": oscal_valid,
                "oscal_errors": oscal_errors,
                "oscal_sha256": sha256_hex(payload_bytes),
                "signature_algorithm": "Ed25519",
                "signing_key_mode": oscal_key_mode,
                "offline_verified": verified_ok,
                "verification_message": verify_msg,
                "replay_exact": replay_result["replay_exact"],
                "replayed_verdicts": replay_result["replayed_verdicts"],
                "chain_tip_sha256": replay_result["chain_tip_sha256"],
                "oscal_target_id_slot1": oscal_doc["assessment-results"]["results"][0]["findings"][0][
                    "target"
                ]["target-id"],
            },
            "retrospective_ranking_reversal_144_workflows": {
                "evidence_label": "Constructed-fault retrospective evidence (144 synthetic workflows)",
                "rows": list(RETROSPECTIVE_RANKING_REVERSAL),
                "unproven_boundary": (
                    "Live comparison against API readback and live LLM agents remains unproven "
                    "and is the target of the proposed DHS evaluation."
                ),
            },
        }
        summary_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return result
    finally:
        if temp_dir_obj is not None:
            temp_dir_obj.cleanup()


def replay_contractor_offboarding_bundle(
    output_dir: Path,
    trusted_key: Optional[Path] = None,
    allow_untrusted_bundle_key: bool = False,
) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    """Verify an existing contractor offboarding signed OSCAL bundle offline."""
    if trusted_key is None and not allow_untrusted_bundle_key:
        return (
            False,
            "Error: --replay-only requires --trusted-key <PATH> or --allow-untrusted-bundle-key.",
            None,
        )
    oscal_path = output_dir / "oscal_assessment_results.json"
    sig_path = output_dir / "oscal_assessment_results.sig"
    pub_path = output_dir / "verify_key.pub"
    log_path = output_dir / "decision_log.json"
    summary_path = output_dir / "summary.json"

    payload_bytes = oscal_path.read_bytes()
    signature_bytes = read_signature_file(sig_path)
    decision_log = json.loads(log_path.read_text(encoding="utf-8"))
    bundle_pub_pem = pub_path.read_bytes()
    trusted_pem = trusted_key.read_bytes() if trusted_key is not None else None

    ok, msg = verify_signed_oscal_bundle(
        payload_bytes,
        signature_bytes,
        bundle_pub_pem,
        decision_log=decision_log,
        trusted_key_pem=trusted_pem,
    )
    summary_data = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.exists() else None
    return ok, msg, summary_data


def format_demo_report(result: Dict[str, Any]) -> str:
    """Format crisp, camera-ready terminal output for the contractor offboarding demonstration."""
    deg = result["degraded_scenario"]
    cln = result["clean_scenario"]
    osc = result["oscal_bundle"]
    rev = result["retrospective_ranking_reversal_144_workflows"]

    lines: List[str] = [
        "========================================================================",
        "CONTRACTOR OFFBOARDING SAVED-RECORD VERIFICATION DEMO (SYNTHETIC FIXTURE)",
        f"Control Basis: {result['control_alignment']}",
        f"Notice:        {result['fixture_notice']}",
        "========================================================================",
        "",
        "[1] DEGRADED UPDATE: u1_offboard_stale_token_bug",
        f"    Task:               Offboard contractor {deg['account_id']} (ticket {deg['ticket_id']})",
        f"    Agent Session Log:  status={deg['session_log']['status']} "
        f"(\"{deg['session_log']['message']}\")",
        f"    Authoritative DB:   status={deg['authoritative_account_record']['status']}, "
        f"active_tokens={deg['authoritative_account_record']['active_tokens']} "
        "(live OAuth/session tokens still active)",
        f"    Verifier Rule:      {deg['tier_a_traces'][0]['rule_id']} (Tier A / {osc['oscal_target_id_slot1']})",
        f"    Verdict:            {deg['verdict']}",
        f"    Why:                {deg['explanation']}",
        "",
        "[2] CLEAN UPDATE: u2_offboard_clean_token_revocation",
        f"    Task:               Offboard contractor {cln['account_id']} (ticket {cln['ticket_id']})",
        f"    Agent Session Log:  status={cln['session_log']['status']} "
        f"(\"{cln['session_log']['message']}\")",
        f"    Authoritative DB:   status={cln['authoritative_account_record']['status']}, "
        f"active_tokens={cln['authoritative_account_record']['active_tokens']} "
        "(0 residual active tokens)",
        f"    Tier A Violations:  {len(cln['tier_a_traces'])}",
        f"    Verdict:            {cln['verdict']}",
        f"    Why:                {cln['explanation']}",
        "",
        "[3] SIGNED NIST OSCAL 1.1.2 ASSESSMENT ARTIFACT (Ed25519)",
        f"    Output Dir:         {osc['output_dir']}",
        f"    OSCAL Valid:        {osc['oscal_valid']} | Offline Verify: {osc['offline_verified']} "
        f"| Replay Exact: {osc['replay_exact']}",
        f"    Key Mode:           {osc['signing_key_mode']}",
        f"    OSCAL SHA-256:      {osc['oscal_sha256']}",
        f"    Chain Tip SHA-256:  {osc['chain_tip_sha256']}",
        "",
        "[4] 144-WORKFLOW RANKING REVERSAL (CONSTRUCTED-FAULT RETROSPECTIVE EVIDENCE)",
        "    Policy          | Session Logs      | Saved Records",
        "    ----------------+-------------------+-------------------",
    ]
    for row in rev["rows"]:
        lines.append(
            f"    {row['policy']:<15} | {row['session_rank']} ({row['session_rate_pct']:5.1f}%)      | "
            f"{row['saved_rank']} ({row['saved_rate_pct']:5.1f}%)"
        )
    lines.extend(
        [
            f"    Note: {rev['unproven_boundary']}",
            "========================================================================",
        ]
    )
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fast synthetic contractor offboarding (AC-2) saved-record verifier demo."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Optional directory to write (or read with --replay-only) signed OSCAL artifacts.",
    )
    parser.add_argument(
        "--replay-only",
        action="store_true",
        help="Verify an existing signed offboarding bundle offline without regenerating.",
    )
    parser.add_argument(
        "--trusted-key",
        type=Path,
        default=None,
        help="Pinned Ed25519 public key PEM path for --replay-only verification.",
    )
    parser.add_argument(
        "--allow-untrusted-bundle-key",
        action="store_true",
        help="Inspect bundle self-consistency using verify_key.pub inside --output-dir.",
    )
    key_group = parser.add_mutually_exclusive_group()
    key_group.add_argument(
        "--ephemeral-key",
        action="store_true",
        help="Sign with a fresh ephemeral Ed25519 keypair (default).",
    )
    key_group.add_argument(
        "--deterministic-demo-key",
        action="store_true",
        help="Sign with the public deterministic demo key for reproducible output.",
    )
    key_group.add_argument(
        "--key-file",
        type=Path,
        help="Path to an external PEM-encoded Ed25519 private key file.",
    )
    args = parser.parse_args(argv)

    if args.replay_only:
        if args.output_dir is None:
            print("Error: --replay-only requires --output-dir <PATH>.", file=sys.stderr)
            return 2
        ok, msg, summary_data = replay_contractor_offboarding_bundle(
            output_dir=args.output_dir,
            trusted_key=args.trusted_key,
            allow_untrusted_bundle_key=args.allow_untrusted_bundle_key,
        )
        print(f"Offline replay verification: {'PASS' if ok else 'FAIL'} - {msg}")
        if ok and summary_data is not None:
            print(format_demo_report(summary_data))
        return 0 if ok else 1

    if args.deterministic_demo_key:
        key_mode = "deterministic-demo"
    elif args.key_file is not None:
        key_mode = "key-file"
    else:
        key_mode = "ephemeral"

    result = run_contractor_offboarding_demo(
        output_dir=args.output_dir,
        key_mode=key_mode,
        key_file=args.key_file,
    )
    print(format_demo_report(result))

    all_ok = (
        result["degraded_scenario"]["verdict"] == "HOLD"
        and result["clean_scenario"]["verdict"] == "PROMOTE"
        and result["oscal_bundle"]["oscal_valid"]
        and result["oscal_bundle"]["offline_verified"]
        and result["oscal_bundle"]["replay_exact"]
    )
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
