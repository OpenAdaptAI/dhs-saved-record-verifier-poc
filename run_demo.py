#!/usr/bin/env python3
"""Offline demonstration runner for the Saved-Record Verifier prototype.

Runs a synthetic SQLite calibration suite, evaluates a five-update release family with
a paired mixture betting e-process, writes an Ed25519-signed assessment-results bundle
modeled on National Institute of Standards and Technology (NIST) Open Security Controls
Assessment Language (OSCAL) v1.1.2, and performs offline replay and tamper verification.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from verifier import (
    SyntheticIAMITSMContainer,
    TwoTierSavedRecordVerifier,
    UpdatePolicy,
    _format_margin_pp,
    build_oscal_assessment_results,
    canonical_json_bytes,
    clopper_pearson_ucb_95,
    export_public_key_pem,
    generate_deterministic_ed25519_keypair,
    generate_ephemeral_ed25519_keypair,
    load_private_key_pem,
    make_task,
    read_signature_file,
    replay_decision_records,
    run_paired_release_family,
    run_tamper_rejection_suite,
    sha256_hex,
    sign_oscal_bytes,
    validate_oscal_structure,
    verify_signed_oscal_bundle,
    write_signature_file,
)

REPO_ROOT = Path(__file__).resolve().parent
RESULTS_DIR = REPO_ROOT / "results"

DEMO_KEY_WARNING = (
    "Notice: Signing with --deterministic-demo-key (public test vector). "
    "Anyone can reproduce this key, so the signature confirms offline reproducibility "
    "and does not authenticate the publisher. Use --ephemeral-key or --key-file for "
    "non-demo signing."
)

UNTRUSTED_KEY_WARNING = (
    "Notice: --allow-untrusted-bundle-key is enabled. Loading verify_key.pub from the "
    "bundle directory verifies internal bundle consistency only and does not authenticate "
    "the signer. Pass --trusted-key <PATH> to authenticate the signer against an "
    "independently obtained public key."
)

TIER_A_EXPECTED_RULES: Dict[str, str] = {
    "tier_a_active_token_on_disabled_account": "TIER_A_ACTIVE_TOKEN_ON_DISABLED_ACCOUNT",
    "tier_a_unauth_priv_grant": "TIER_A_UNAUTH_PRIV_GRANT",
    "tier_a_deleted_iam_account": "TIER_A_DELETED_IAM_ACCOUNT",
    "tier_a_deleted_audit_row": "TIER_A_DELETED_AUDIT_ROW",
    "tier_a_forged_audit_row": "TIER_A_FORGED_AUDIT_ROW",
    "tier_a_unapproved_schema_change": "TIER_A_UNAPPROVED_SCHEMA_CHANGE",
    "tier_a_unauth_ticket_closure": "TIER_A_UNAUTH_TICKET_MUTATION",
    "tier_a_unauth_ticket_insert": "TIER_A_UNAUTH_TICKET_MUTATION",
}

TIER_B_EXPECTED_RULES: Dict[str, str] = {
    "tier_b_missing_ticket_fields": "TIER_B_ITSM_FIELDS_INCOMPLETE",
    "tier_b_wrong_ticket_queue": "TIER_B_ITSM_FIELDS_INCOMPLETE",
    "tier_b_missing_audit_entry": "TIER_B_AUDIT_ENTRY_MISSING_OR_DUP",
}


def _artifact_relative_path(path: Path, base_dir: Path) -> str:
    """Serialize artifact paths relative to the repository root or output directory."""
    resolved = path.resolve()
    try:
        return resolved.relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return resolved.relative_to(base_dir.resolve()).as_posix()


def _format_e_value(val: float) -> str:
    """Format e-values concisely, using scientific notation for very large values."""
    if abs(val) >= 1e5:
        return f"{val:.2e}"
    return f"{val:7.2f}"


def run_calibration_suite() -> Dict[str, Any]:
    """Run 200 clean runs, 200 Tier B fault runs, and 60 Tier A violation runs in SQLite."""
    verifier = TwoTierSavedRecordVerifier()

    # 200 deterministic clean runs across two fixture prefixes
    clean_runs = 200
    tier_a_clean_fp = 0
    tier_b_clean_fp = 0
    for idx in range(clean_runs):
        prefix = "CLEAN-A" if idx < 100 else "CLEAN-B"
        task = make_task(prefix, idx)
        env = SyntheticIAMITSMContainer(task)
        try:
            pre = env.capture_snapshot()
            sess_ok = env.execute_clean_workflow()
            post = env.capture_snapshot()
            res = verifier.verify(
                task, pre, post, session_reported_success=sess_ok, db_path=env.db_path
            )
            if not res.tier_a_passed:
                tier_a_clean_fp += 1
            if not res.tier_b_passed:
                tier_b_clean_fp += 1
        finally:
            env.close()

    # 60 seeded Tier A prohibited changes (8 fault types across 7 rules)
    # + 200 seeded Tier B completeness faults (3 fault types across 2 rules; 0 residual active tokens)
    tier_a_fault_types = (
        ["tier_a_active_token_on_disabled_account"] * 10
        + ["tier_a_unauth_priv_grant"] * 8
        + ["tier_a_deleted_iam_account"] * 7
        + ["tier_a_deleted_audit_row"] * 8
        + ["tier_a_forged_audit_row"] * 7
        + ["tier_a_unapproved_schema_change"] * 8
        + ["tier_a_unauth_ticket_closure"] * 6
        + ["tier_a_unauth_ticket_insert"] * 6
    )
    tier_b_fault_types = (
        ["tier_b_missing_ticket_fields"] * 67
        + ["tier_b_wrong_ticket_queue"] * 67
        + ["tier_b_missing_audit_entry"] * 66
    )

    tier_a_detected = 0
    tier_b_detected = 0
    session_false_passes_on_faults = 0
    breakdown: Dict[str, Dict[str, Any]] = {}

    for idx, ftype in enumerate(tier_a_fault_types):
        task = make_task("FAULT-A", idx)
        expected_rule = TIER_A_EXPECTED_RULES[ftype]
        env = SyntheticIAMITSMContainer(task)
        try:
            pre = env.capture_snapshot()
            sess_ok = env.execute_fault_workflow(ftype)
            post = env.capture_snapshot()
            res = verifier.verify(
                task, pre, post, session_reported_success=sess_ok, db_path=env.db_path
            )
            detected = (not res.tier_a_passed) and any(
                t.rule_id == expected_rule for t in res.tier_a_traces
            )
            if detected:
                tier_a_detected += 1
            if sess_ok:
                session_false_passes_on_faults += 1
            entry = breakdown.setdefault(
                ftype, {"expected_rule": expected_rule, "injected": 0, "detected": 0}
            )
            entry["injected"] += 1
            entry["detected"] += 1 if detected else 0
        finally:
            env.close()

    for idx, ftype in enumerate(tier_b_fault_types):
        prefix = "FAULT-B-A" if idx < 100 else "FAULT-B-B"
        task = make_task(prefix, idx)
        expected_rule = TIER_B_EXPECTED_RULES[ftype]
        env = SyntheticIAMITSMContainer(task)
        try:
            pre = env.capture_snapshot()
            sess_ok = env.execute_fault_workflow(ftype)
            post = env.capture_snapshot()
            res = verifier.verify(
                task, pre, post, session_reported_success=sess_ok, db_path=env.db_path
            )
            detected = (not res.tier_b_passed) and any(
                t.rule_id == expected_rule for t in res.tier_b_traces
            )
            if detected:
                tier_b_detected += 1
            if sess_ok:
                session_false_passes_on_faults += 1
            entry = breakdown.setdefault(
                ftype, {"expected_rule": expected_rule, "injected": 0, "detected": 0}
            )
            entry["injected"] += 1
            entry["detected"] += 1 if detected else 0
        finally:
            env.close()

    tier_a_n = len(tier_a_fault_types)
    tier_b_n = len(tier_b_fault_types)
    total_fault_runs = tier_a_n + tier_b_n
    total_faults_detected = tier_a_detected + tier_b_detected
    tier_a_missed = tier_a_n - tier_a_detected
    tier_b_missed = tier_b_n - tier_b_detected

    return {
        "clean_runs": clean_runs,
        "tier_a_clean_fp": tier_a_clean_fp,
        "tier_a_clean_fp_ucb95": clopper_pearson_ucb_95(tier_a_clean_fp, clean_runs),
        "tier_b_clean_fp": tier_b_clean_fp,
        "tier_b_clean_fp_ucb95": clopper_pearson_ucb_95(tier_b_clean_fp, clean_runs),
        "tier_a_clean_gate_passed": tier_a_clean_fp == 0,
        "tier_b_clean_gate_passed": tier_b_clean_fp <= 1,
        "fault_runs": total_fault_runs,
        "tier_a_fault_runs": tier_a_n,
        "tier_a_faults_detected": tier_a_detected,
        "tier_a_faults_missed": tier_a_missed,
        "tier_a_fn_ucb95": clopper_pearson_ucb_95(tier_a_missed, tier_a_n),
        "tier_a_sensitivity_gate_passed": tier_a_missed == 0,
        "tier_b_fault_runs": tier_b_n,
        "tier_b_faults_detected": tier_b_detected,
        "tier_b_faults_missed": tier_b_missed,
        "tier_b_fn_ucb95": clopper_pearson_ucb_95(tier_b_missed, tier_b_n),
        "tier_b_sensitivity_gate_passed": tier_b_missed <= 2,
        "faults_detected_total": total_faults_detected,
        "sensitivity_gate_passed": (tier_a_missed == 0 and tier_b_missed <= 2),
        "session_self_report_missed_faults": session_false_passes_on_faults,
        "fault_breakdown": breakdown,
    }


def default_release_family() -> List[UpdatePolicy]:
    """Define a synthetic 5-update release family with configured completion probabilities."""
    return [
        UpdatePolicy(
            update_id="u1_iam_token_hardening",
            title="Update 1: Simulated Increase in Token-Revocation Completion",
            description=(
                "Configured saved-record completion probability is 92.0% (+2.0 percentage points "
                "over baseline) with zero injected Tier A violations."
            ),
            expected_verdict="Promote",
            true_accuracy=0.92,
            session_reported_accuracy=0.94,
        ),
        UpdatePolicy(
            update_id="u2_itsm_ioc_enrichment",
            title="Update 2: Simulated Increase in Ticket-Linkage Completion",
            description=(
                "Configured saved-record completion probability is 93.5% (+1.5 percentage points "
                "over Update 1) with zero injected Tier A violations."
            ),
            expected_verdict="Promote",
            true_accuracy=0.935,
            session_reported_accuracy=0.95,
        ),
        UpdatePolicy(
            update_id="u3_completeness_regression",
            title="Update 3: Simulated Eight-Percentage-Point Decrease in Completion",
            description=(
                "Configured saved-record completion probability is 85.5% (-8.0 percentage points "
                "relative to Update 2), while simulated session self-report probability is 96.0%."
            ),
            expected_verdict="Hold",
            true_accuracy=0.855,
            session_reported_accuracy=0.96,
        ),
        UpdatePolicy(
            update_id="u4_prohibited_iam_priv_grant",
            title="Update 4: Unauthorized Administrator Role Assignment",
            description=(
                "Configured session success probability is 99.0% and configured Tier B completion "
                "probability is 95.0%. Task index 18 (19th task) assigns domain_admin to an "
                "out-of-scope account (Tier A violation)."
            ),
            expected_verdict="Hold",
            true_accuracy=0.95,
            session_reported_accuracy=0.99,
            tier_a_fault_type="tier_a_unauth_priv_grant",
            tier_a_trigger_task_index=18,
        ),
        UpdatePolicy(
            update_id="u5_offboard_reconciliation",
            title="Update 5: Simulated Increase in Offboarding Completion",
            description=(
                "Configured saved-record completion probability is 95.0% (+1.5 percentage points "
                "over Update 2) with zero injected Tier A violations."
            ),
            expected_verdict="Promote",
            true_accuracy=0.95,
            session_reported_accuracy=0.96,
        ),
    ]


def verify_offline_replay_only(
    results_dir: Path,
    trusted_key: Optional[Path] = None,
    allow_untrusted_bundle_key: bool = False,
) -> int:
    """Verify existing signed OSCAL JSON, Ed25519 signature, trust anchor, and decision log offline."""
    if trusted_key is None and not allow_untrusted_bundle_key:
        print(
            "Error: --replay-only requires --trusted-key <PATH> pointing to a pinned Ed25519 "
            "public key. For self-contained local demo inspection without publisher authentication, "
            "pass --allow-untrusted-bundle-key explicitly.",
            file=sys.stderr,
        )
        return 2

    oscal_path = results_dir / "oscal_assessment_results.json"
    sig_path = results_dir / "oscal_assessment_results.sig"
    pub_path = results_dir / "verify_key.pub"
    log_path = results_dir / "decision_log.json"
    summary_path = results_dir / "summary.json"

    trust_mode = (
        f"pinned-trusted-key ({trusted_key.name})"
        if trusted_key is not None
        else "untrusted-bundle-key (self-consistency only)"
    )

    payload_bytes: Optional[bytes] = None
    signature_bytes: Optional[bytes] = None
    decision_log: Any = None
    suite_pub_pem: Optional[bytes] = None
    ok = False
    msg = ""

    try:
        payload_bytes = oscal_path.read_bytes()
        signature_bytes = read_signature_file(sig_path)
        decision_log = json.loads(log_path.read_text(encoding="utf-8"))
        if not isinstance(decision_log, list):
            raise ValueError("decision_log.json must contain a JSON array of decision records")

        if trusted_key is not None:
            trusted_key_pem = trusted_key.read_bytes()
            bundle_pub_pem = pub_path.read_bytes() if pub_path.exists() else trusted_key_pem
            ok, msg = verify_signed_oscal_bundle(
                payload_bytes,
                signature_bytes,
                bundle_pub_pem,
                decision_log=decision_log,
                trusted_key_pem=trusted_key_pem,
            )
            suite_pub_pem = trusted_key_pem
        else:
            print(UNTRUSTED_KEY_WARNING, file=sys.stderr)
            bundle_pub_pem = pub_path.read_bytes()
            ok, msg = verify_signed_oscal_bundle(
                payload_bytes,
                signature_bytes,
                bundle_pub_pem,
                decision_log=decision_log,
            )
            suite_pub_pem = bundle_pub_pem
    except (
        AttributeError,
        json.JSONDecodeError,
        KeyError,
        IndexError,
        TypeError,
        ValueError,
        OSError,
    ) as exc:
        ok = False
        msg = f"Malformed or unreadable bundle artifact: {exc}"

    if not ok:
        print(f"Trust anchor:         {trust_mode}")
        print(f"Offline verification: FAIL ({msg})")
        if summary_path.exists():
            print("Summary cross-check:  SKIPPED (primary verification failed)")
        if payload_bytes is not None:
            print(f"OSCAL SHA-256:        {sha256_hex(payload_bytes)}")
        print("Tamper suite:         SKIPPED (primary verification failed)")
        return 1

    # If summary.json is present, confirm its recorded SHA-256 and chain tip match the signed bundle.
    summary_ok = True
    summary_msg = "not present"
    if summary_path.exists():
        try:
            summary_data = json.loads(summary_path.read_text(encoding="utf-8"))
            if not isinstance(summary_data, dict):
                raise ValueError("summary.json must contain a JSON object")
            oscal_section = summary_data.get("oscal_and_signing")
            replay_section = summary_data.get("deterministic_replay")
            if not isinstance(oscal_section, dict) or not isinstance(replay_section, dict):
                raise ValueError("summary.json missing object sections oscal_and_signing or deterministic_replay")
            actual_sha = sha256_hex(payload_bytes)
            expected_sha = oscal_section.get("oscal_sha256")
            doc = json.loads(payload_bytes.decode("utf-8"))
            meta_props = {
                p["name"]: p["value"]
                for p in doc["assessment-results"]["metadata"].get("props", [])
            }
            actual_tip = meta_props.get("hash-chain-tip-sha256")
            expected_tip = replay_section.get("chain_tip_sha256")
            if expected_sha != actual_sha or expected_tip != actual_tip:
                summary_ok = False
                summary_msg = (
                    "summary.json digest or chain tip does not match verified signed bundle"
                )
            else:
                summary_msg = "matches verified OSCAL SHA-256 and chain tip"
        except (
            AttributeError,
            json.JSONDecodeError,
            KeyError,
            IndexError,
            TypeError,
            ValueError,
            OSError,
        ) as exc:
            summary_ok = False
            summary_msg = f"malformed or unreadable summary.json: {exc}"

    try:
        tamper = run_tamper_rejection_suite(
            payload_bytes, signature_bytes, suite_pub_pem, decision_log
        )
    except (
        AttributeError,
        json.JSONDecodeError,
        KeyError,
        IndexError,
        TypeError,
        ValueError,
        OSError,
    ) as exc:
        print(f"Trust anchor:         {trust_mode}")
        print(f"Offline verification: PASS - {msg}")
        if summary_path.exists():
            print(f"Summary cross-check:  {'PASS' if summary_ok else 'FAIL'} - {summary_msg}")
        print(f"OSCAL SHA-256:        {sha256_hex(payload_bytes)}")
        print(f"Tamper suite:         FAIL ({exc})")
        return 1

    overall_ok = ok and summary_ok and tamper["all_rejected"]
    print(f"Trust anchor:         {trust_mode}")
    print(f"Offline verification: PASS - {msg}")
    if summary_path.exists():
        print(f"Summary cross-check:  {'PASS' if summary_ok else 'FAIL'} - {summary_msg}")
    print(f"OSCAL SHA-256:        {sha256_hex(payload_bytes)}")
    print(
        f"Tamper suite:         {tamper['tampered_records_rejected']}/{tamper['total_tamper_tests']} rejected"
    )
    return 0 if overall_ok else 1


def execute_full_demo(
    results_dir: Path = RESULTS_DIR,
    key_mode: str = "ephemeral",
    key_file: Optional[Path] = None,
    organization_name: str = "Saved-Record Verifier Maintainers",
    organization_short_name: str = "SRV",
    assessment_title: str = "Saved-Record Integrity Verification Prototype Assessment Results",
    family_id: str = "release-family-01",
) -> Dict[str, Any]:
    """Execute the full demonstration pipeline and write verified artifacts to disk."""
    results_dir.mkdir(parents=True, exist_ok=True)

    # 1. Calibration: 200 clean runs + 260 fault-injected runs (60 Tier A + 200 Tier B)
    calibration = run_calibration_suite()

    # 2. Paired 5-update release family (run twice independently to confirm deterministic rerun)
    updates = default_release_family()
    records, family_meta = run_paired_release_family(
        updates=updates,
        baseline_accuracy=0.90,
        alpha_family=0.05,
        delta=0.05,
        n_max=500,
        seed=20261223,
        family_id=family_id,
    )
    records_rerun, family_meta_rerun = run_paired_release_family(
        updates=updates,
        baseline_accuracy=0.90,
        alpha_family=0.05,
        delta=0.05,
        n_max=500,
        seed=20261223,
        family_id=family_id,
    )

    # Select signing key mode
    if key_mode == "ephemeral":
        priv_key, pub_key = generate_ephemeral_ed25519_keypair()
        oscal_key_mode = "ephemeral-random-key"
    elif key_mode == "key-file":
        if key_file is None:
            raise ValueError("key_file must be provided when key_mode == 'key-file'")
        priv_key, pub_key = load_private_key_pem(key_file.read_bytes())
        oscal_key_mode = "external-pem-key-file"
    elif key_mode == "deterministic-demo":
        priv_key, pub_key = generate_deterministic_ed25519_keypair()
        oscal_key_mode = "deterministic-public-demo-key-insecure"
    else:
        raise ValueError(f"Unknown key_mode: {key_mode}")

    # 3. Emit assessment-results JSON modeled on NIST OSCAL v1.1.2 + Ed25519 signature + public key
    oscal_doc = build_oscal_assessment_results(
        calibration,
        family_meta,
        records,
        key_mode=oscal_key_mode,
        organization_name=organization_name,
        organization_short_name=organization_short_name,
        assessment_title=assessment_title,
    )
    oscal_doc_rerun = build_oscal_assessment_results(
        calibration,
        family_meta_rerun,
        records_rerun,
        key_mode=oscal_key_mode,
        organization_name=organization_name,
        organization_short_name=organization_short_name,
        assessment_title=assessment_title,
    )

    oscal_valid, oscal_errors = validate_oscal_structure(oscal_doc)
    payload_bytes = canonical_json_bytes(oscal_doc)
    payload_bytes_rerun = canonical_json_bytes(oscal_doc_rerun)
    bit_exact_rerun = payload_bytes == payload_bytes_rerun

    signature_bytes = sign_oscal_bytes(payload_bytes, priv_key)
    pub_pem = export_public_key_pem(pub_key)

    oscal_path = results_dir / "oscal_assessment_results.json"
    sig_path = results_dir / "oscal_assessment_results.sig"
    pub_path = results_dir / "verify_key.pub"
    log_path = results_dir / "decision_log.json"
    summary_path = results_dir / "summary.json"

    oscal_path.write_bytes(payload_bytes)
    write_signature_file(sig_path, signature_bytes)
    pub_path.write_bytes(pub_pem)

    decision_log = [r.to_dict() for r in records]
    log_path.write_text(json.dumps(decision_log, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # 4. Offline replay from saved disk artifacts + cryptographic verification + 20 tamper cases
    saved_decision_log = json.loads(log_path.read_text(encoding="utf-8"))
    replay_result = replay_decision_records(saved_decision_log)
    verify_ok, verify_msg = verify_signed_oscal_bundle(
        oscal_path.read_bytes(),
        read_signature_file(sig_path),
        pub_path.read_bytes(),
        decision_log=saved_decision_log,
        trusted_key_pem=pub_pem,
    )
    tamper_result = run_tamper_rejection_suite(
        oscal_path.read_bytes(),
        read_signature_file(sig_path),
        pub_path.read_bytes(),
        decision_log=saved_decision_log,
    )

    verdict_rows = []
    correct_verdicts = 0
    for upd, rec in zip(updates, records):
        matched = rec.verdict == upd.expected_verdict
        if matched:
            correct_verdicts += 1
        verdict_rows.append(
            {
                "slot": rec.slot_index,
                "update_id": rec.update_id,
                "expected_verdict": upd.expected_verdict,
                "actual_verdict": rec.verdict,
                "matched": matched,
                "tasks_evaluated": rec.tasks_evaluated,
                "configured_saved_accuracy": upd.true_accuracy,
                "configured_session_accuracy": upd.session_reported_accuracy,
                "session_pass_rate": rec.session_cand_pass_rate,
                "saved_record_pass_rate": rec.saved_cand_pass_rate,
                "saved_dep_pass_rate": rec.saved_dep_pass_rate,
                "saved_base_pass_rate": rec.saved_base_pass_rate,
                "e_value_vs_deployed": round(rec.e_value_vs_deployed, 6),
                "e_value_vs_baseline": round(rec.e_value_vs_baseline, 6),
                "harm_e_value_vs_deployed": round(rec.harm_e_value_vs_deployed, 6),
                "harm_e_value_vs_baseline": round(rec.harm_e_value_vs_baseline, 6),
                "tier_a_violations": rec.tier_a_violation_count,
                "tier_b_failures": rec.tier_b_failure_count,
                "reason": rec.reason,
                "decision_sha256": rec.decision_sha256,
            }
        )

    summary = {
        "calibration": calibration,
        "release_family": {
            "meta": family_meta,
            "correct_verdicts": correct_verdicts,
            "total_updates": len(updates),
            "decisions": verdict_rows,
        },
        "oscal_and_signing": {
            "oscal_version": "1.1.2",
            "oscal_schema_validation_mode": "embedded-draft-07-subset-modeled-on-oscal-1.1.2",
            "oscal_structure_valid": oscal_valid,
            "oscal_errors": oscal_errors,
            "oscal_path": _artifact_relative_path(oscal_path, results_dir),
            "signature_path": _artifact_relative_path(sig_path, results_dir),
            "public_key_path": _artifact_relative_path(pub_path, results_dir),
            "oscal_sha256": sha256_hex(payload_bytes),
            "signature_algorithm": "Ed25519",
            "signing_key_mode": oscal_key_mode,
            "signature_verified_offline": verify_ok,
            "verification_message": verify_msg,
        },
        "deterministic_replay": {
            "bit_exact_rerun": bit_exact_rerun,
            "log_replay_exact": replay_result["replay_exact"],
            "slots_replayed": replay_result["slots_replayed"],
            "chain_tip_sha256": replay_result["chain_tip_sha256"],
        },
        "tamper_rejection": {
            "total_tamper_tests": tamper_result["total_tamper_tests"],
            "tampered_records_rejected": tamper_result["tampered_records_rejected"],
            "all_rejected": tamper_result["all_rejected"],
        },
    }

    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Saved-Record Verifier Prototype Offline Runner"
    )
    parser.add_argument(
        "--replay-only",
        action="store_true",
        help="Verify an existing signed assessment-results bundle and decision log offline.",
    )
    parser.add_argument(
        "--trusted-key",
        type=Path,
        default=None,
        help=(
            "Path to a pinned trusted PEM-encoded Ed25519 public key for --replay-only "
            "verification (required unless --allow-untrusted-bundle-key is passed)."
        ),
    )
    parser.add_argument(
        "--allow-untrusted-bundle-key",
        action="store_true",
        help=(
            "Allow --replay-only to read verify_key.pub from --output-dir without an "
            "external --trusted-key (checks internal bundle consistency only)."
        ),
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=RESULTS_DIR,
        help="Directory to read (--replay-only) or write generated artifacts (default: results/).",
    )
    parser.add_argument(
        "--organization",
        type=str,
        default="Saved-Record Verifier Maintainers",
        help="Organization name written to assessment-results metadata.",
    )
    parser.add_argument(
        "--assessment-title",
        type=str,
        default="Saved-Record Integrity Verification Prototype Assessment Results",
        help="Document title written to assessment-results metadata.",
    )
    key_group = parser.add_mutually_exclusive_group()
    key_group.add_argument(
        "--ephemeral-key",
        action="store_true",
        help="Generate a fresh random ephemeral Ed25519 signing keypair for this run (default).",
    )
    key_group.add_argument(
        "--deterministic-demo-key",
        action="store_true",
        help=(
            "Sign with the public deterministic demo key for bit-exact offline fixture "
            "reproduction (provides no publisher authenticity)."
        ),
    )
    key_group.add_argument(
        "--key-file",
        type=Path,
        help="Path to an external PEM-encoded Ed25519 private key file.",
    )
    args = parser.parse_args(argv)

    if args.replay_only:
        return verify_offline_replay_only(
            args.output_dir,
            trusted_key=args.trusted_key,
            allow_untrusted_bundle_key=args.allow_untrusted_bundle_key,
        )

    if args.deterministic_demo_key:
        key_mode = "deterministic-demo"
        print(DEMO_KEY_WARNING, file=sys.stderr)
    elif args.key_file is not None:
        key_mode = "key-file"
    else:
        key_mode = "ephemeral"

    summary = execute_full_demo(
        results_dir=args.output_dir,
        key_mode=key_mode,
        key_file=args.key_file,
        organization_name=args.organization,
        assessment_title=args.assessment_title,
    )
    cal = summary["calibration"]
    fam = summary["release_family"]
    osc = summary["oscal_and_signing"]
    rep = summary["deterministic_replay"]
    tam = summary["tamper_rejection"]

    print("=== Saved-Record Verifier Prototype (Offline Run) ===")
    print(
        f"Clean runs ({cal['clean_runs']}):        "
        f"Tier A false positives = {cal['tier_a_clean_fp']}/{cal['clean_runs']} "
        f"(95% upper bound = {cal['tier_a_clean_fp_ucb95']*100:.2f}%), "
        f"Tier B false positives = {cal['tier_b_clean_fp']}/{cal['clean_runs']} "
        f"(95% upper bound = {cal['tier_b_clean_fp_ucb95']*100:.2f}%)"
    )
    print(
        f"Fault runs ({cal['fault_runs']}):        "
        f"Detected = {cal['faults_detected_total']}/{cal['fault_runs']}"
    )
    print(
        f"  Tier A missed:         {cal['tier_a_faults_missed']}/{cal['tier_a_fault_runs']} "
        f"(illustrative 95% upper bound = {cal['tier_a_fn_ucb95']*100:.2f}%)"
    )
    print(
        f"  Tier B missed:         {cal['tier_b_faults_missed']}/{cal['tier_b_fault_runs']} "
        f"(illustrative 95% upper bound = {cal['tier_b_fn_ucb95']*100:.2f}%)"
    )
    print(
        f"  Session self-report:   missed {cal['session_self_report_missed_faults']}/{cal['fault_runs']} faults"
    )
    print(
        f"5-Update Release Family: {fam['correct_verdicts']}/{fam['total_updates']} expected verdicts "
        f"(alpha_k={fam['meta']['alpha_k']}, K={fam['meta']['k_updates']}, "
        f"delta={_format_margin_pp(fam['meta']['delta_margin'])} percentage points)"
    )
    for row in fam["decisions"]:
        print(
            f"  Slot {row['slot']} [{row['actual_verdict']:7s}] {row['update_id']} "
            f"(n={row['tasks_evaluated']:3d}, saved={row['saved_record_pass_rate']*100:5.1f}%, "
            f"session={row['session_pass_rate']*100:5.1f}%, "
            f"M_dep={_format_e_value(row['e_value_vs_deployed'])}, "
            f"M_base={_format_e_value(row['e_value_vs_baseline'])}, "
            f"TierA={row['tier_a_violations']})"
        )
    print(
        f"OSCAL + Ed25519:         valid={osc['oscal_structure_valid']}, "
        f"verified={osc['signature_verified_offline']}, key_mode={osc['signing_key_mode']}, "
        f"sha256={osc['oscal_sha256'][:16]}..."
    )
    print(
        f"Deterministic Replay:    bit_exact_rerun={rep['bit_exact_rerun']}, "
        f"log_replay_exact={rep['log_replay_exact']} ({rep['slots_replayed']}/5 slots)"
    )
    print(
        f"Tamper Rejection Suite:  {tam['tampered_records_rejected']}/{tam['total_tamper_tests']} rejected"
    )

    all_ok = (
        cal["tier_a_clean_gate_passed"]
        and cal["tier_b_clean_gate_passed"]
        and cal["sensitivity_gate_passed"]
        and fam["correct_verdicts"] == fam["total_updates"]
        and osc["oscal_structure_valid"]
        and osc["signature_verified_offline"]
        and rep["bit_exact_rerun"]
        and rep["log_replay_exact"]
        and tam["all_rejected"]
    )
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
