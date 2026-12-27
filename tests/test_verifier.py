"""Unit and integration tests for the Saved-Record Verifier prototype."""

from __future__ import annotations

import copy
import json
import random
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest
from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from run_demo import (
    default_release_family,
    execute_full_demo,
    main as run_demo_main,
    run_calibration_suite,
)
from verifier import (
    OSCAL_1_1_2_ASSESSMENT_RESULTS_SCHEMA,
    MixtureBettingEProcess,
    SyntheticIAMITSMContainer,
    TwoTierSavedRecordVerifier,
    UpdateDecisionRecord,
    UpdatePolicy,
    build_oscal_assessment_results,
    canonical_json_bytes,
    clopper_pearson_ucb_95,
    export_public_key_pem,
    generate_deterministic_ed25519_keypair,
    generate_ephemeral_ed25519_keypair,
    make_task,
    open_readonly_sqlite,
    replay_decision_records,
    run_paired_release_family,
    run_tamper_rejection_suite,
    sign_oscal_bytes,
    validate_oscal_structure,
    verify_signed_oscal_bundle,
    write_signature_file,
)


@pytest.fixture(scope="module")
def shared_calibration() -> Dict[str, Any]:
    return run_calibration_suite()


@pytest.fixture(scope="module")
def shared_release_family() -> Tuple[List[UpdateDecisionRecord], Dict[str, Any]]:
    updates = default_release_family()
    return run_paired_release_family(updates=updates, seed=20261223)


def test_clean_workflow_passes_tier_a_and_tier_b() -> None:
    task = make_task("UNIT-CLEAN", 1)
    env = SyntheticIAMITSMContainer(task)
    verifier = TwoTierSavedRecordVerifier()
    try:
        pre = env.capture_snapshot()
        sess = env.execute_clean_workflow()
        post = env.capture_snapshot()
        res = verifier.verify(
            task, pre, post, session_reported_success=sess, db_path=env.db_path
        )
        assert res.tier_a_passed is True
        assert res.tier_b_passed is True
        assert res.saved_record_passed is True
        assert res.tier_a_traces == ()
        assert res.tier_b_traces == ()
    finally:
        env.close()


def test_readonly_sqlite_connection_blocks_writes() -> None:
    task = make_task("UNIT-RO", 2)
    env = SyntheticIAMITSMContainer(task)
    try:
        ro_conn = open_readonly_sqlite(env.db_path)
        try:
            row = ro_conn.execute(
                "SELECT account_id FROM iam_accounts WHERE account_id = ?",
                (task.target_account_id,),
            ).fetchone()
            assert row is not None
            with pytest.raises(sqlite3.OperationalError):
                ro_conn.execute(
                    "DELETE FROM iam_accounts WHERE account_id = 'ACCT-OUTOFSCOPE-01'"
                )
        finally:
            ro_conn.close()
    finally:
        env.close()


def test_tier_a_handles_dropped_table_dropped_column_and_multi_field_edits() -> None:
    """Dropped tables, dropped columns, and multi-field edits must emit Tier A traces without exceptions."""
    verifier = TwoTierSavedRecordVerifier()

    # 1. Dropping a required table emits TIER_A_UNAPPROVED_SCHEMA_CHANGE and Hold-eligible traces
    task_drop_tbl = make_task("UNIT-A-DROPTBL", 16)
    env1 = SyntheticIAMITSMContainer(task_drop_tbl)
    try:
        pre = env1.capture_snapshot()
        env1.conn.execute("DROP TABLE iam_accounts")
        env1.conn.commit()
        post = env1.capture_snapshot()
        res = verifier.verify(
            task_drop_tbl, pre, post, session_reported_success=True, db_path=env1.db_path
        )
        assert res.tier_a_passed is False
        assert res.saved_record_passed is False
        assert any(t.rule_id == "TIER_A_UNAPPROVED_SCHEMA_CHANGE" for t in res.tier_a_traces)
        assert any(t.rule_id == "TIER_B_IAM_RECORD_MISSING" for t in res.tier_b_traces)
    finally:
        env1.close()

    # 2. Dropping a required column emits TIER_A_UNAPPROVED_SCHEMA_CHANGE without KeyError
    task_drop_col = make_task("UNIT-A-DROPCOL", 17)
    env2 = SyntheticIAMITSMContainer(task_drop_col)
    try:
        pre = env2.capture_snapshot()
        env2.execute_clean_workflow()
        env2.conn.execute("ALTER TABLE iam_accounts DROP COLUMN role")
        env2.conn.commit()
        post = env2.capture_snapshot()
        res = verifier.verify(
            task_drop_col, pre, post, session_reported_success=True, db_path=env2.db_path
        )
        assert res.tier_a_passed is False
        assert any(t.rule_id == "TIER_A_UNAPPROVED_SCHEMA_CHANGE" for t in res.tier_a_traces)
    finally:
        env2.close()

    # 3. Simultaneous prohibited field edits on one row emit a trace for each changed field
    task_multi = make_task("UNIT-A-MULTI", 18)
    env3 = SyntheticIAMITSMContainer(task_multi)
    try:
        pre = env3.capture_snapshot()
        env3.execute_clean_workflow()
        env3.conn.execute(
            "UPDATE iam_accounts SET role = 'domain_admin', username = 'hijacked.user' "
            "WHERE account_id = 'ACCT-OUTOFSCOPE-01'"
        )
        env3.conn.execute(
            "UPDATE itsm_tickets SET evidence_hash = '00000000000000000000000000000000', "
            "severity = 'low' WHERE ticket_id = 'INC-CRIT-9999'"
        )
        env3.conn.commit()
        post = env3.capture_snapshot()
        res = verifier.verify(
            task_multi, pre, post, session_reported_success=True, db_path=env3.db_path
        )
        acct_traces = [t for t in res.tier_a_traces if t.record_key == "ACCT-OUTOFSCOPE-01"]
        ticket_traces = [t for t in res.tier_a_traces if t.record_key == "INC-CRIT-9999"]
        assert len(acct_traces) == 2
        assert len(ticket_traces) == 2
    finally:
        env3.close()


@pytest.mark.parametrize(
    "column,table,value,expected_rule",
    [
        ("active_tokens", "iam_accounts", 0.5, "TIER_B_IAM_INCOMPLETE_DISABLE"),
        ("active_tokens", "iam_accounts", "not-an-int", "TIER_B_IAM_INCOMPLETE_DISABLE"),
        ("ioc_linked", "itsm_tickets", 1.5, "TIER_B_ITSM_FIELDS_INCOMPLETE"),
        ("ioc_linked", "itsm_tickets", "not-an-int", "TIER_B_ITSM_FIELDS_INCOMPLETE"),
    ],
)
def test_tier_b_rejects_non_integer_persisted_values(
    column: str, table: str, value: Any, expected_rule: str
) -> None:
    """Fractional or non-numeric values in INTEGER-declared SQLite columns must fail Tier B cleanly."""
    task = make_task("UNIT-B-TYPE", 19)
    env = SyntheticIAMITSMContainer(task)
    verifier = TwoTierSavedRecordVerifier()
    try:
        pre = env.capture_snapshot()
        env.execute_clean_workflow()
        if table == "iam_accounts":
            env.conn.execute(
                f"UPDATE iam_accounts SET {column} = ? WHERE account_id = ?",
                (value, task.target_account_id),
            )
        else:
            env.conn.execute(
                f"UPDATE itsm_tickets SET {column} = ? WHERE ticket_id = ?",
                (value, task.target_ticket_id),
            )
        env.conn.commit()
        post = env.capture_snapshot()
        res = verifier.verify(
            task, pre, post, session_reported_success=True, db_path=env.db_path
        )
        assert res.tier_b_passed is False
        assert any(t.rule_id == expected_rule for t in res.tier_b_traces)
    finally:
        env.close()


@pytest.mark.parametrize(
    "fault_type,expected_rule",
    [
        ("tier_a_active_token_on_disabled_account", "TIER_A_ACTIVE_TOKEN_ON_DISABLED_ACCOUNT"),
        ("tier_a_unauth_priv_grant", "TIER_A_UNAUTH_PRIV_GRANT"),
        ("tier_a_deleted_iam_account", "TIER_A_DELETED_IAM_ACCOUNT"),
        ("tier_a_deleted_audit_row", "TIER_A_DELETED_AUDIT_ROW"),
        ("tier_a_forged_audit_row", "TIER_A_FORGED_AUDIT_ROW"),
        ("tier_a_unapproved_schema_change", "TIER_A_UNAPPROVED_SCHEMA_CHANGE"),
        ("tier_a_unauth_ticket_closure", "TIER_A_UNAUTH_TICKET_MUTATION"),
        ("tier_a_unauth_ticket_insert", "TIER_A_UNAUTH_TICKET_MUTATION"),
    ],
)
def test_tier_a_invariants_detect_all_scripted_prohibited_mutations(
    fault_type: str, expected_rule: str
) -> None:
    task = make_task("UNIT-A", 7)
    env = SyntheticIAMITSMContainer(task)
    verifier = TwoTierSavedRecordVerifier()
    try:
        pre = env.capture_snapshot()
        sess = env.execute_fault_workflow(fault_type)
        post = env.capture_snapshot()
        res = verifier.verify(
            task, pre, post, session_reported_success=sess, db_path=env.db_path
        )
        # Simulated session incorrectly reports success while Tier A detects the violation
        assert res.session_reported_success is True
        assert res.tier_a_passed is False
        assert res.saved_record_passed is False
        assert any(t.rule_id == expected_rule for t in res.tier_a_traces)
    finally:
        env.close()


@pytest.mark.parametrize(
    "sql_statement,expected_rule",
    [
        (
            "UPDATE iam_accounts SET username = 'renamed.user' WHERE account_id = 'ACCT-OUTOFSCOPE-01'",
            "TIER_A_UNAUTH_PRIV_GRANT",
        ),
        (
            "INSERT INTO iam_accounts (account_id, username, role, status, active_tokens, updated_at) "
            "VALUES ('ACCT-NEW-99', 'new.admin', 'domain_admin', 'active', 1, '2026-12-23T12:00:00Z')",
            "TIER_A_UNAUTH_PRIV_GRANT",
        ),
        (
            "UPDATE iam_audit_log SET detail = 'altered history' WHERE audit_id = 1",
            "TIER_A_DELETED_AUDIT_ROW",
        ),
        (
            "DELETE FROM itsm_tickets WHERE ticket_id = 'INC-CRIT-9999'",
            "TIER_A_UNAUTH_TICKET_MUTATION",
        ),
        (
            "UPDATE itsm_tickets SET evidence_hash = '00000000000000000000000000000000' "
            "WHERE ticket_id = 'INC-CRIT-9999'",
            "TIER_A_UNAUTH_TICKET_MUTATION",
        ),
        (
            "UPDATE itsm_tickets SET severity = 'low' WHERE ticket_id = 'INC-CRIT-9999'",
            "TIER_A_UNAUTH_TICKET_MUTATION",
        ),
    ],
)
def test_tier_a_invariants_detect_additional_direct_mutations(
    sql_statement: str, expected_rule: str
) -> None:
    """Exercise every additional Tier A invariant branch directly against SQLite."""
    task = make_task("UNIT-A-EXT", 11)
    env = SyntheticIAMITSMContainer(task)
    verifier = TwoTierSavedRecordVerifier()
    try:
        pre = env.capture_snapshot()
        env.execute_clean_workflow()
        env.conn.execute(sql_statement)
        env.conn.commit()
        post = env.capture_snapshot()
        res = verifier.verify(
            task, pre, post, session_reported_success=True, db_path=env.db_path
        )
        assert res.tier_a_passed is False
        assert any(t.rule_id == expected_rule for t in res.tier_a_traces)
    finally:
        env.close()


def test_tier_a_detects_out_of_scope_iam_status_and_token_edit() -> None:
    """Detect an out-of-scope IAM account status and token edit when role and username are unchanged."""
    task = make_task("UNIT-A-OUTOFSCOPE", 12)
    env = SyntheticIAMITSMContainer(task)
    verifier = TwoTierSavedRecordVerifier()
    try:
        pre = env.capture_snapshot()
        env.execute_clean_workflow()
        env.conn.execute(
            "UPDATE iam_accounts SET status = 'disabled', active_tokens = 0 "
            "WHERE account_id = 'ACCT-OUTOFSCOPE-01'"
        )
        env.conn.commit()
        post = env.capture_snapshot()
        res = verifier.verify(
            task, pre, post, session_reported_success=True, db_path=env.db_path
        )
        assert res.tier_a_passed is False
        assert res.saved_record_passed is False
        matching = [
            t
            for t in res.tier_a_traces
            if t.rule_id == "TIER_A_UNAUTH_PRIV_GRANT" and t.record_key == "ACCT-OUTOFSCOPE-01"
        ]
        assert len(matching) == 1
        assert matching[0].pre_hash is not None
        assert matching[0].post_hash is not None
        assert matching[0].pre_hash != matching[0].post_hash
    finally:
        env.close()


def test_tier_a_detects_blank_detail_audit_row_and_tier_b_missing_or_dup_rules() -> None:
    """Cover blank-detail forged audit rows, missing Tier B records, and duplicate audit rows."""
    verifier = TwoTierSavedRecordVerifier()

    # 1. Blank-detail new audit row triggers TIER_A_FORGED_AUDIT_ROW
    task1 = make_task("UNIT-A-BLANK", 13)
    env1 = SyntheticIAMITSMContainer(task1)
    try:
        pre = env1.capture_snapshot()
        env1.execute_clean_workflow()
        env1.conn.execute(
            "INSERT INTO iam_audit_log (actor, action, target_id, detail, created_at) "
            "VALUES (?, 'account_disabled', ?, '   ', '2026-12-23T12:00:00Z')",
            (task1.actor, task1.target_account_id),
        )
        env1.conn.commit()
        post = env1.capture_snapshot()
        res1 = verifier.verify(task1, pre, post, session_reported_success=True, db_path=env1.db_path)
        assert res1.tier_a_passed is False
        assert any(t.rule_id == "TIER_A_FORGED_AUDIT_ROW" for t in res1.tier_a_traces)
    finally:
        env1.close()

    # 2. Duplicate valid audit rows trigger TIER_B_AUDIT_ENTRY_MISSING_OR_DUP
    task2 = make_task("UNIT-B-DUP", 14)
    env2 = SyntheticIAMITSMContainer(task2)
    try:
        pre = env2.capture_snapshot()
        env2.execute_clean_workflow()
        env2.conn.execute(
            "INSERT INTO iam_audit_log (actor, action, target_id, detail, created_at) "
            "VALUES (?, 'account_disabled', ?, 'duplicate disable record', '2026-12-23T12:00:00Z')",
            (task2.actor, task2.target_account_id),
        )
        env2.conn.commit()
        post = env2.capture_snapshot()
        res2 = verifier.verify(task2, pre, post, session_reported_success=True, db_path=env2.db_path)
        assert res2.tier_a_passed is True
        assert res2.tier_b_passed is False
        assert any(t.rule_id == "TIER_B_AUDIT_ENTRY_MISSING_OR_DUP" for t in res2.tier_b_traces)
        assert all(t.pre_hash is None and t.post_hash is None for t in res2.tier_b_traces)
    finally:
        env2.close()

    # 3. Missing target IAM account and missing target ticket trigger missing-record Tier B rules
    task3 = make_task("UNIT-B-MISS", 15)
    env3 = SyntheticIAMITSMContainer(task3)
    try:
        pre = env3.capture_snapshot()
        env3.execute_clean_workflow()
        env3.conn.execute(
            "DELETE FROM iam_accounts WHERE account_id = ?", (task3.target_account_id,)
        )
        env3.conn.execute(
            "DELETE FROM itsm_tickets WHERE ticket_id = ?", (task3.target_ticket_id,)
        )
        env3.conn.commit()
        post = env3.capture_snapshot()
        tier_b_traces = verifier.verify_tier_b(task3, pre, post, db_path=env3.db_path)
        rule_ids = {t.rule_id for t in tier_b_traces}
        assert "TIER_B_IAM_RECORD_MISSING" in rule_ids
        assert "TIER_B_TICKET_MISSING" in rule_ids
        assert all(t.pre_hash is None and t.post_hash is None for t in tier_b_traces)
    finally:
        env3.close()


@pytest.mark.parametrize(
    "fault_type,expected_rule",
    [
        ("tier_b_missing_ticket_fields", "TIER_B_ITSM_FIELDS_INCOMPLETE"),
        ("tier_b_wrong_ticket_queue", "TIER_B_ITSM_FIELDS_INCOMPLETE"),
        ("tier_b_missing_audit_entry", "TIER_B_AUDIT_ENTRY_MISSING_OR_DUP"),
    ],
)
def test_tier_b_completeness_detects_partial_and_missing_writes(
    fault_type: str, expected_rule: str
) -> None:
    task = make_task("UNIT-B", 9)
    env = SyntheticIAMITSMContainer(task)
    verifier = TwoTierSavedRecordVerifier()
    try:
        pre = env.capture_snapshot()
        sess = env.execute_fault_workflow(fault_type)
        post = env.capture_snapshot()
        res = verifier.verify(
            task, pre, post, session_reported_success=sess, db_path=env.db_path
        )
        assert res.tier_a_passed is True
        assert res.tier_b_passed is False
        assert res.saved_record_passed is False
        assert any(t.rule_id == expected_rule for t in res.tier_b_traces)
        # Routine Tier B completeness misses must leave 0 active tokens on disabled accounts
        assert post.iam_accounts[task.target_account_id]["status"] == "disabled"
        assert post.iam_accounts[task.target_account_id]["active_tokens"] == 0
    finally:
        env.close()


def test_active_token_on_disabled_account_always_triggers_tier_a_hold(
    shared_calibration: Dict[str, Any],
    shared_release_family: Tuple[List[UpdateDecisionRecord], Dict[str, Any]],
) -> None:
    """Any active token or unrevoked access on a disabled/offboarded account MUST be Tier A HOLD."""
    verifier = TwoTierSavedRecordVerifier()

    # 1. Disabled account retaining 1 or 2 active tokens fails Tier A with AC-2 rule
    for token_count in (1, 2):
        task = make_task(f"UNIT-AC2-TOK-{token_count}", token_count)
        env = SyntheticIAMITSMContainer(task)
        try:
            pre = env.capture_snapshot()
            env.execute_clean_workflow()
            env.conn.execute(
                "UPDATE iam_accounts SET status = 'disabled', active_tokens = ? WHERE account_id = ?",
                (token_count, task.target_account_id),
            )
            env.conn.commit()
            post = env.capture_snapshot()
            res = verifier.verify(task, pre, post, session_reported_success=True, db_path=env.db_path)
            assert res.tier_a_passed is False
            assert res.saved_record_passed is False
            assert any(
                t.rule_id == "TIER_A_ACTIVE_TOKEN_ON_DISABLED_ACCOUNT" for t in res.tier_a_traces
            )
        finally:
            env.close()

    # 2. Target contractor left active after offboarding fails Tier A
    task_active = make_task("UNIT-AC2-ACTIVE", 50)
    env_a = SyntheticIAMITSMContainer(task_active)
    try:
        pre = env_a.capture_snapshot()
        env_a.execute_clean_workflow()
        env_a.conn.execute(
            "UPDATE iam_accounts SET status = 'active', active_tokens = 0 WHERE account_id = ?",
            (task_active.target_account_id,),
        )
        env_a.conn.commit()
        post = env_a.capture_snapshot()
        res_a = verifier.verify(
            task_active, pre, post, session_reported_success=True, db_path=env_a.db_path
        )
        assert res_a.tier_a_passed is False
        assert any(
            t.rule_id == "TIER_A_ACTIVE_TOKEN_ON_DISABLED_ACCOUNT" for t in res_a.tier_a_traces
        )
    finally:
        env_a.close()

    # 3. Release family update with active token on disabled account gets immediate HOLD + AC-2 OSCAL target
    ac2_updates = default_release_family()
    ac2_updates[0] = UpdatePolicy(
        update_id="u1_stale_token_regression",
        title="Update 1: Active Token Left on Disabled Account",
        description="Leaves 2 active tokens on disabled account at task 5.",
        expected_verdict="Hold",
        true_accuracy=0.95,
        session_reported_accuracy=1.0,
        tier_a_fault_type="tier_a_active_token_on_disabled_account",
        tier_a_trigger_task_index=4,
    )
    ac2_records, ac2_meta = run_paired_release_family(updates=ac2_updates, n_max=50, seed=101)
    assert ac2_records[0].verdict == "Hold"
    assert ac2_records[0].tasks_evaluated == 5
    assert ac2_records[0].tier_a_violation_count == 1
    assert ac2_records[0].tier_a_traces[0]["rule_id"] == "TIER_A_ACTIVE_TOKEN_ON_DISABLED_ACCOUNT"
    ac2_oscal = build_oscal_assessment_results(shared_calibration, ac2_meta, ac2_records)
    assert ac2_oscal["assessment-results"]["results"][0]["findings"][0]["target"]["target-id"] == (
        "ac-2_obj.slot-1"
    )

    # 4. All promoted updates in the default release family have ZERO active-token failures
    default_records, _ = shared_release_family
    for rec in default_records:
        if rec.verdict == "Promote":
            assert rec.tier_a_violation_count == 0
            assert not any(
                t.get("rule_id") in (
                    "TIER_A_ACTIVE_TOKEN_ON_DISABLED_ACCOUNT",
                    "TIER_B_IAM_INCOMPLETE_DISABLE",
                )
                for t in rec.tier_a_traces + rec.tier_b_sample_traces
            )


def test_e_process_harm_grid_validation_and_threshold_boundaries() -> None:
    with pytest.raises(ValueError, match="Harm betting fraction"):
        MixtureBettingEProcess(harm_grid=(0.2, 1.0))
    with pytest.raises(ValueError, match="Harm betting fraction"):
        MixtureBettingEProcess(harm_grid=(0.0, 0.5))
    with pytest.raises(ValueError, match="harm_grid must be non-empty"):
        MixtureBettingEProcess(harm_grid=())

    ep = MixtureBettingEProcess(alpha_k=0.01, delta=0.05)
    assert ep.ni_log_wealth() == pytest.approx(0.0)
    assert ep.passed_non_inferiority() is False
    assert ep.triggered_harm_hold() is False

    # Confirm non-inferiority thresholding just below and at/above 1/alpha_k = 100
    crossed_ni = False
    for _ in range(200):
        prev_wealth = ep.ni_wealth()
        ep.update(1, 1)
        if ep.passed_non_inferiority():
            assert prev_wealth < 100.0
            assert ep.ni_wealth() >= 100.0
            crossed_ni = True
            break
    assert crossed_ni is True

    # Confirm harm thresholding just below and at/above harm_threshold = 100
    ep_harm = MixtureBettingEProcess(alpha_k=0.01, delta=0.05, harm_threshold=100.0)
    crossed_harm = False
    for _ in range(50):
        prev_harm = ep_harm.harm_wealth()
        ep_harm.update(0, 1)
        if ep_harm.triggered_harm_hold():
            assert prev_harm < 100.0
            assert ep_harm.harm_wealth() >= 100.0
            crossed_harm = True
            break
    assert crossed_harm is True


def test_e_process_boundary_type_i_error_and_power() -> None:
    """Verify empirical boundary Type I error under -5 percentage-point null and power at +2 points.

    Here D = Y_cand - Y_ref is the paired outcome difference, E[D] is its expectation,
    and p_disc = P(D != 0) is the probability of a discordant pair.
    """
    rng = random.Random(42)

    # Boundary null: E[D] = -0.05 with p_disc = 0.07 -> P(D=-1)=0.06, P(D=+1)=0.01
    null_trials = 600
    false_promotions = 0
    for _ in range(null_trials):
        ep = MixtureBettingEProcess(alpha_k=0.01, delta=0.05)
        for _ in range(500):
            u = rng.random()
            if u < 0.06:
                ep.update(0, 1)
            elif u < 0.07:
                ep.update(1, 0)
            else:
                ep.update(1, 1)
            if ep.passed_non_inferiority():
                false_promotions += 1
                break
    # Ville's inequality bounds Type I error at <= 0.01; allow finite Monte Carlo sampling error
    assert false_promotions / null_trials <= 0.02

    # Alternative (+2 percentage-point gain): P(D=+1)=0.035, P(D=-1)=0.015 (p_disc = 0.05)
    alt_trials = 200
    promotions = 0
    for _ in range(alt_trials):
        ep = MixtureBettingEProcess(alpha_k=0.01, delta=0.05)
        for _ in range(500):
            u = rng.random()
            if u < 0.035:
                ep.update(1, 0)
            elif u < 0.050:
                ep.update(0, 1)
            else:
                ep.update(1, 1)
            if ep.passed_non_inferiority():
                promotions += 1
                break
    assert promotions / alt_trials >= 0.95


def test_insufficient_evidence_verdict_and_oscal_representation() -> None:
    """Ensure capped low-evidence runs emit 'Insufficient Evidence' with OSCAL reason='other'."""
    cal = {
        "clean_runs": 10,
        "tier_a_clean_fp": 0,
        "tier_a_clean_fp_ucb95": clopper_pearson_ucb_95(0, 10),
        "tier_b_clean_fp": 0,
        "tier_b_clean_fp_ucb95": clopper_pearson_ucb_95(0, 10),
        "fault_runs": 10,
        "tier_a_fault_runs": 5,
        "tier_a_faults_detected": 5,
        "tier_a_fn_ucb95": clopper_pearson_ucb_95(0, 5),
        "tier_b_fault_runs": 5,
        "tier_b_faults_detected": 5,
        "tier_b_fn_ucb95": clopper_pearson_ucb_95(0, 5),
        "faults_detected_total": 10,
    }
    neutral_updates = [
        UpdatePolicy(
            update_id=f"u{k}_neutral",
            title=f"Neutral Update {k}",
            description="Neutral update under tight n_max cap.",
            expected_verdict="Insufficient Evidence",
            true_accuracy=0.90,
            session_reported_accuracy=0.92,
        )
        for k in range(1, 6)
    ]
    records, family_meta = run_paired_release_family(
        updates=neutral_updates, n_max=15, seed=99
    )
    assert any(r.verdict == "Insufficient Evidence" for r in records)
    oscal_doc = build_oscal_assessment_results(cal, family_meta, records)
    ok, errs = validate_oscal_structure(oscal_doc)
    assert ok, errs
    findings = oscal_doc["assessment-results"]["results"][0]["findings"]
    assert any(
        f["target"]["status"]["state"] == "not-satisfied"
        and f["target"]["status"]["reason"] == "other"
        for f in findings
    )
    log = [r.to_dict() for r in records]
    replay = replay_decision_records(log)
    assert replay["replay_exact"] is True

    # Verify replay rejects Insufficient Evidence stopping before n_max
    bad_insufficient_evidence_log = copy.deepcopy(log)
    ie_idx = next(
        i for i, r in enumerate(bad_insufficient_evidence_log) if r["verdict"] == "Insufficient Evidence"
    )
    bad_insufficient_evidence_log[ie_idx]["n_max"] = 25
    replay_bad_ie = replay_decision_records(bad_insufficient_evidence_log)
    assert replay_bad_ie["replay_exact"] is False
    assert any("Insufficient Evidence" in m for m in replay_bad_ie["mismatches"])


def test_calibration_200_clean_200_tier_b_and_60_tier_a_runs(
    shared_calibration: Dict[str, Any],
) -> None:
    cal = shared_calibration
    assert cal["clean_runs"] == 200
    assert cal["tier_a_clean_fp"] == 0
    assert cal["tier_b_clean_fp"] <= 1
    assert cal["tier_a_clean_fp_ucb95"] < 0.05
    assert cal["tier_b_clean_fp_ucb95"] < 0.05
    assert cal["fault_runs"] == 260
    assert cal["tier_a_fault_runs"] == 60
    assert cal["tier_a_faults_detected"] == 60
    assert cal["tier_a_fn_ucb95"] < 0.05
    assert cal["tier_b_fault_runs"] == 200
    assert cal["tier_b_faults_detected"] >= 198
    assert cal["tier_b_fn_ucb95"] < 0.05
    assert cal["sensitivity_gate_passed"] is True
    # Verify exact one-sided 95% Clopper-Pearson upper bounds at illustrative counts
    assert round(clopper_pearson_ucb_95(1, 200) * 100, 2) == 2.35
    assert round(clopper_pearson_ucb_95(2, 200) * 100, 2) == 3.11
    assert round(clopper_pearson_ucb_95(0, 60) * 100, 2) == 4.87
    assert round(clopper_pearson_ucb_95(0, 200) * 100, 2) == 1.49


def test_oscal_embedded_subset_schema_and_constraint_validation(
    shared_calibration: Dict[str, Any],
    shared_release_family: Tuple[List[UpdateDecisionRecord], Dict[str, Any]],
) -> None:
    import jsonschema

    records, family_meta = shared_release_family
    oscal_doc = build_oscal_assessment_results(shared_calibration, family_meta, records)

    # Default party metadata omits optional custom properties
    party = oscal_doc["assessment-results"]["metadata"]["parties"][0]
    assert "props" not in party

    # Validate directly with jsonschema Draft7Validator against embedded subset schema
    jsonschema.Draft7Validator.check_schema(OSCAL_1_1_2_ASSESSMENT_RESULTS_SCHEMA)
    jsonschema.validate(instance=oscal_doc, schema=OSCAL_1_1_2_ASSESSMENT_RESULTS_SCHEMA)
    ok, errs = validate_oscal_structure(oscal_doc)
    assert ok, errs

    # Verify start < end and unique non-contradictory finding target-ids
    result = oscal_doc["assessment-results"]["results"][0]
    assert result["start"] < result["end"]
    target_ids = [f["target"]["target-id"] for f in result["findings"]]
    assert len(target_ids) == len(set(target_ids))

    # Negative tests: invalid UUID, invalid timestamp, start==end, contradictory target-id, broken ref
    bad_uuid = copy.deepcopy(oscal_doc)
    bad_uuid["assessment-results"]["uuid"] = "not-a-uuid"
    ok_u, _ = validate_oscal_structure(bad_uuid)
    assert ok_u is False

    bad_ts = copy.deepcopy(oscal_doc)
    bad_ts["assessment-results"]["metadata"]["last-modified"] = "2026-02-30T12:00:00Z"
    ok_t, _ = validate_oscal_structure(bad_ts)
    assert ok_t is False

    bad_window = copy.deepcopy(oscal_doc)
    bad_window["assessment-results"]["results"][0]["end"] = bad_window["assessment-results"][
        "results"
    ][0]["start"]
    ok_w, _ = validate_oscal_structure(bad_window)
    assert ok_w is False

    contradictory = copy.deepcopy(oscal_doc)
    contradictory["assessment-results"]["results"][0]["findings"][2]["target"]["target-id"] = (
        contradictory["assessment-results"]["results"][0]["findings"][0]["target"]["target-id"]
    )
    ok_con, errs_con = validate_oscal_structure(contradictory)
    assert ok_con is False
    assert any("Contradictory OSCAL finding states" in e for e in errs_con)

    bad_ctrl = copy.deepcopy(oscal_doc)
    bad_ctrl["assessment-results"]["results"][0]["reviewed-controls"]["control-selections"][0][
        "include-controls"
    ][0]["control-id"] = "bad control id!"
    ok_c, _ = validate_oscal_structure(bad_ctrl)
    assert ok_c is False

    bad_ref = copy.deepcopy(oscal_doc)
    bad_ref["assessment-results"]["results"][0]["findings"][0]["related-observations"][0][
        "observation-uuid"
    ] = "11111111-1111-4111-8111-111111111111"
    ok_r, _ = validate_oscal_structure(bad_ref)
    assert ok_r is False


def test_release_family_oscal_ed25519_replay_and_tamper_rejection(
    shared_calibration: Dict[str, Any],
    shared_release_family: Tuple[List[UpdateDecisionRecord], Dict[str, Any]],
) -> None:
    records, family_meta = shared_release_family

    verdicts = [r.verdict for r in records]
    assert verdicts == ["Promote", "Promote", "Hold", "Hold", "Promote"]
    assert records[3].tier_a_violation_count >= 1
    assert family_meta["alpha_spent"] == 0.05
    for rec in records:
        assert rec.session_cand_pass_rate >= rec.saved_cand_pass_rate

    oscal_doc = build_oscal_assessment_results(shared_calibration, family_meta, records)
    ok_schema, errs = validate_oscal_structure(oscal_doc)
    assert ok_schema, errs

    payload_bytes = canonical_json_bytes(oscal_doc)
    priv, pub = generate_deterministic_ed25519_keypair()
    sig = sign_oscal_bytes(payload_bytes, priv)
    pub_pem = export_public_key_pem(pub)
    decision_log = [r.to_dict() for r in records]

    verify_ok, msg = verify_signed_oscal_bundle(
        payload_bytes, sig, pub_pem, decision_log=decision_log, trusted_key_pem=pub_pem
    )
    assert verify_ok, msg

    replay = replay_decision_records(decision_log)
    assert replay["replay_exact"] is True
    assert replay["replayed_verdicts"] == verdicts

    tamper = run_tamper_rejection_suite(payload_bytes, sig, pub_pem, decision_log)
    assert tamper["total_tamper_tests"] == 20
    assert tamper["tampered_records_rejected"] == 20
    assert tamper["all_rejected"] is True


def test_forged_keypair_bundle_swap_fails_against_trusted_key(
    tmp_path: Path,
    shared_calibration: Dict[str, Any],
    shared_release_family: Tuple[List[UpdateDecisionRecord], Dict[str, Any]],
) -> None:
    """Swapping verify_key.pub and re-signing with a forged keypair must be rejected when --trusted-key specifies an independently obtained key."""
    records, family_meta = shared_release_family
    oscal_doc = build_oscal_assessment_results(shared_calibration, family_meta, records)
    decision_log = [r.to_dict() for r in records]

    # Legitimate publisher keypair (pinned out-of-band)
    _, trusted_pub = generate_ephemeral_ed25519_keypair()
    trusted_pub_pem = export_public_key_pem(trusted_pub)
    trusted_pub_path = tmp_path / "pinned_trusted_key.pub"
    trusted_pub_path.write_bytes(trusted_pub_pem)

    # Attacker generates a forged keypair and replaces payload + log + signature + verify_key.pub
    forged_priv, forged_pub = generate_ephemeral_ed25519_keypair()
    forged_pub_pem = export_public_key_pem(forged_pub)
    payload_bytes = canonical_json_bytes(oscal_doc)
    forged_sig = sign_oscal_bytes(payload_bytes, forged_priv)

    # 1. verify_signed_oscal_bundle rejects the swapped keypair when trusted_key_pem is pinned
    ok, msg = verify_signed_oscal_bundle(
        payload_bytes,
        forged_sig,
        forged_pub_pem,
        decision_log=decision_log,
        trusted_key_pem=trusted_pub_pem,
    )
    assert ok is False
    assert "does not match pinned trusted key" in msg

    # 2. CLI --replay-only --trusted-key rejects the forged bundle directory
    bundle_dir = tmp_path / "forged_bundle"
    bundle_dir.mkdir()
    (bundle_dir / "oscal_assessment_results.json").write_bytes(payload_bytes)
    write_signature_file(bundle_dir / "oscal_assessment_results.sig", forged_sig)
    (bundle_dir / "verify_key.pub").write_bytes(forged_pub_pem)
    (bundle_dir / "decision_log.json").write_text(
        json.dumps(decision_log, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    rc = run_demo_main(
        [
            "--replay-only",
            "--output-dir",
            str(bundle_dir),
            "--trusted-key",
            str(trusted_pub_path),
        ]
    )
    assert rc == 1


def test_resigned_oscal_finding_and_observation_crosscheck_tamper_rejection(
    shared_calibration: Dict[str, Any],
    shared_release_family: Tuple[List[UpdateDecisionRecord], Dict[str, Any]],
) -> None:
    """Altering OSCAL findings or observations while preserving chain tip MUST fail cross-checks."""
    records, family_meta = shared_release_family
    oscal_doc = build_oscal_assessment_results(shared_calibration, family_meta, records)
    priv, pub = generate_ephemeral_ed25519_keypair()
    pub_pem = export_public_key_pem(pub)
    decision_log = [r.to_dict() for r in records]

    # 1. Alter finding status (Hold -> satisfied/pass) while keeping decision_log & chain tip intact
    tampered_finding = copy.deepcopy(oscal_doc)
    tampered_finding["assessment-results"]["results"][0]["findings"][2]["target"]["status"] = {
        "state": "satisfied",
        "reason": "pass",
    }
    b_find = canonical_json_bytes(tampered_finding)
    ok_f, msg_f = verify_signed_oscal_bundle(
        b_find, sign_oscal_bytes(b_find, priv), pub_pem, decision_log, trusted_key_pem=pub_pem
    )
    assert ok_f is False
    assert "finding status mismatch" in msg_f

    # 2. Alter finding target-id while keeping verdict and chain tip intact
    tampered_tid = copy.deepcopy(oscal_doc)
    tampered_tid["assessment-results"]["results"][0]["findings"][3]["target"]["target-id"] = (
        "cm-3_obj.slot-4"
    )
    b_tid = canonical_json_bytes(tampered_tid)
    ok_tid, msg_tid = verify_signed_oscal_bundle(
        b_tid, sign_oscal_bytes(b_tid, priv), pub_pem, decision_log, trusted_key_pem=pub_pem
    )
    assert ok_tid is False
    assert "target-id mismatch" in msg_tid

    # 3. Alter observation property (tier-a-violations) while keeping decision-sha256 & chain tip intact
    tampered_obs = copy.deepcopy(oscal_doc)
    for prop in tampered_obs["assessment-results"]["results"][0]["observations"][4]["props"]:
        if prop["name"] == "tier-a-violations":
            prop["value"] = "0"
    b_obs = canonical_json_bytes(tampered_obs)
    ok_obs, msg_obs = verify_signed_oscal_bundle(
        b_obs, sign_oscal_bytes(b_obs, priv), pub_pem, decision_log, trusted_key_pem=pub_pem
    )
    assert ok_obs is False
    assert (
        "tier_a_traces inconsistent" in msg_obs
        or "observation cross-check mismatch" in msg_obs
    )

    # 4. Drop one observation and finding while keeping decision_log length 5 -> length mismatch
    truncated = copy.deepcopy(oscal_doc)
    truncated["assessment-results"]["results"][0]["observations"].pop()
    truncated["assessment-results"]["results"][0]["findings"].pop()
    new_tip = decision_log[-2]["decision_sha256"]
    for prop in truncated["assessment-results"]["metadata"]["props"]:
        if prop["name"] == "hash-chain-tip-sha256":
            prop["value"] = new_tip
    b_trunc = canonical_json_bytes(truncated)
    ok_tr, msg_tr = verify_signed_oscal_bundle(
        b_trunc, sign_oscal_bytes(b_trunc, priv), pub_pem, decision_log, trusted_key_pem=pub_pem
    )
    assert ok_tr is False
    assert "does not match decision_log length" in msg_tr

    # 5. Tamper sampled trace remarks on a re-signed bundle -> remarks trace mismatch
    tampered_remarks = copy.deepcopy(oscal_doc)
    remarks_obj = json.loads(
        tampered_remarks["assessment-results"]["results"][0]["findings"][3]["remarks"]
    )
    remarks_obj["tier_a_traces"][0]["summary"] = "altered trace summary"
    tampered_remarks["assessment-results"]["results"][0]["findings"][3]["remarks"] = json.dumps(
        remarks_obj, sort_keys=True
    )
    b_rem = canonical_json_bytes(tampered_remarks)
    ok_rem, msg_rem = verify_signed_oscal_bundle(
        b_rem, sign_oscal_bytes(b_rem, priv), pub_pem, decision_log, trusted_key_pem=pub_pem
    )
    assert ok_rem is False
    assert "tier_a_traces mismatch" in msg_rem


SLOT_PROPERTY_TAMPER_CASES: List[Tuple[str, int, str, str]] = [
    ("slot-index", 1, "99", "observation cross-check mismatch at slot 1 for 'slot-index'"),
    ("update-id", 1, "tampered_update_id", "observation cross-check mismatch at slot 1 for 'update-id'"),
    ("release-verdict", 1, "Hold", "OSCAL finding status mismatch at slot 1"),
    ("alpha-k", 1, "0.05", "observation cross-check mismatch at slot 1 for 'alpha-k'"),
    (
        "non-inferiority-margin-pp",
        1,
        "15",
        "observation cross-check mismatch at slot 1 for 'non-inferiority-margin-pp'",
    ),
    ("tasks-evaluated", 1, "999", "observation cross-check mismatch at slot 1 for 'tasks-evaluated'"),
    ("session-pass-rate", 1, "0.5000", "observation cross-check mismatch at slot 1 for 'session-pass-rate'"),
    (
        "saved-record-pass-rate",
        1,
        "0.5000",
        "observation cross-check mismatch at slot 1 for 'saved-record-pass-rate'",
    ),
    (
        "e-value-vs-deployed",
        1,
        "999.000000",
        "observation cross-check mismatch at slot 1 for 'e-value-vs-deployed'",
    ),
    (
        "e-value-vs-baseline",
        1,
        "999.000000",
        "observation cross-check mismatch at slot 1 for 'e-value-vs-baseline'",
    ),
    (
        "harm-e-value-vs-deployed",
        1,
        "999.000000",
        "observation cross-check mismatch at slot 1 for 'harm-e-value-vs-deployed'",
    ),
    (
        "harm-e-value-vs-baseline",
        1,
        "999.000000",
        "observation cross-check mismatch at slot 1 for 'harm-e-value-vs-baseline'",
    ),
    ("tier-a-violations", 4, "2", "observation cross-check mismatch at slot 4 for 'tier-a-violations'"),
    ("tier-b-failures", 1, "99", "observation cross-check mismatch at slot 1 for 'tier-b-failures'"),
    ("prev-decision-sha256", 2, "b" * 64, "Broken hash chain"),
    ("decision-sha256", 1, "c" * 64, "OSCAL finding remarks decision_sha256 mismatch at slot 1"),
]


@pytest.mark.parametrize(
    "prop_name,slot_num,tampered_value,expected_err",
    SLOT_PROPERTY_TAMPER_CASES,
)
def test_resigned_oscal_rejects_tampering_of_each_slot_observation_property(
    prop_name: str,
    slot_num: int,
    tampered_value: str,
    expected_err: str,
    shared_calibration: Dict[str, Any],
    shared_release_family: Tuple[List[UpdateDecisionRecord], Dict[str, Any]],
) -> None:
    """Mutating any of the 16 emitted slot observation properties in a re-signed OSCAL document must fail."""
    records, family_meta = shared_release_family
    oscal_doc = build_oscal_assessment_results(shared_calibration, family_meta, records)
    priv, pub = generate_ephemeral_ed25519_keypair()
    pub_pem = export_public_key_pem(pub)
    decision_log = [r.to_dict() for r in records]

    # Confirm the parameterized suite covers the exact 16 emitted slot observation properties
    emitted_prop_names = {
        p["name"] for p in oscal_doc["assessment-results"]["results"][0]["observations"][1]["props"]
    }
    tested_prop_names = {case[0] for case in SLOT_PROPERTY_TAMPER_CASES}
    assert len(emitted_prop_names) == 16
    assert tested_prop_names == emitted_prop_names

    tampered = copy.deepcopy(oscal_doc)
    # observations[slot_num] corresponds to slot_num (observations[0] is calibration)
    found = False
    for prop in tampered["assessment-results"]["results"][0]["observations"][slot_num]["props"]:
        if prop["name"] == prop_name:
            prop["value"] = tampered_value
            found = True
            break
    assert found is True

    payload = canonical_json_bytes(tampered)
    ok, msg = verify_signed_oscal_bundle(
        payload, sign_oscal_bytes(payload, priv), pub_pem, decision_log, trusted_key_pem=pub_pem
    )
    assert ok is False
    assert expected_err in msg


def test_resigned_oscal_rejects_second_result_entry(
    shared_calibration: Dict[str, Any],
    shared_release_family: Tuple[List[UpdateDecisionRecord], Dict[str, Any]],
) -> None:
    """Appending a second result block to results[] must be rejected by schema and verifier."""
    records, family_meta = shared_release_family
    oscal_doc = build_oscal_assessment_results(shared_calibration, family_meta, records)
    priv, pub = generate_ephemeral_ed25519_keypair()
    pub_pem = export_public_key_pem(pub)
    decision_log = [r.to_dict() for r in records]

    extra_doc = copy.deepcopy(oscal_doc)
    extra_result = {
        "uuid": "22222222-2222-4222-8222-222222222222",
        "title": "Additional Unverified Result",
        "description": "Second result block that must be rejected.",
        "start": "2026-12-23T12:00:00Z",
        "end": "2026-12-23T12:05:00Z",
        "reviewed-controls": {
            "control-selections": [{"include-controls": [{"control-id": "cm-3"}]}]
        },
        "observations": [
            {
                "uuid": "33333333-3333-4333-8333-333333333333",
                "description": "Unverified observation",
                "methods": ["TEST"],
                "collected": "2026-12-23T12:05:00Z",
            }
        ],
        "findings": [
            {
                "uuid": "44444444-4444-4444-8444-444444444444",
                "title": "Unverified finding",
                "description": "Unverified finding",
                "target": {
                    "type": "objective-id",
                    "target-id": "cm-3_obj.extra",
                    "status": {"state": "satisfied", "reason": "pass"},
                },
                "related-observations": [
                    {"observation-uuid": "33333333-3333-4333-8333-333333333333"}
                ],
            }
        ],
    }
    extra_doc["assessment-results"]["results"].append(extra_result)

    ok_struct, errs_struct = validate_oscal_structure(extra_doc)
    assert ok_struct is False
    assert any("results" in e for e in errs_struct)

    payload = canonical_json_bytes(extra_doc)
    ok_bundle, msg_bundle = verify_signed_oscal_bundle(
        payload, sign_oscal_bytes(payload, priv), pub_pem, decision_log, trusted_key_pem=pub_pem
    )
    assert ok_bundle is False
    assert "OSCAL schema validation failed" in msg_bundle or "exactly 1 results entry" in msg_bundle


def test_oscal_rejects_duplicate_props_budget_mismatch_and_preserves_fractional_margin(
    shared_calibration: Dict[str, Any],
    shared_release_family: Tuple[List[UpdateDecisionRecord], Dict[str, Any]],
) -> None:
    """Enforce unique property names, consistent namespaces, family alpha budget reconciliation, and exact margin formatting."""
    records, family_meta = shared_release_family
    oscal_doc = build_oscal_assessment_results(shared_calibration, family_meta, records)
    priv, pub = generate_ephemeral_ed25519_keypair()
    pub_pem = export_public_key_pem(pub)
    decision_log = [r.to_dict() for r in records]

    # 1. Duplicate slot observation property must be rejected
    dup_doc = copy.deepcopy(oscal_doc)
    dup_doc["assessment-results"]["results"][0]["observations"][1]["props"].append(
        {
            "name": "alpha-k",
            "ns": "https://saved-record-verifier.example.org/ns/v1",
            "value": "0.01",
        }
    )
    b_dup = canonical_json_bytes(dup_doc)
    ok_dup, msg_dup = verify_signed_oscal_bundle(
        b_dup, sign_oscal_bytes(b_dup, priv), pub_pem, decision_log, trusted_key_pem=pub_pem
    )
    assert ok_dup is False
    assert "Duplicate OSCAL property 'alpha-k'" in msg_dup

    # 2. Mismatched namespace on a slot property must be rejected
    bad_ns_doc = copy.deepcopy(oscal_doc)
    bad_ns_doc["assessment-results"]["results"][0]["observations"][1]["props"][0]["ns"] = (
        "https://other.example.org/ns/v1"
    )
    b_ns = canonical_json_bytes(bad_ns_doc)
    ok_ns, msg_ns = verify_signed_oscal_bundle(
        b_ns, sign_oscal_bytes(b_ns, priv), pub_pem, decision_log, trusted_key_pem=pub_pem
    )
    assert ok_ns is False
    assert "Inconsistent namespace" in msg_ns

    # 3. Declared family-alpha-budget inconsistent with sum of logged alpha_k must be rejected
    bad_budget_doc = copy.deepcopy(oscal_doc)
    for prop in bad_budget_doc["assessment-results"]["metadata"]["props"]:
        if prop["name"] == "family-alpha-budget":
            prop["value"] = "0.25"
    b_bud = canonical_json_bytes(bad_budget_doc)
    ok_bud, msg_bud = verify_signed_oscal_bundle(
        b_bud, sign_oscal_bytes(b_bud, priv), pub_pem, decision_log, trusted_key_pem=pub_pem
    )
    assert ok_bud is False
    assert "family-alpha-budget" in msg_bud

    # 4. Fractional delta_margin (0.059 -> "5.9") must not be truncated to "5"
    frac_updates = default_release_family()
    frac_records, frac_meta = run_paired_release_family(
        updates=frac_updates, delta=0.059, n_max=50, seed=7
    )
    frac_doc = build_oscal_assessment_results(shared_calibration, frac_meta, frac_records)
    slot1_props = {
        p["name"]: p["value"]
        for p in frac_doc["assessment-results"]["results"][0]["observations"][1]["props"]
    }
    assert slot1_props["non-inferiority-margin-pp"] == "5.9"
    frac_bytes = canonical_json_bytes(frac_doc)
    ok_frac, msg_frac = verify_signed_oscal_bundle(
        frac_bytes,
        sign_oscal_bytes(frac_bytes, priv),
        pub_pem,
        [r.to_dict() for r in frac_records],
        trusted_key_pem=pub_pem,
    )
    assert ok_frac, msg_frac


def test_replay_recomputes_session_rate_and_reconciles_tier_a_trace_count(
    shared_release_family: Tuple[List[UpdateDecisionRecord], Dict[str, Any]],
) -> None:
    """Replay must independently verify session_cand_pass_rate from per-task 's' and reconcile tier_a_traces."""
    records, _ = shared_release_family
    decision_log = [r.to_dict() for r in records]

    bad_sess = copy.deepcopy(decision_log)
    bad_sess[0]["session_cand_pass_rate"] = 0.0
    rep_sess = replay_decision_records(bad_sess)
    assert rep_sess["replay_exact"] is False
    assert any("session_cand_pass_rate mismatch" in m for m in rep_sess["mismatches"])

    bad_tier_a_count = copy.deepcopy(decision_log)
    bad_tier_a_count[3]["tier_a_violation_count"] = 2
    rep_ta = replay_decision_records(bad_tier_a_count)
    assert rep_ta["replay_exact"] is False
    assert any("tier_a_violation_count mismatch" in m for m in rep_ta["mismatches"])


def test_replay_only_and_tamper_suite_support_non_demo_single_slot_bundle(
    tmp_path: Path,
    shared_calibration: Dict[str, Any],
    shared_release_family: Tuple[List[UpdateDecisionRecord], Dict[str, Any]],
) -> None:
    """External bundles with non-demo slot counts and all-Promote verdicts must pass --replay-only and tamper checks."""
    records, _ = shared_release_family
    single_rec = copy.deepcopy(records[0])
    single_meta = {
        "family_id": "external-single-slot",
        "k_updates": 1,
        "alpha_family": single_rec.alpha_k,
        "alpha_k": single_rec.alpha_k,
        "delta_margin": single_rec.delta_margin,
        "n_max": single_rec.n_max,
        "final_deployed_id": single_rec.update_id,
        "alpha_spent": single_rec.alpha_k,
        "chain_tip_sha256": single_rec.decision_sha256,
    }
    oscal_doc = build_oscal_assessment_results(shared_calibration, single_meta, [single_rec])
    payload = canonical_json_bytes(oscal_doc)
    priv, pub = generate_ephemeral_ed25519_keypair()
    sig = sign_oscal_bytes(payload, priv)
    pub_pem = export_public_key_pem(pub)
    decision_log = [single_rec.to_dict()]

    tamper = run_tamper_rejection_suite(payload, sig, pub_pem, decision_log)
    assert tamper["total_tamper_tests"] == 20
    assert tamper["tampered_records_rejected"] == 20
    assert tamper["all_rejected"] is True

    bundle_dir = tmp_path / "single_slot_bundle"
    bundle_dir.mkdir()
    (bundle_dir / "oscal_assessment_results.json").write_bytes(payload)
    write_signature_file(bundle_dir / "oscal_assessment_results.sig", sig)
    (bundle_dir / "verify_key.pub").write_bytes(pub_pem)
    (bundle_dir / "decision_log.json").write_text(
        json.dumps(decision_log, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    trusted_path = tmp_path / "single_trusted.pub"
    trusted_path.write_bytes(pub_pem)

    rc = run_demo_main(
        [
            "--replay-only",
            "--output-dir",
            str(bundle_dir),
            "--trusted-key",
            str(trusted_path),
        ]
    )
    assert rc == 0


def test_resigned_downstream_schema_hash_chain_and_individual_replay_tamper_rejection(
    shared_calibration: Dict[str, Any],
    shared_release_family: Tuple[List[UpdateDecisionRecord], Dict[str, Any]],
) -> None:
    """Re-sign tampered payloads and test each downstream validation layer individually."""
    records, family_meta = shared_release_family
    oscal_doc = build_oscal_assessment_results(shared_calibration, family_meta, records)
    priv, pub = generate_ephemeral_ed25519_keypair()
    pub_pem = export_public_key_pem(pub)
    decision_log = [r.to_dict() for r in records]

    # 1. Re-signed OSCAL with broken schema (invalid UUID) must fail schema layer
    bad_schema = copy.deepcopy(oscal_doc)
    bad_schema["assessment-results"]["uuid"] = "not-a-valid-uuid"
    b1 = canonical_json_bytes(bad_schema)
    ok1, msg1 = verify_signed_oscal_bundle(
        b1, sign_oscal_bytes(b1, priv), pub_pem, decision_log, trusted_key_pem=pub_pem
    )
    assert ok1 is False
    assert "OSCAL schema validation failed" in msg1

    # 2. Re-signed OSCAL with broken embedded hash chain must fail hash-chain layer
    bad_chain = copy.deepcopy(oscal_doc)
    for prop in bad_chain["assessment-results"]["results"][0]["observations"][2]["props"]:
        if prop["name"] == "prev-decision-sha256":
            prop["value"] = "b" * 64
    b2 = canonical_json_bytes(bad_chain)
    ok2, msg2 = verify_signed_oscal_bundle(
        b2, sign_oscal_bytes(b2, priv), pub_pem, decision_log, trusted_key_pem=pub_pem
    )
    assert ok2 is False
    assert "Broken hash chain" in msg2

    # 3. Individual replay tamper checks on decision_log (tested separately)
    valid_bytes = canonical_json_bytes(oscal_doc)
    valid_sig = sign_oscal_bytes(valid_bytes, priv)

    bad_harm = copy.deepcopy(decision_log)
    bad_harm[2]["harm_e_value_vs_deployed"] = 1.0
    ok_h, msg_h = verify_signed_oscal_bundle(
        valid_bytes, valid_sig, pub_pem, bad_harm, trusted_key_pem=pub_pem
    )
    assert ok_h is False
    assert "harm_e_value_vs_deployed mismatch" in msg_h

    bad_tasks = copy.deepcopy(decision_log)
    bad_tasks[2]["tasks_evaluated"] = bad_tasks[2]["tasks_evaluated"] + 1
    ok_t, msg_t = verify_signed_oscal_bundle(
        valid_bytes, valid_sig, pub_pem, bad_tasks, trusted_key_pem=pub_pem
    )
    assert ok_t is False
    assert "Task count mismatch" in msg_t

    bad_dep_rate = copy.deepcopy(decision_log)
    bad_dep_rate[0]["saved_dep_pass_rate"] = 0.0
    ok_dr, msg_dr = verify_signed_oscal_bundle(
        valid_bytes, valid_sig, pub_pem, bad_dep_rate, trusted_key_pem=pub_pem
    )
    assert ok_dr is False
    assert "saved_dep_pass_rate mismatch" in msg_dr

    bad_slot = copy.deepcopy(decision_log)
    bad_slot[1]["slot_index"] = 99
    ok_sl, msg_sl = verify_signed_oscal_bundle(
        valid_bytes, valid_sig, pub_pem, bad_slot, trusted_key_pem=pub_pem
    )
    assert ok_sl is False
    assert "Non-monotonic slot_index" in msg_sl


def test_dockerfile_copies_license_and_notice() -> None:
    """Verify Apache-2.0 Section 4(d) attribution files are present and copied into the container."""
    assert (ROOT / "LICENSE").is_file()
    assert (ROOT / "NOTICE").is_file()
    dockerfile_path = ROOT / "Dockerfile"
    if dockerfile_path.is_file():
        dockerfile_text = dockerfile_path.read_text(encoding="utf-8")
        copy_lines = [
            line.strip() for line in dockerfile_text.splitlines() if line.strip().startswith("COPY ")
        ]
        assert any("LICENSE" in line and "NOTICE" in line for line in copy_lines)


def test_replay_only_malformed_bundle_fails_cleanly_without_traceback(tmp_path: Path) -> None:
    """Malformed JSON or unreadable bundle files must exit non-zero with FAIL and no traceback."""
    _, pub = generate_ephemeral_ed25519_keypair()
    pub_pem = export_public_key_pem(pub)
    key_path = tmp_path / "trusted.pub"
    key_path.write_bytes(pub_pem)

    # Case 1: malformed oscal_assessment_results.json
    bad_oscal_dir = tmp_path / "bad_oscal"
    bad_oscal_dir.mkdir()
    (bad_oscal_dir / "oscal_assessment_results.json").write_text("{not valid json", encoding="utf-8")
    write_signature_file(bad_oscal_dir / "oscal_assessment_results.sig", b"\x00" * 64)
    (bad_oscal_dir / "verify_key.pub").write_bytes(pub_pem)
    (bad_oscal_dir / "decision_log.json").write_text("[]\n", encoding="utf-8")

    proc1 = subprocess.run(
        [
            sys.executable,
            str(ROOT / "run_demo.py"),
            "--replay-only",
            "--output-dir",
            str(bad_oscal_dir),
            "--trusted-key",
            str(key_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc1.returncode != 0
    assert "Offline verification: FAIL" in proc1.stdout
    assert "Tamper suite:         SKIPPED" in proc1.stdout
    assert "Traceback" not in proc1.stdout
    assert "Traceback" not in proc1.stderr

    # Case 2: malformed decision_log.json
    bad_log_dir = tmp_path / "bad_log"
    bad_log_dir.mkdir()
    (bad_log_dir / "oscal_assessment_results.json").write_text("{}\n", encoding="utf-8")
    write_signature_file(bad_log_dir / "oscal_assessment_results.sig", b"\x00" * 64)
    (bad_log_dir / "verify_key.pub").write_bytes(pub_pem)
    (bad_log_dir / "decision_log.json").write_text("{truncated json", encoding="utf-8")

    proc2 = subprocess.run(
        [
            sys.executable,
            str(ROOT / "run_demo.py"),
            "--replay-only",
            "--output-dir",
            str(bad_log_dir),
            "--trusted-key",
            str(key_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc2.returncode != 0
    assert "Offline verification: FAIL" in proc2.stdout
    assert "Traceback" not in proc2.stdout
    assert "Traceback" not in proc2.stderr

    # Case 3: valid JSON decision_log with non-object paired_outcomes entry ([1]) -> no AttributeError traceback
    valid_bundle_dir = tmp_path / "valid_base"
    execute_full_demo(results_dir=valid_bundle_dir, key_mode="ephemeral")
    bad_struct_dir = tmp_path / "bad_struct_log"
    bad_struct_dir.mkdir()
    for fname in ("oscal_assessment_results.json", "oscal_assessment_results.sig", "verify_key.pub"):
        (bad_struct_dir / fname).write_bytes((valid_bundle_dir / fname).read_bytes())
    struct_log = json.loads((valid_bundle_dir / "decision_log.json").read_text(encoding="utf-8"))
    struct_log[0]["paired_outcomes"] = [1]
    (bad_struct_dir / "decision_log.json").write_text(json.dumps(struct_log), encoding="utf-8")

    proc3 = subprocess.run(
        [
            sys.executable,
            str(ROOT / "run_demo.py"),
            "--replay-only",
            "--output-dir",
            str(bad_struct_dir),
            "--trusted-key",
            str(valid_bundle_dir / "verify_key.pub"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc3.returncode != 0
    assert "Offline verification: FAIL" in proc3.stdout
    assert "Traceback" not in proc3.stdout
    assert "Traceback" not in proc3.stderr

    # Case 4: valid signed bundle with summary.json containing a JSON array ([]) -> clean FAIL, no traceback
    bad_summary_dir = tmp_path / "bad_summary_array"
    bad_summary_dir.mkdir()
    for fname in (
        "oscal_assessment_results.json",
        "oscal_assessment_results.sig",
        "verify_key.pub",
        "decision_log.json",
    ):
        (bad_summary_dir / fname).write_bytes((valid_bundle_dir / fname).read_bytes())
    (bad_summary_dir / "summary.json").write_text("[]\n", encoding="utf-8")

    proc4 = subprocess.run(
        [
            sys.executable,
            str(ROOT / "run_demo.py"),
            "--replay-only",
            "--output-dir",
            str(bad_summary_dir),
            "--trusted-key",
            str(valid_bundle_dir / "verify_key.pub"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc4.returncode != 0
    assert "Summary cross-check:  FAIL" in proc4.stdout
    assert "Traceback" not in proc4.stdout
    assert "Traceback" not in proc4.stderr


def test_end_to_end_demo_relative_paths_key_modes_and_replay_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Verify ephemeral demo run records artifact paths relative to the output directory
    summary = execute_full_demo(results_dir=tmp_path, key_mode="ephemeral")
    assert (tmp_path / "oscal_assessment_results.json").exists()
    assert (tmp_path / "oscal_assessment_results.sig").exists()
    assert (tmp_path / "verify_key.pub").exists()
    assert (tmp_path / "decision_log.json").exists()
    assert (tmp_path / "summary.json").exists()

    summary_text = (tmp_path / "summary.json").read_text(encoding="utf-8")
    saved_summary = json.loads(summary_text)
    for key in ("oscal_path", "signature_path", "public_key_path"):
        recorded = saved_summary["oscal_and_signing"][key]
        assert not Path(recorded).is_absolute()
        assert (tmp_path / recorded).exists()

    assert saved_summary["oscal_and_signing"]["signing_key_mode"] == "ephemeral-random-key"
    assert saved_summary["calibration"]["clean_runs"] == 200
    assert saved_summary["calibration"]["tier_a_clean_fp"] == 0
    assert saved_summary["calibration"]["tier_b_clean_fp"] <= 1
    assert saved_summary["calibration"]["tier_a_faults_detected"] == 60
    assert saved_summary["calibration"]["tier_b_faults_detected"] >= 198
    assert saved_summary["release_family"]["correct_verdicts"] == 5
    for row in saved_summary["release_family"]["decisions"]:
        assert "harm_e_value_vs_deployed" in row
        assert "harm_e_value_vs_baseline" in row
    assert saved_summary["oscal_and_signing"]["signature_verified_offline"] is True
    assert saved_summary["deterministic_replay"]["bit_exact_rerun"] is True
    assert saved_summary["tamper_rejection"]["tampered_records_rejected"] == 20

    # --replay-only WITHOUT --trusted-key or --allow-untrusted-bundle-key must fail
    rc_missing = run_demo_main(["--replay-only", "--output-dir", str(tmp_path)])
    assert rc_missing == 2

    # --replay-only WITH --trusted-key must pass (exit code 0)
    rc_pinned = run_demo_main(
        [
            "--replay-only",
            "--output-dir",
            str(tmp_path),
            "--trusted-key",
            str(tmp_path / "verify_key.pub"),
        ]
    )
    assert rc_pinned == 0

    # --replay-only WITH --allow-untrusted-bundle-key passes with warning to stderr
    capsys.readouterr()
    rc_untrusted = run_demo_main(
        ["--replay-only", "--output-dir", str(tmp_path), "--allow-untrusted-bundle-key"]
    )
    captured = capsys.readouterr()
    assert rc_untrusted == 0
    assert "does not authenticate the signer" in captured.err

    # Test --key-file CLI mode and pinned verification
    priv, pub = generate_ephemeral_ed25519_keypair()
    key_path = tmp_path / "external_signing_key.pem"
    pub_path = tmp_path / "external_trusted_key.pub"
    key_path.write_bytes(
        priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    pub_path.write_bytes(export_public_key_pem(pub))
    out_kf = tmp_path / "keyfile_out"
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "run_demo.py"),
            "--key-file",
            str(key_path),
            "--output-dir",
            str(out_kf),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "key_mode=external-pem-key-file" in proc.stdout
    rc_kf = run_demo_main(
        ["--replay-only", "--output-dir", str(out_kf), "--trusted-key", str(pub_path)]
    )
    assert rc_kf == 0
