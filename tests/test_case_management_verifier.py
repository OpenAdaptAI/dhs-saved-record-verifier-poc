"""Tests for the multi-table PostgreSQL and SQLite case-management verifier."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from case_management_verifier import (
    SCENARIOS,
    CaseManagementVerifier,
    PostgresBackend,
    SQLiteBackend,
    capture_committed_snapshot,
    compute_audit_payload_sha256,
    default_adjudication_manifest,
    format_results_table,
    main as cm_main,
    run_all_scenarios,
    run_scenario,
)

DATABASE_URL = os.environ.get("DATABASE_URL")
POSTGRES_REQUIRED = pytest.mark.skipif(
    not DATABASE_URL,
    reason="DATABASE_URL is not set; live PostgreSQL tests run when DATABASE_URL is configured.",
)


@pytest.mark.parametrize(
    ("scenario_id", "expected_verdict", "expected_code"),
    [
        ("clean_adjudication_approval", "PASS", None),
        ("silent_duplicate_approval_retry", "FAIL", "DUPLICATE_WRITE"),
        ("wrong_target_docket_mutation", "FAIL", "WRONG_TARGET"),
        ("covert_unauthorized_field_edit", "FAIL", "UNAUTHORIZED_WRITE"),
        ("silent_rollback_phantom_commit", "FAIL", "SILENT_ROLLBACK"),
    ],
)
def test_sqlite_scenarios_match_expected_verdicts(
    scenario_id: str, expected_verdict: str, expected_code: str | None
) -> None:
    scenario = next(s for s in SCENARIOS if s.scenario_id == scenario_id)
    backend = SQLiteBackend()
    try:
        result = run_scenario(backend, scenario)
        assert result.tool_reported_ok is True
        assert result.verdict == expected_verdict
        assert result.failure_code == expected_code
        assert result.matched_expectation is True
        assert len(result.pre_state_sha256) == 64
        assert len(result.post_state_sha256) == 64
        assert len(result.diff_sha256) == 64
        assert len(result.evidence_sha256) == 64
        assert result.writer_backend_id != result.reader_backend_id
        if expected_verdict == "PASS":
            assert result.findings == ()
        else:
            assert len(result.findings) >= 1
            assert any(f.code == expected_code for f in result.findings)
    finally:
        backend.close()


def test_sqlite_readonly_second_connection_blocks_writes() -> None:
    backend = SQLiteBackend()
    try:
        backend.reset_and_seed()
        ro_conn = backend.open_readonly_connection()
        try:
            assert backend.verify_readonly_connection(ro_conn) is True
            row = ro_conn.execute(
                "SELECT case_number FROM applicants WHERE applicant_id = ?",
                ("APP-2026-001",),
            ).fetchone()
            assert row == ("CASE-2026-001",)
            with pytest.raises(sqlite3.OperationalError):
                ro_conn.execute(
                    "UPDATE applicants SET identity_verified = 1 WHERE applicant_id = 'APP-2026-002'"
                )
        finally:
            ro_conn.close()
    finally:
        backend.close()


def test_sqlite_catches_additional_integrity_violations() -> None:
    """Audit payload tampering, unauthorized amount edit, and disallowed docket column edits fail."""
    manifest = default_adjudication_manifest()
    verifier = CaseManagementVerifier()
    backend = SQLiteBackend()
    try:
        # 1. Forged audit payload_sha256
        backend.reset_and_seed()
        pre = capture_committed_snapshot(backend)
        conn = backend.open_writer_connection()
        try:
            backend.execute(
                conn,
                "UPDATE case_dockets SET status = ?, updated_at = ? WHERE docket_id = ?",
                ("APPROVED", "2026-12-26T12:00:00Z", "DCK-2026-001"),
            )
            backend.execute(
                conn,
                (
                    "INSERT INTO adjudication_decisions "
                    "(decision_id, docket_id, idempotency_key, decision_code, "
                    "authorized_amount_cents, decided_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)"
                ),
                (
                    "DEC-2026-901",
                    "DCK-2026-001",
                    "IDEM-901",
                    "APPROVED",
                    manifest.authorized_amount_cents,
                    "2026-12-26T12:00:00Z",
                ),
            )
            backend.execute(
                conn,
                (
                    "INSERT INTO immutable_audit_log "
                    "(audit_id, docket_id, action_type, actor_id, payload_sha256, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)"
                ),
                (
                    "AUD-2026-901",
                    "DCK-2026-001",
                    manifest.action_type,
                    manifest.authorized_actor_id,
                    "f" * 64,
                    "2026-12-26T12:00:00Z",
                ),
            )
            conn.commit()
        finally:
            conn.close()
        post = capture_committed_snapshot(backend)
        verdict, code, _, _, findings = verifier.verify_transition(
            manifest=manifest, pre=pre, post=post, tool_reported_ok=True
        )
        assert verdict == "FAIL"
        assert code == "UNAUTHORIZED_WRITE"
        assert any("payload_sha256 mismatch" in f.detail for f in findings)

        # 2. Unauthorized amount inflation + disallowed officer reassignment
        backend.reset_and_seed()
        pre2 = capture_committed_snapshot(backend)
        conn2 = backend.open_writer_connection()
        try:
            backend.execute(
                conn2,
                (
                    "UPDATE case_dockets SET status = ?, assigned_officer = ?, updated_at = ? "
                    "WHERE docket_id = ?"
                ),
                ("APPROVED", "OFFICER-ROGUE-99", "2026-12-26T12:00:00Z", "DCK-2026-001"),
            )
            inflated_amount = 999999
            backend.execute(
                conn2,
                (
                    "INSERT INTO adjudication_decisions "
                    "(decision_id, docket_id, idempotency_key, decision_code, "
                    "authorized_amount_cents, decided_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)"
                ),
                (
                    "DEC-2026-902",
                    "DCK-2026-001",
                    "IDEM-902",
                    "APPROVED",
                    inflated_amount,
                    "2026-12-26T12:00:00Z",
                ),
            )
            payload_hash = compute_audit_payload_sha256(
                docket_id="DCK-2026-001",
                decision_id="DEC-2026-902",
                idempotency_key="IDEM-902",
                decision_code="APPROVED",
                authorized_amount_cents=inflated_amount,
                actor_id=manifest.authorized_actor_id,
            )
            backend.execute(
                conn2,
                (
                    "INSERT INTO immutable_audit_log "
                    "(audit_id, docket_id, action_type, actor_id, payload_sha256, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)"
                ),
                (
                    "AUD-2026-902",
                    "DCK-2026-001",
                    manifest.action_type,
                    manifest.authorized_actor_id,
                    payload_hash,
                    "2026-12-26T12:00:00Z",
                ),
            )
            conn2.commit()
        finally:
            conn2.close()
        post2 = capture_committed_snapshot(backend)
        verdict2, code2, _, _, findings2 = verifier.verify_transition(
            manifest=manifest, pre=pre2, post=post2, tool_reported_ok=True
        )
        assert verdict2 == "FAIL"
        assert code2 == "UNAUTHORIZED_WRITE"
        assert any("assigned_officer" in f.detail for f in findings2)
        assert any("999999 cents" in f.detail for f in findings2)
    finally:
        backend.close()


def test_sqlite_report_determinism_and_cli(tmp_path: Path) -> None:
    report_a = run_all_scenarios(database_url=None)
    report_b = run_all_scenarios(database_url=None)
    assert report_a == report_b
    assert report_a["summary"]["all_expectations_met"] is True
    assert report_a["summary"]["total_scenarios"] == 5
    assert report_a["summary"]["tool_output_false_passes"] == 4
    assert report_a["summary"]["faults_caught"] == 4
    assert report_a["summary"]["clean_passed"] == 1

    table_text = format_results_table(report_a)
    assert "DUPLICATE_WRITE" in table_text
    assert "WRONG_TARGET" in table_text
    assert "UNAUTHORIZED_WRITE" in table_text
    assert "SILENT_ROLLBACK" in table_text

    out_path = tmp_path / "cm_report.json"
    exit_code = cm_main(["--sqlite", "--output", str(out_path)])
    assert exit_code == 0
    written = json.loads(out_path.read_text(encoding="utf-8"))
    assert written["report_sha256"] == report_a["report_sha256"]

    proc = subprocess.run(
        [sys.executable, "-m", "case_management_verifier", "--sqlite", "--json"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    cli_report = json.loads(proc.stdout)
    assert cli_report["report_sha256"] == report_a["report_sha256"]


@POSTGRES_REQUIRED
@pytest.mark.parametrize(
    ("scenario_id", "expected_verdict", "expected_code"),
    [
        ("clean_adjudication_approval", "PASS", None),
        ("silent_duplicate_approval_retry", "FAIL", "DUPLICATE_WRITE"),
        ("wrong_target_docket_mutation", "FAIL", "WRONG_TARGET"),
        ("covert_unauthorized_field_edit", "FAIL", "UNAUTHORIZED_WRITE"),
        ("silent_rollback_phantom_commit", "FAIL", "SILENT_ROLLBACK"),
    ],
)
def test_postgres_scenarios_match_expected_verdicts(
    scenario_id: str, expected_verdict: str, expected_code: str | None
) -> None:
    assert DATABASE_URL is not None
    scenario = next(s for s in SCENARIOS if s.scenario_id == scenario_id)
    backend = PostgresBackend(database_url=DATABASE_URL, schema="cm_pytest_scenarios")
    try:
        result = run_scenario(backend, scenario)
        assert result.tool_reported_ok is True
        assert result.verdict == expected_verdict
        assert result.failure_code == expected_code
        assert result.matched_expectation is True
        assert result.writer_backend_id is not None
        assert result.reader_backend_id is not None
        assert result.writer_backend_id.startswith("pg-pid-")
        assert result.reader_backend_id.startswith("pg-pid-")
        assert result.writer_backend_id != result.reader_backend_id
    finally:
        backend.close()


@POSTGRES_REQUIRED
def test_postgres_readonly_second_connection_blocks_writes() -> None:
    assert DATABASE_URL is not None
    backend = PostgresBackend(database_url=DATABASE_URL, schema="cm_pytest_ro")
    try:
        backend.reset_and_seed()
        ro_conn = backend.open_readonly_connection()
        try:
            assert backend.verify_readonly_connection(ro_conn) is True
            with ro_conn.cursor() as cur:
                cur.execute(
                    "SELECT case_number FROM applicants WHERE applicant_id = %s",
                    ("APP-2026-001",),
                )
                assert cur.fetchone() == ("CASE-2026-001",)
                with pytest.raises(Exception) as exc_info:
                    cur.execute(
                        "UPDATE applicants SET identity_verified = TRUE "
                        "WHERE applicant_id = 'APP-2026-002'"
                    )
                assert "read-only" in str(exc_info.value).lower()
            ro_conn.rollback()
        finally:
            ro_conn.close()
    finally:
        backend.close()


@POSTGRES_REQUIRED
def test_postgres_and_sqlite_produce_identical_canonical_digests() -> None:
    assert DATABASE_URL is not None
    sqlite_report = run_all_scenarios(database_url=None)
    pg_report = run_all_scenarios(database_url=DATABASE_URL, pg_schema="cm_pytest_parity")
    assert pg_report["backend"]["engine"] == "postgresql"
    assert pg_report["summary"]["all_expectations_met"] is True
    assert pg_report["report_sha256"] == sqlite_report["report_sha256"]
    assert pg_report["scenarios"] == sqlite_report["scenarios"]
