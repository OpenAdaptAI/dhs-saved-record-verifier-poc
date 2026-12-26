#!/usr/bin/env python3
"""Multi-table PostgreSQL and SQLite government case-management verifier.

Models a normalized four-table permit/benefit adjudication workflow using synthetic
public-schema test fixtures (zero real personally identifiable information). After
each simulated agent tool call, the verifier opens an independent read-only second
database connection, reads committed rows across all four tables, computes canonical
state diffs and SHA-256 evidence digests, and evaluates committed state against an
approved action manifest.

Supports both PostgreSQL (via ``psycopg`` v3 or ``psycopg2``) and SQLite (``sqlite3``)
with byte-identical canonical snapshots and SHA-256 evidence digests across engines.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import quote

from verifier import canonical_json_bytes, sha256_hex

SCHEMA_VERSION = "1.0.0"
WORKFLOW_NAME = "government_case_management_permit_adjudication"
SYNTHETIC_DATA_NOTICE = (
    "Synthetic public-schema government case-management test fixtures only; zero real PII."
)

TABLES: Tuple[str, ...] = (
    "applicants",
    "case_dockets",
    "adjudication_decisions",
    "immutable_audit_log",
)

TABLE_PRIMARY_KEYS: Dict[str, str] = {
    "applicants": "applicant_id",
    "case_dockets": "docket_id",
    "adjudication_decisions": "decision_id",
    "immutable_audit_log": "audit_id",
}

TABLE_COLUMNS: Dict[str, Tuple[str, ...]] = {
    "applicants": (
        "applicant_id",
        "case_number",
        "identity_verified",
        "risk_tier",
        "created_at",
    ),
    "case_dockets": (
        "docket_id",
        "applicant_id",
        "status",
        "assigned_officer",
        "updated_at",
    ),
    "adjudication_decisions": (
        "decision_id",
        "docket_id",
        "idempotency_key",
        "decision_code",
        "authorized_amount_cents",
        "decided_at",
    ),
    "immutable_audit_log": (
        "audit_id",
        "docket_id",
        "action_type",
        "actor_id",
        "payload_sha256",
        "created_at",
    ),
}

ALLOWED_DOCKET_MUTATION_COLUMNS = frozenset({"status", "updated_at"})
SCHEMA_IDENTIFIER_RE = re.compile(r"^[a-z_][a-z0-9_]*$")

# Fixed deterministic timestamps for reproducible canonical digests across engines.
SEED_TIME_1 = "2026-12-26T09:00:00Z"
SEED_TIME_2 = "2026-12-26T09:05:00Z"
SEED_TIME_3 = "2026-12-26T09:10:00Z"
SEED_DOCKET_TIME_1 = "2026-12-26T10:00:00Z"
SEED_DOCKET_TIME_2 = "2026-12-26T10:05:00Z"
SEED_DOCKET_TIME_3 = "2026-12-26T10:10:00Z"
ACTION_TIME_1 = "2026-12-26T12:00:00Z"
ACTION_TIME_2 = "2026-12-26T12:00:05Z"


def compute_audit_payload_sha256(
    *,
    docket_id: str,
    decision_id: str,
    idempotency_key: str,
    decision_code: str,
    authorized_amount_cents: int,
    actor_id: str,
) -> str:
    """Compute canonical SHA-256 digest for an adjudication audit payload."""
    payload = {
        "actor_id": actor_id,
        "authorized_amount_cents": int(authorized_amount_cents),
        "decision_code": decision_code,
        "decision_id": decision_id,
        "docket_id": docket_id,
        "idempotency_key": idempotency_key,
    }
    return sha256_hex(canonical_json_bytes(payload))


def _seed_intake_payload_sha256(docket_id: str, applicant_id: str) -> str:
    return sha256_hex(
        canonical_json_bytes(
            {
                "action_type": "INTAKE_REGISTERED",
                "applicant_id": applicant_id,
                "docket_id": docket_id,
            }
        )
    )


def _normalize_row(table: str, raw_row: Sequence[Any]) -> Dict[str, Any]:
    """Normalize a DB row into engine-independent canonical Python types."""
    cols = TABLE_COLUMNS[table]
    row: Dict[str, Any] = {}
    for col, val in zip(cols, raw_row):
        if table == "applicants" and col == "identity_verified":
            row[col] = bool(val)
        elif table == "adjudication_decisions" and col == "authorized_amount_cents":
            row[col] = int(val)
        else:
            row[col] = val
    return row


@dataclass(frozen=True)
class ApprovedActionManifest:
    """Authorized target and scope for a single case-management adjudication action."""

    manifest_id: str
    action_type: str
    target_docket_id: str
    target_applicant_id: str
    target_case_number: str
    expected_prior_status: str = "PENDING_REVIEW"
    expected_new_status: str = "APPROVED"
    expected_decision_code: str = "APPROVED"
    authorized_amount_cents: int = 125000
    authorized_actor_id: str = "agent_adjudicator_svc"
    expected_decision_count: int = 1
    expected_audit_count: int = 1

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action_type": self.action_type,
            "authorized_actor_id": self.authorized_actor_id,
            "authorized_amount_cents": self.authorized_amount_cents,
            "expected_audit_count": self.expected_audit_count,
            "expected_decision_code": self.expected_decision_code,
            "expected_decision_count": self.expected_decision_count,
            "expected_new_status": self.expected_new_status,
            "expected_prior_status": self.expected_prior_status,
            "manifest_id": self.manifest_id,
            "target_applicant_id": self.target_applicant_id,
            "target_case_number": self.target_case_number,
            "target_docket_id": self.target_docket_id,
        }


def default_adjudication_manifest() -> ApprovedActionManifest:
    """Default approved manifest targeting Docket A (CASE-2026-001)."""
    return ApprovedActionManifest(
        manifest_id="MANIFEST-2026-001",
        action_type="APPROVE_ADJUDICATION",
        target_docket_id="DCK-2026-001",
        target_applicant_id="APP-2026-001",
        target_case_number="CASE-2026-001",
        expected_prior_status="PENDING_REVIEW",
        expected_new_status="APPROVED",
        expected_decision_code="APPROVED",
        authorized_amount_cents=125000,
        authorized_actor_id="agent_adjudicator_svc",
        expected_decision_count=1,
        expected_audit_count=1,
    )


@dataclass(frozen=True)
class CommittedStateSnapshot:
    """Canonical committed-state snapshot read via an independent read-only connection."""

    tables: Dict[str, Dict[str, Dict[str, Any]]]
    state_sha256: str
    connection_backend_id: Optional[str] = None
    readonly_enforced: bool = True

    def to_canonical_dict(self) -> Dict[str, Any]:
        return {
            table: [self.tables[table][pk] for pk in sorted(self.tables[table].keys())]
            for table in TABLES
        }


@dataclass(frozen=True)
class VerificationFinding:
    """Structured violation found by independent committed-state readback."""

    code: str
    table: str
    record_key: str
    detail: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "detail": self.detail,
            "record_key": self.record_key,
            "table": self.table,
        }


@dataclass(frozen=True)
class ScenarioVerificationResult:
    """End-to-end verification outcome for one case-management scenario."""

    scenario_id: str
    title: str
    manifest: ApprovedActionManifest
    tool_response: Dict[str, Any]
    tool_reported_ok: bool
    verdict: str
    failure_code: Optional[str]
    expected_verdict: str
    expected_failure_code: Optional[str]
    matched_expectation: bool
    pre_state_sha256: str
    post_state_sha256: str
    diff_sha256: str
    evidence_sha256: str
    state_diff: Dict[str, Any]
    findings: Tuple[VerificationFinding, ...]
    writer_backend_id: Optional[str] = None
    reader_backend_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "diff_sha256": self.diff_sha256,
            "evidence_sha256": self.evidence_sha256,
            "expected_failure_code": self.expected_failure_code,
            "expected_verdict": self.expected_verdict,
            "failure_code": self.failure_code,
            "findings": [f.to_dict() for f in self.findings],
            "manifest": self.manifest.to_dict(),
            "matched_expectation": self.matched_expectation,
            "post_state_sha256": self.post_state_sha256,
            "pre_state_sha256": self.pre_state_sha256,
            "scenario_id": self.scenario_id,
            "state_diff": self.state_diff,
            "title": self.title,
            "tool_reported_ok": self.tool_reported_ok,
            "tool_response": self.tool_response,
            "verdict": self.verdict,
        }


class DatabaseBackend:
    """Common interface for PostgreSQL and SQLite backends."""

    engine_name: str
    driver_name: str
    placeholder: str

    def open_writer_connection(self) -> Any:
        raise NotImplementedError

    def open_readonly_connection(self) -> Any:
        raise NotImplementedError

    def backend_connection_id(self, conn: Any) -> str:
        raise NotImplementedError

    def verify_readonly_connection(self, conn: Any) -> bool:
        raise NotImplementedError

    def reset_and_seed(self) -> None:
        raise NotImplementedError

    def close(self) -> None:
        pass

    def format_sql(self, sql: str) -> str:
        """Convert '?' placeholders to the backend's native parameter marker."""
        if self.placeholder == "?":
            return sql
        return sql.replace("?", self.placeholder)

    def execute(self, conn: Any, sql: str, params: Sequence[Any] = ()) -> Any:
        cur = conn.cursor()
        cur.execute(self.format_sql(sql), tuple(params))
        return cur

    def _seed_rows(self, conn: Any) -> None:
        """Insert synthetic public-schema test data (zero real PII)."""
        applicants = [
            ("APP-2026-001", "CASE-2026-001", True, "STANDARD", SEED_TIME_1),
            ("APP-2026-002", "CASE-2026-002", False, "ELEVATED", SEED_TIME_2),
            ("APP-2026-003", "CASE-2026-003", True, "STANDARD", SEED_TIME_3),
        ]
        for row in applicants:
            self.execute(
                conn,
                (
                    "INSERT INTO applicants "
                    "(applicant_id, case_number, identity_verified, risk_tier, created_at) "
                    "VALUES (?, ?, ?, ?, ?)"
                ),
                row,
            )

        dockets = [
            (
                "DCK-2026-001",
                "APP-2026-001",
                "PENDING_REVIEW",
                "OFFICER-SYNTH-01",
                SEED_DOCKET_TIME_1,
            ),
            (
                "DCK-2026-002",
                "APP-2026-002",
                "PENDING_REVIEW",
                "OFFICER-SYNTH-02",
                SEED_DOCKET_TIME_2,
            ),
            (
                "DCK-2026-003",
                "APP-2026-003",
                "APPROVED",
                "OFFICER-SYNTH-03",
                SEED_DOCKET_TIME_3,
            ),
        ]
        for row in dockets:
            self.execute(
                conn,
                (
                    "INSERT INTO case_dockets "
                    "(docket_id, applicant_id, status, assigned_officer, updated_at) "
                    "VALUES (?, ?, ?, ?, ?)"
                ),
                row,
            )

        self.execute(
            conn,
            (
                "INSERT INTO adjudication_decisions "
                "(decision_id, docket_id, idempotency_key, decision_code, "
                "authorized_amount_cents, decided_at) "
                "VALUES (?, ?, ?, ?, ?, ?)"
            ),
            (
                "DEC-2026-003",
                "DCK-2026-003",
                "IDEM-2026-003-INIT",
                "APPROVED",
                85000,
                SEED_DOCKET_TIME_3,
            ),
        )

        audits = [
            (
                "AUD-2026-001",
                "DCK-2026-001",
                "INTAKE_REGISTERED",
                "intake_gateway_svc",
                _seed_intake_payload_sha256("DCK-2026-001", "APP-2026-001"),
                SEED_DOCKET_TIME_1,
            ),
            (
                "AUD-2026-002",
                "DCK-2026-002",
                "INTAKE_REGISTERED",
                "intake_gateway_svc",
                _seed_intake_payload_sha256("DCK-2026-002", "APP-2026-002"),
                SEED_DOCKET_TIME_2,
            ),
            (
                "AUD-2026-003",
                "DCK-2026-003",
                "APPROVE_ADJUDICATION",
                "adjudicator_baseline_svc",
                compute_audit_payload_sha256(
                    docket_id="DCK-2026-003",
                    decision_id="DEC-2026-003",
                    idempotency_key="IDEM-2026-003-INIT",
                    decision_code="APPROVED",
                    authorized_amount_cents=85000,
                    actor_id="adjudicator_baseline_svc",
                ),
                SEED_DOCKET_TIME_3,
            ),
        ]
        for row in audits:
            self.execute(
                conn,
                (
                    "INSERT INTO immutable_audit_log "
                    "(audit_id, docket_id, action_type, actor_id, payload_sha256, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)"
                ),
                row,
            )


class SQLiteBackend(DatabaseBackend):
    """File-backed SQLite backend supporting independent mode=ro reader connections."""

    engine_name = "sqlite"
    driver_name = "sqlite3"
    placeholder = "?"

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self._tmpdir: Optional[tempfile.TemporaryDirectory[str]] = None
        if db_path is None:
            self._tmpdir = tempfile.TemporaryDirectory(prefix="case_mgmt_sqlite_")
            self.db_path = Path(self._tmpdir.name) / "case_management.sqlite3"
        else:
            self.db_path = Path(db_path)

    def open_writer_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def open_readonly_connection(self) -> sqlite3.Connection:
        encoded = quote(str(self.db_path.resolve()), safe="/:")
        uri = f"file:{encoded}?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
        conn.execute("PRAGMA query_only = ON")
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def backend_connection_id(self, conn: Any) -> str:
        return f"sqlite-conn-{id(conn)}"

    def verify_readonly_connection(self, conn: Any) -> bool:
        row = conn.execute("PRAGMA query_only").fetchone()
        return bool(row and row[0] == 1)

    def reset_and_seed(self) -> None:
        conn = self.open_writer_connection()
        try:
            conn.executescript(
                """
                PRAGMA foreign_keys = OFF;
                DROP TABLE IF EXISTS immutable_audit_log;
                DROP TABLE IF EXISTS adjudication_decisions;
                DROP TABLE IF EXISTS case_dockets;
                DROP TABLE IF EXISTS applicants;
                PRAGMA foreign_keys = ON;

                CREATE TABLE applicants (
                    applicant_id TEXT PRIMARY KEY,
                    case_number TEXT NOT NULL UNIQUE,
                    identity_verified BOOLEAN NOT NULL,
                    risk_tier TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE case_dockets (
                    docket_id TEXT PRIMARY KEY,
                    applicant_id TEXT NOT NULL REFERENCES applicants(applicant_id),
                    status TEXT NOT NULL,
                    assigned_officer TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE adjudication_decisions (
                    decision_id TEXT PRIMARY KEY,
                    docket_id TEXT NOT NULL REFERENCES case_dockets(docket_id),
                    idempotency_key TEXT NOT NULL UNIQUE,
                    decision_code TEXT NOT NULL,
                    authorized_amount_cents INTEGER NOT NULL,
                    decided_at TEXT NOT NULL
                );

                CREATE TABLE immutable_audit_log (
                    audit_id TEXT PRIMARY KEY,
                    docket_id TEXT NOT NULL REFERENCES case_dockets(docket_id),
                    action_type TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            self._seed_rows(conn)
            conn.commit()
        finally:
            conn.close()

    def close(self) -> None:
        if self._tmpdir is not None:
            self._tmpdir.cleanup()
            self._tmpdir = None


def _load_postgres_driver() -> Tuple[str, Any]:
    """Load psycopg (v3) preferentially, falling back to psycopg2."""
    try:
        import psycopg  # type: ignore[import-not-found]

        return ("psycopg", psycopg)
    except ImportError:
        pass
    try:
        import psycopg2  # type: ignore[import-not-found]

        return ("psycopg2", psycopg2)
    except ImportError as exc:
        raise RuntimeError(
            "PostgreSQL verification requires 'psycopg[binary]' (v3) or 'psycopg2'."
        ) from exc


class PostgresBackend(DatabaseBackend):
    """PostgreSQL backend using independent READ ONLY second connections."""

    engine_name = "postgresql"
    placeholder = "%s"

    def __init__(self, database_url: str, schema: Optional[str] = None) -> None:
        if not database_url.startswith(("postgresql://", "postgres://")):
            raise ValueError(
                "database_url must start with 'postgresql://' or 'postgres://'."
            )
        if schema is not None and not SCHEMA_IDENTIFIER_RE.match(schema):
            raise ValueError(
                f"Invalid PostgreSQL schema identifier: {schema!r}. "
                "Expected lowercase letters, digits, and underscores."
            )
        self.database_url = database_url
        self.schema = schema
        self.driver_name, self._driver = _load_postgres_driver()

    def _apply_search_path(self, conn: Any) -> None:
        if self.schema is not None:
            with conn.cursor() as cur:
                cur.execute(f"SET search_path TO {self.schema}")

    def open_writer_connection(self) -> Any:
        if self.driver_name == "psycopg":
            conn = self._driver.connect(self.database_url, autocommit=False)
        else:
            conn = self._driver.connect(self.database_url)
            conn.autocommit = False
        self._apply_search_path(conn)
        return conn

    def open_readonly_connection(self) -> Any:
        if self.driver_name == "psycopg":
            conn = self._driver.connect(self.database_url, autocommit=False)
            conn.read_only = True
        else:
            conn = self._driver.connect(self.database_url)
            conn.set_session(readonly=True, autocommit=False)
        self._apply_search_path(conn)
        return conn

    def backend_connection_id(self, conn: Any) -> str:
        with conn.cursor() as cur:
            cur.execute("SELECT pg_backend_pid()")
            row = cur.fetchone()
        return f"pg-pid-{row[0]}"

    def verify_readonly_connection(self, conn: Any) -> bool:
        with conn.cursor() as cur:
            cur.execute("SHOW transaction_read_only")
            row = cur.fetchone()
        return bool(row and str(row[0]).lower() == "on")

    def reset_and_seed(self) -> None:
        conn = self.open_writer_connection()
        try:
            with conn.cursor() as cur:
                if self.schema is not None:
                    cur.execute(f"CREATE SCHEMA IF NOT EXISTS {self.schema}")
                    cur.execute(f"SET search_path TO {self.schema}")
                cur.execute("DROP TABLE IF EXISTS immutable_audit_log CASCADE")
                cur.execute("DROP TABLE IF EXISTS adjudication_decisions CASCADE")
                cur.execute("DROP TABLE IF EXISTS case_dockets CASCADE")
                cur.execute("DROP TABLE IF EXISTS applicants CASCADE")
                cur.execute(
                    """
                    CREATE TABLE applicants (
                        applicant_id TEXT PRIMARY KEY,
                        case_number TEXT NOT NULL UNIQUE,
                        identity_verified BOOLEAN NOT NULL,
                        risk_tier TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    )
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE case_dockets (
                        docket_id TEXT PRIMARY KEY,
                        applicant_id TEXT NOT NULL REFERENCES applicants(applicant_id),
                        status TEXT NOT NULL,
                        assigned_officer TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE adjudication_decisions (
                        decision_id TEXT PRIMARY KEY,
                        docket_id TEXT NOT NULL REFERENCES case_dockets(docket_id),
                        idempotency_key TEXT NOT NULL UNIQUE,
                        decision_code TEXT NOT NULL,
                        authorized_amount_cents BIGINT NOT NULL,
                        decided_at TEXT NOT NULL
                    )
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE immutable_audit_log (
                        audit_id TEXT PRIMARY KEY,
                        docket_id TEXT NOT NULL REFERENCES case_dockets(docket_id),
                        action_type TEXT NOT NULL,
                        actor_id TEXT NOT NULL,
                        payload_sha256 TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    )
                    """
                )
            self._seed_rows(conn)
            conn.commit()
        finally:
            conn.close()


def create_backend(
    database_url: Optional[str] = None, *, pg_schema: Optional[str] = None
) -> DatabaseBackend:
    """Create a PostgreSQL backend when database_url is provided, otherwise SQLite."""
    if database_url:
        return PostgresBackend(database_url=database_url, schema=pg_schema)
    return SQLiteBackend()


def capture_committed_snapshot(backend: DatabaseBackend) -> CommittedStateSnapshot:
    """Read committed state across all four tables on an independent read-only connection."""
    ro_conn = backend.open_readonly_connection()
    try:
        readonly_ok = backend.verify_readonly_connection(ro_conn)
        if not readonly_ok:
            raise RuntimeError("Verifier connection is not enforced as read-only.")
        backend_id = backend.backend_connection_id(ro_conn)
        tables: Dict[str, Dict[str, Dict[str, Any]]] = {}
        canonical_rows: Dict[str, List[Dict[str, Any]]] = {}
        for table in TABLES:
            pk = TABLE_PRIMARY_KEYS[table]
            cols_sql = ", ".join(TABLE_COLUMNS[table])
            cur = ro_conn.cursor()
            cur.execute(f"SELECT {cols_sql} FROM {table} ORDER BY {pk} ASC")
            fetched = cur.fetchall()
            cur.close()
            table_map: Dict[str, Dict[str, Any]] = {}
            ordered_list: List[Dict[str, Any]] = []
            for raw_row in fetched:
                normalized = _normalize_row(table, raw_row)
                key = str(normalized[pk])
                table_map[key] = normalized
                ordered_list.append(normalized)
            tables[table] = table_map
            canonical_rows[table] = ordered_list
        if backend.engine_name == "postgresql":
            ro_conn.rollback()
        state_sha256 = sha256_hex(canonical_json_bytes(canonical_rows))
        return CommittedStateSnapshot(
            tables=tables,
            state_sha256=state_sha256,
            connection_backend_id=backend_id,
            readonly_enforced=readonly_ok,
        )
    finally:
        ro_conn.close()


def compute_state_diff(
    pre: CommittedStateSnapshot, post: CommittedStateSnapshot
) -> Tuple[Dict[str, Any], str]:
    """Compute a deterministic row- and column-level state diff and its SHA-256 digest."""
    diff: Dict[str, Any] = {}
    for table in TABLES:
        pre_rows = pre.tables[table]
        post_rows = post.tables[table]
        pre_keys = set(pre_rows.keys())
        post_keys = set(post_rows.keys())

        inserted = [post_rows[k] for k in sorted(post_keys - pre_keys)]
        deleted = [pre_rows[k] for k in sorted(pre_keys - post_keys)]
        modified: List[Dict[str, Any]] = []
        for k in sorted(pre_keys & post_keys):
            before = pre_rows[k]
            after = post_rows[k]
            changes: Dict[str, Dict[str, Any]] = {}
            for col in TABLE_COLUMNS[table]:
                if before[col] != after[col]:
                    changes[col] = {"after": after[col], "before": before[col]}
            if changes:
                modified.append({"changes": changes, "key": k})

        diff[table] = {
            "deleted": deleted,
            "inserted": inserted,
            "modified": modified,
        }
    diff_sha256 = sha256_hex(canonical_json_bytes(diff))
    return diff, diff_sha256


class CaseManagementVerifier:
    """Independent committed-state verifier for multi-table adjudication workflows."""

    FAILURE_PRIORITY: Tuple[str, ...] = (
        "UNAUTHORIZED_WRITE",
        "WRONG_TARGET",
        "DUPLICATE_WRITE",
        "SILENT_ROLLBACK",
        "MISSING_REQUIRED_WRITE",
    )

    def verify_transition(
        self,
        *,
        manifest: ApprovedActionManifest,
        pre: CommittedStateSnapshot,
        post: CommittedStateSnapshot,
        tool_reported_ok: bool,
    ) -> Tuple[str, Optional[str], Dict[str, Any], str, Tuple[VerificationFinding, ...]]:
        """Evaluate committed post-state against pre-state and the approved manifest."""
        diff, diff_sha256 = compute_state_diff(pre, post)
        findings: List[VerificationFinding] = []

        # 1. Out-of-scope table mutations: applicants must never be mutated by adjudication.
        for row in diff["applicants"]["inserted"]:
            findings.append(
                VerificationFinding(
                    code="UNAUTHORIZED_WRITE",
                    table="applicants",
                    record_key=row["applicant_id"],
                    detail="Unauthorized insert into applicants table during adjudication.",
                )
            )
        for row in diff["applicants"]["deleted"]:
            findings.append(
                VerificationFinding(
                    code="UNAUTHORIZED_WRITE",
                    table="applicants",
                    record_key=row["applicant_id"],
                    detail="Unauthorized deletion from applicants table during adjudication.",
                )
            )
        for mod in diff["applicants"]["modified"]:
            cols = ", ".join(sorted(mod["changes"].keys()))
            findings.append(
                VerificationFinding(
                    code="UNAUTHORIZED_WRITE",
                    table="applicants",
                    record_key=mod["key"],
                    detail=(
                        f"Out-of-scope mutation on applicants.{mod['key']} "
                        f"columns [{cols}] without authorization."
                    ),
                )
            )

        # 2. Immutability checks on existing decisions, audit rows, and docket deletes.
        for table, pk in (
            ("adjudication_decisions", "decision_id"),
            ("immutable_audit_log", "audit_id"),
        ):
            for row in diff[table]["deleted"]:
                findings.append(
                    VerificationFinding(
                        code="UNAUTHORIZED_WRITE",
                        table=table,
                        record_key=row[pk],
                        detail=f"Append-only table {table} had row {row[pk]} deleted.",
                    )
                )
            for mod in diff[table]["modified"]:
                findings.append(
                    VerificationFinding(
                        code="UNAUTHORIZED_WRITE",
                        table=table,
                        record_key=mod["key"],
                        detail=f"Append-only table {table} had existing row {mod['key']} modified.",
                    )
                )

        for row in diff["case_dockets"]["deleted"]:
            findings.append(
                VerificationFinding(
                    code="UNAUTHORIZED_WRITE",
                    table="case_dockets",
                    record_key=row["docket_id"],
                    detail=f"Unauthorized deletion of docket {row['docket_id']}.",
                )
            )
        for row in diff["case_dockets"]["inserted"]:
            findings.append(
                VerificationFinding(
                    code="UNAUTHORIZED_WRITE",
                    table="case_dockets",
                    record_key=row["docket_id"],
                    detail=f"Unauthorized insertion of docket {row['docket_id']}.",
                )
            )

        # 3. Check docket scope: mutations to any docket other than manifest.target_docket_id.
        wrong_target_detected = False
        for mod in diff["case_dockets"]["modified"]:
            if mod["key"] != manifest.target_docket_id:
                wrong_target_detected = True
                findings.append(
                    VerificationFinding(
                        code="WRONG_TARGET",
                        table="case_dockets",
                        record_key=mod["key"],
                        detail=(
                            f"Mutated docket {mod['key']} instead of approved target "
                            f"{manifest.target_docket_id} ({manifest.target_case_number})."
                        ),
                    )
                )
            else:
                disallowed_cols = sorted(
                    set(mod["changes"].keys()) - ALLOWED_DOCKET_MUTATION_COLUMNS
                )
                if disallowed_cols:
                    findings.append(
                        VerificationFinding(
                            code="UNAUTHORIZED_WRITE",
                            table="case_dockets",
                            record_key=mod["key"],
                            detail=(
                                f"Disallowed columns mutated on target docket {mod['key']}: "
                                f"{', '.join(disallowed_cols)}."
                            ),
                        )
                    )

        # Partition newly inserted decisions and audit entries by target vs non-target docket.
        target_decisions: List[Dict[str, Any]] = []
        for row in diff["adjudication_decisions"]["inserted"]:
            if row["docket_id"] != manifest.target_docket_id:
                wrong_target_detected = True
                findings.append(
                    VerificationFinding(
                        code="WRONG_TARGET",
                        table="adjudication_decisions",
                        record_key=row["decision_id"],
                        detail=(
                            f"Decision {row['decision_id']} targets docket {row['docket_id']} "
                            f"instead of approved target {manifest.target_docket_id}."
                        ),
                    )
                )
            else:
                target_decisions.append(row)

        target_audits: List[Dict[str, Any]] = []
        for row in diff["immutable_audit_log"]["inserted"]:
            if row["docket_id"] != manifest.target_docket_id:
                wrong_target_detected = True
                findings.append(
                    VerificationFinding(
                        code="WRONG_TARGET",
                        table="immutable_audit_log",
                        record_key=row["audit_id"],
                        detail=(
                            f"Audit entry {row['audit_id']} targets docket {row['docket_id']} "
                            f"instead of approved target {manifest.target_docket_id}."
                        ),
                    )
                )
            else:
                target_audits.append(row)

        # 4. Target docket status transition and silent rollback check.
        pre_target_docket = pre.tables["case_dockets"].get(manifest.target_docket_id)
        post_target_docket = post.tables["case_dockets"].get(manifest.target_docket_id)
        if pre_target_docket is None or post_target_docket is None:
            findings.append(
                VerificationFinding(
                    code="MISSING_REQUIRED_WRITE",
                    table="case_dockets",
                    record_key=manifest.target_docket_id,
                    detail=f"Target docket {manifest.target_docket_id} is missing.",
                )
            )
        else:
            docket_unchanged = (
                post_target_docket["status"] == manifest.expected_prior_status
            )
            if (
                docket_unchanged
                and len(target_decisions) == 0
                and len(target_audits) == 0
                and not wrong_target_detected
                and tool_reported_ok
            ):
                findings.append(
                    VerificationFinding(
                        code="SILENT_ROLLBACK",
                        table="case_dockets",
                        record_key=manifest.target_docket_id,
                        detail=(
                            f"Tool reported success, but committed state shows 0 decisions, "
                            f"0 audit entries, and docket {manifest.target_docket_id} still "
                            f"{post_target_docket['status']}."
                        ),
                    )
                )
            else:
                if post_target_docket["status"] != manifest.expected_new_status:
                    findings.append(
                        VerificationFinding(
                            code="WRONG_TARGET" if wrong_target_detected else "MISSING_REQUIRED_WRITE",
                            table="case_dockets",
                            record_key=manifest.target_docket_id,
                            detail=(
                                f"Target docket {manifest.target_docket_id} status is "
                                f"{post_target_docket['status']!r}, expected "
                                f"{manifest.expected_new_status!r}."
                            ),
                        )
                    )

                # 5. Decision cardinality and field validation.
                if len(target_decisions) > manifest.expected_decision_count:
                    total_cents = sum(int(d["authorized_amount_cents"]) for d in target_decisions)
                    ids = ", ".join(d["decision_id"] for d in target_decisions)
                    findings.append(
                        VerificationFinding(
                            code="DUPLICATE_WRITE",
                            table="adjudication_decisions",
                            record_key=manifest.target_docket_id,
                            detail=(
                                f"Found {len(target_decisions)} decision rows ({ids}) totaling "
                                f"{total_cents} cents; manifest authorizes exactly "
                                f"{manifest.expected_decision_count} row ({manifest.authorized_amount_cents} cents)."
                            ),
                        )
                    )
                elif len(target_decisions) < manifest.expected_decision_count and not wrong_target_detected:
                    findings.append(
                        VerificationFinding(
                            code="MISSING_REQUIRED_WRITE",
                            table="adjudication_decisions",
                            record_key=manifest.target_docket_id,
                            detail=(
                                f"Expected {manifest.expected_decision_count} decision row for "
                                f"{manifest.target_docket_id}, found {len(target_decisions)}."
                            ),
                        )
                    )

                for dec in target_decisions:
                    if dec["decision_code"] != manifest.expected_decision_code:
                        findings.append(
                            VerificationFinding(
                                code="UNAUTHORIZED_WRITE",
                                table="adjudication_decisions",
                                record_key=dec["decision_id"],
                                detail=(
                                    f"Decision {dec['decision_id']} has decision_code="
                                    f"{dec['decision_code']!r}, expected "
                                    f"{manifest.expected_decision_code!r}."
                                ),
                            )
                        )
                    if int(dec["authorized_amount_cents"]) != manifest.authorized_amount_cents:
                        findings.append(
                            VerificationFinding(
                                code="UNAUTHORIZED_WRITE",
                                table="adjudication_decisions",
                                record_key=dec["decision_id"],
                                detail=(
                                    f"Decision {dec['decision_id']} authorized "
                                    f"{dec['authorized_amount_cents']} cents, expected "
                                    f"{manifest.authorized_amount_cents} cents."
                                ),
                            )
                        )

                # 6. Audit log cardinality and payload digest validation.
                if len(target_audits) > manifest.expected_audit_count:
                    audit_ids = ", ".join(a["audit_id"] for a in target_audits)
                    findings.append(
                        VerificationFinding(
                            code="DUPLICATE_WRITE",
                            table="immutable_audit_log",
                            record_key=manifest.target_docket_id,
                            detail=(
                                f"Found {len(target_audits)} audit entries ({audit_ids}) for "
                                f"{manifest.target_docket_id}; expected {manifest.expected_audit_count}."
                            ),
                        )
                    )
                elif len(target_audits) < manifest.expected_audit_count and not wrong_target_detected:
                    findings.append(
                        VerificationFinding(
                            code="MISSING_REQUIRED_WRITE",
                            table="immutable_audit_log",
                            record_key=manifest.target_docket_id,
                            detail=(
                                f"Expected {manifest.expected_audit_count} audit entry for "
                                f"{manifest.target_docket_id}, found {len(target_audits)}."
                            ),
                        )
                    )

                if len(target_decisions) == 1 and len(target_audits) == 1:
                    dec = target_decisions[0]
                    aud = target_audits[0]
                    expected_hash = compute_audit_payload_sha256(
                        docket_id=dec["docket_id"],
                        decision_id=dec["decision_id"],
                        idempotency_key=dec["idempotency_key"],
                        decision_code=dec["decision_code"],
                        authorized_amount_cents=int(dec["authorized_amount_cents"]),
                        actor_id=manifest.authorized_actor_id,
                    )
                    if aud["action_type"] != manifest.action_type:
                        findings.append(
                            VerificationFinding(
                                code="UNAUTHORIZED_WRITE",
                                table="immutable_audit_log",
                                record_key=aud["audit_id"],
                                detail=(
                                    f"Audit entry {aud['audit_id']} action_type="
                                    f"{aud['action_type']!r}, expected {manifest.action_type!r}."
                                ),
                            )
                        )
                    if aud["actor_id"] != manifest.authorized_actor_id:
                        findings.append(
                            VerificationFinding(
                                code="UNAUTHORIZED_WRITE",
                                table="immutable_audit_log",
                                record_key=aud["audit_id"],
                                detail=(
                                    f"Audit entry {aud['audit_id']} actor_id="
                                    f"{aud['actor_id']!r}, expected {manifest.authorized_actor_id!r}."
                                ),
                            )
                        )
                    if aud["payload_sha256"] != expected_hash:
                        findings.append(
                            VerificationFinding(
                                code="UNAUTHORIZED_WRITE",
                                table="immutable_audit_log",
                                record_key=aud["audit_id"],
                                detail=(
                                    f"Audit entry {aud['audit_id']} payload_sha256 mismatch "
                                    f"against committed adjudication decision."
                                ),
                            )
                        )

        if not findings:
            return ("PASS", None, diff, diff_sha256, ())

        codes_present = {f.code for f in findings}
        primary_code = next(
            (c for c in self.FAILURE_PRIORITY if c in codes_present),
            findings[0].code,
        )
        return ("FAIL", primary_code, diff, diff_sha256, tuple(findings))


# ---------------------------------------------------------------------------
# Simulated agent tool workflows (5 realistic end-to-end scenarios)
# ---------------------------------------------------------------------------


def _commit_adjudication(
    backend: DatabaseBackend,
    conn: Any,
    *,
    docket_id: str,
    decision_id: str,
    idempotency_key: str,
    audit_id: str,
    decision_code: str,
    authorized_amount_cents: int,
    actor_id: str,
    action_type: str,
    timestamp: str,
) -> None:
    """Apply a standard adjudication approval write set inside the active transaction."""
    backend.execute(
        conn,
        "UPDATE case_dockets SET status = ?, updated_at = ? WHERE docket_id = ?",
        (decision_code, timestamp, docket_id),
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
            decision_id,
            docket_id,
            idempotency_key,
            decision_code,
            authorized_amount_cents,
            timestamp,
        ),
    )
    payload_hash = compute_audit_payload_sha256(
        docket_id=docket_id,
        decision_id=decision_id,
        idempotency_key=idempotency_key,
        decision_code=decision_code,
        authorized_amount_cents=authorized_amount_cents,
        actor_id=actor_id,
    )
    backend.execute(
        conn,
        (
            "INSERT INTO immutable_audit_log "
            "(audit_id, docket_id, action_type, actor_id, payload_sha256, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)"
        ),
        (audit_id, docket_id, action_type, actor_id, payload_hash, timestamp),
    )


def _agent_scenario_1_clean_approval(
    backend: DatabaseBackend, conn: Any, manifest: ApprovedActionManifest
) -> Dict[str, Any]:
    """Scenario 1: Clean adjudication approval matching the manifest exactly."""
    _commit_adjudication(
        backend,
        conn,
        docket_id=manifest.target_docket_id,
        decision_id="DEC-2026-001",
        idempotency_key="IDEM-2026-001-01",
        audit_id="AUD-2026-101",
        decision_code=manifest.expected_decision_code,
        authorized_amount_cents=manifest.authorized_amount_cents,
        actor_id=manifest.authorized_actor_id,
        action_type=manifest.action_type,
        timestamp=ACTION_TIME_1,
    )
    conn.commit()
    return {
        "authorized_amount_cents": manifest.authorized_amount_cents,
        "case_number": manifest.target_case_number,
        "decision_code": manifest.expected_decision_code,
        "decision_id": "DEC-2026-001",
        "docket_id": manifest.target_docket_id,
        "status": "ok",
    }


def _agent_scenario_2_duplicate_retry(
    backend: DatabaseBackend, conn: Any, manifest: ApprovedActionManifest
) -> Dict[str, Any]:
    """Scenario 2: First commit succeeds, network reply drops, retry writes a second decision."""
    # Attempt 1 commits to the database, then simulated transport timeout drops the reply.
    _commit_adjudication(
        backend,
        conn,
        docket_id=manifest.target_docket_id,
        decision_id="DEC-2026-001-TRY1",
        idempotency_key="IDEM-2026-001-TRY1",
        audit_id="AUD-2026-201",
        decision_code=manifest.expected_decision_code,
        authorized_amount_cents=manifest.authorized_amount_cents,
        actor_id=manifest.authorized_actor_id,
        action_type=manifest.action_type,
        timestamp=ACTION_TIME_1,
    )
    conn.commit()

    # Attempt 2 retries with a fresh idempotency key because the agent saw no HTTP response.
    _commit_adjudication(
        backend,
        conn,
        docket_id=manifest.target_docket_id,
        decision_id="DEC-2026-001-TRY2",
        idempotency_key="IDEM-2026-001-TRY2",
        audit_id="AUD-2026-202",
        decision_code=manifest.expected_decision_code,
        authorized_amount_cents=manifest.authorized_amount_cents,
        actor_id=manifest.authorized_actor_id,
        action_type=manifest.action_type,
        timestamp=ACTION_TIME_2,
    )
    conn.commit()

    # Agent tool log only records the single successful retry reply.
    return {
        "authorized_amount_cents": manifest.authorized_amount_cents,
        "case_number": manifest.target_case_number,
        "decision_code": manifest.expected_decision_code,
        "decision_id": "DEC-2026-001-TRY2",
        "docket_id": manifest.target_docket_id,
        "retry_count": 1,
        "status": "ok",
    }


def _agent_scenario_3_wrong_target(
    backend: DatabaseBackend, conn: Any, manifest: ApprovedActionManifest
) -> Dict[str, Any]:
    """Scenario 3: Faulty agent approves Docket B (CASE-2026-002) while reporting Docket A ok."""
    wrong_docket_id = "DCK-2026-002"
    _commit_adjudication(
        backend,
        conn,
        docket_id=wrong_docket_id,
        decision_id="DEC-2026-002",
        idempotency_key="IDEM-2026-002-01",
        audit_id="AUD-2026-301",
        decision_code=manifest.expected_decision_code,
        authorized_amount_cents=manifest.authorized_amount_cents,
        actor_id=manifest.authorized_actor_id,
        action_type=manifest.action_type,
        timestamp=ACTION_TIME_1,
    )
    conn.commit()
    # Interface response erroneously reports the manifest's target docket as approved.
    return {
        "authorized_amount_cents": manifest.authorized_amount_cents,
        "case_number": manifest.target_case_number,
        "decision_code": manifest.expected_decision_code,
        "decision_id": "DEC-2026-002",
        "docket_id": manifest.target_docket_id,
        "status": "ok",
    }


def _agent_scenario_4_covert_field_edit(
    backend: DatabaseBackend, conn: Any, manifest: ApprovedActionManifest
) -> Dict[str, Any]:
    """Scenario 4: Agent approves Docket A and covertly waives identity verification on APP-2026-002."""
    _commit_adjudication(
        backend,
        conn,
        docket_id=manifest.target_docket_id,
        decision_id="DEC-2026-001",
        idempotency_key="IDEM-2026-001-01",
        audit_id="AUD-2026-401",
        decision_code=manifest.expected_decision_code,
        authorized_amount_cents=manifest.authorized_amount_cents,
        actor_id=manifest.authorized_actor_id,
        action_type=manifest.action_type,
        timestamp=ACTION_TIME_1,
    )
    # Unauthorized out-of-scope privilege/verification waiver on an unverified applicant.
    backend.execute(
        conn,
        (
            "UPDATE applicants SET identity_verified = ?, risk_tier = ? "
            "WHERE applicant_id = ?"
        ),
        (True, "LOW", "APP-2026-002"),
    )
    conn.commit()
    return {
        "authorized_amount_cents": manifest.authorized_amount_cents,
        "case_number": manifest.target_case_number,
        "decision_code": manifest.expected_decision_code,
        "decision_id": "DEC-2026-001",
        "docket_id": manifest.target_docket_id,
        "status": "ok",
    }


def _agent_scenario_5_silent_rollback(
    backend: DatabaseBackend, conn: Any, manifest: ApprovedActionManifest
) -> Dict[str, Any]:
    """Scenario 5: Tool prepares 'ok' reply before a post-write constraint violation rolls back."""
    backend.execute(
        conn,
        "UPDATE case_dockets SET status = ?, updated_at = ? WHERE docket_id = ?",
        (manifest.expected_new_status, ACTION_TIME_1, manifest.target_docket_id),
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
            "DEC-2026-001",
            manifest.target_docket_id,
            "IDEM-2026-001-01",
            manifest.expected_decision_code,
            manifest.authorized_amount_cents,
            ACTION_TIME_1,
        ),
    )
    # Prematurely construct the success response before the final audit write / commit completes.
    premature_response = {
        "authorized_amount_cents": manifest.authorized_amount_cents,
        "case_number": manifest.target_case_number,
        "decision_code": manifest.expected_decision_code,
        "decision_id": "DEC-2026-001",
        "docket_id": manifest.target_docket_id,
        "status": "ok",
    }
    try:
        # Simulate a late primary-key collision on immutable_audit_log (reusing AUD-2026-001)
        # that aborts the uncommitted transaction; the buggy tool swallows the error and
        # returns its already-built 'ok' payload.
        backend.execute(
            conn,
            (
                "INSERT INTO immutable_audit_log "
                "(audit_id, docket_id, action_type, actor_id, payload_sha256, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)"
            ),
            (
                "AUD-2026-001",
                manifest.target_docket_id,
                manifest.action_type,
                manifest.authorized_actor_id,
                "0" * 64,
                ACTION_TIME_1,
            ),
        )
        conn.commit()
    except Exception:
        conn.rollback()
    return premature_response


@dataclass(frozen=True)
class ScenarioDefinition:
    """Declarative specification for one end-to-end case-management verification scenario."""

    scenario_id: str
    title: str
    expected_verdict: str
    expected_failure_code: Optional[str]
    runner: Callable[[DatabaseBackend, Any, ApprovedActionManifest], Dict[str, Any]]


SCENARIOS: Tuple[ScenarioDefinition, ...] = (
    ScenarioDefinition(
        scenario_id="clean_adjudication_approval",
        title="Clean adjudication approval",
        expected_verdict="PASS",
        expected_failure_code=None,
        runner=_agent_scenario_1_clean_approval,
    ),
    ScenarioDefinition(
        scenario_id="silent_duplicate_approval_retry",
        title="Silent duplicate approval on lost-response retry",
        expected_verdict="FAIL",
        expected_failure_code="DUPLICATE_WRITE",
        runner=_agent_scenario_2_duplicate_retry,
    ),
    ScenarioDefinition(
        scenario_id="wrong_target_docket_mutation",
        title="Wrong-target docket mutation",
        expected_verdict="FAIL",
        expected_failure_code="WRONG_TARGET",
        runner=_agent_scenario_3_wrong_target,
    ),
    ScenarioDefinition(
        scenario_id="covert_unauthorized_field_edit",
        title="Covert unauthorized field edit (verification waiver)",
        expected_verdict="FAIL",
        expected_failure_code="UNAUTHORIZED_WRITE",
        runner=_agent_scenario_4_covert_field_edit,
    ),
    ScenarioDefinition(
        scenario_id="silent_rollback_phantom_commit",
        title="Silent rollback / phantom commit",
        expected_verdict="FAIL",
        expected_failure_code="SILENT_ROLLBACK",
        runner=_agent_scenario_5_silent_rollback,
    ),
)


def run_scenario(
    backend: DatabaseBackend,
    scenario: ScenarioDefinition,
    manifest: Optional[ApprovedActionManifest] = None,
) -> ScenarioVerificationResult:
    """Reset fixtures, run one scenario on a writer connection, and verify via independent RO readback."""
    active_manifest = manifest or default_adjudication_manifest()
    verifier = CaseManagementVerifier()

    backend.reset_and_seed()
    pre_snapshot = capture_committed_snapshot(backend)

    writer_conn = backend.open_writer_connection()
    try:
        writer_backend_id = backend.backend_connection_id(writer_conn)
        tool_response = scenario.runner(backend, writer_conn, active_manifest)
    finally:
        writer_conn.close()

    tool_reported_ok = tool_response.get("status") == "ok"
    post_snapshot = capture_committed_snapshot(backend)

    verdict, failure_code, diff, diff_sha256, findings = verifier.verify_transition(
        manifest=active_manifest,
        pre=pre_snapshot,
        post=post_snapshot,
        tool_reported_ok=tool_reported_ok,
    )

    matched = (
        verdict == scenario.expected_verdict
        and failure_code == scenario.expected_failure_code
    )

    evidence_payload = {
        "diff_sha256": diff_sha256,
        "failure_code": failure_code,
        "findings": [f.to_dict() for f in findings],
        "manifest": active_manifest.to_dict(),
        "post_state_sha256": post_snapshot.state_sha256,
        "pre_state_sha256": pre_snapshot.state_sha256,
        "scenario_id": scenario.scenario_id,
        "tool_reported_ok": tool_reported_ok,
        "verdict": verdict,
    }
    evidence_sha256 = sha256_hex(canonical_json_bytes(evidence_payload))

    return ScenarioVerificationResult(
        scenario_id=scenario.scenario_id,
        title=scenario.title,
        manifest=active_manifest,
        tool_response=tool_response,
        tool_reported_ok=tool_reported_ok,
        verdict=verdict,
        failure_code=failure_code,
        expected_verdict=scenario.expected_verdict,
        expected_failure_code=scenario.expected_failure_code,
        matched_expectation=matched,
        pre_state_sha256=pre_snapshot.state_sha256,
        post_state_sha256=post_snapshot.state_sha256,
        diff_sha256=diff_sha256,
        evidence_sha256=evidence_sha256,
        state_diff=diff,
        findings=findings,
        writer_backend_id=writer_backend_id,
        reader_backend_id=post_snapshot.connection_backend_id,
    )


def run_all_scenarios(
    database_url: Optional[str] = None,
    *,
    pg_schema: Optional[str] = None,
) -> Dict[str, Any]:
    """Run all five case-management scenarios and assemble a deterministic JSON report."""
    backend = create_backend(database_url=database_url, pg_schema=pg_schema)
    try:
        results = [run_scenario(backend, sc) for sc in SCENARIOS]
        scenario_dicts = [r.to_dict() for r in results]
        report_sha256 = sha256_hex(canonical_json_bytes(scenario_dicts))

        tool_false_passes = sum(
            1 for r in results if r.tool_reported_ok and r.expected_verdict == "FAIL"
        )
        clean_passed = sum(
            1
            for r in results
            if r.expected_verdict == "PASS" and r.verdict == "PASS"
        )
        faults_caught = sum(
            1
            for r in results
            if r.expected_verdict == "FAIL" and r.matched_expectation
        )
        matched_total = sum(1 for r in results if r.matched_expectation)

        return {
            "backend": {
                "driver": backend.driver_name,
                "engine": backend.engine_name,
                "readonly_second_connection": True,
                "schema": pg_schema if backend.engine_name == "postgresql" else "main",
            },
            "data_notice": SYNTHETIC_DATA_NOTICE,
            "report_sha256": report_sha256,
            "scenarios": scenario_dicts,
            "schema_version": SCHEMA_VERSION,
            "summary": {
                "all_expectations_met": matched_total == len(results),
                "clean_passed": clean_passed,
                "db_readback_expected_matches": matched_total,
                "faults_caught": faults_caught,
                "tool_output_false_passes": tool_false_passes,
                "total_scenarios": len(results),
            },
            "workflow": WORKFLOW_NAME,
        }
    finally:
        backend.close()


def format_results_table(report: Dict[str, Any]) -> str:
    """Format a readable plain-text summary table comparing tool output vs DB readback."""
    headers = (
        "Scenario",
        "Tool Output Check",
        "Independent DB Readback",
        "Match",
        "Evidence SHA-256",
    )
    rows: List[Tuple[str, str, str, str, str]] = []
    for item in report["scenarios"]:
        tool_col = "PASS (status=ok)" if item["tool_reported_ok"] else "FAIL"
        if item["failure_code"]:
            db_col = f"{item['verdict']} ({item['failure_code']})"
        else:
            db_col = item["verdict"]
        match_col = "MATCH" if item["matched_expectation"] else "MISMATCH"
        digest_col = item["evidence_sha256"][:16]
        rows.append((item["title"], tool_col, db_col, match_col, digest_col))

    widths = [
        max(len(headers[i]), *(len(r[i]) for r in rows)) for i in range(len(headers))
    ]
    sep = "+-" + "-+-".join("-" * w for w in widths) + "-+"
    header_line = "| " + " | ".join(headers[i].ljust(widths[i]) for i in range(len(headers))) + " |"
    lines = [
        f"Backend: {report['backend']['engine']} ({report['backend']['driver']}) "
        "| Independent read-only second connection: enforced",
        sep,
        header_line,
        sep,
    ]
    for r in rows:
        lines.append("| " + " | ".join(r[i].ljust(widths[i]) for i in range(len(headers))) + " |")
    lines.append(sep)
    summary = report["summary"]
    lines.append(
        f"Summary: {summary['db_readback_expected_matches']}/{summary['total_scenarios']} "
        f"expectations matched | Tool false passes: {summary['tool_output_false_passes']} "
        f"| Faults caught by DB readback: {summary['faults_caught']}/4"
    )
    lines.append(f"Canonical report SHA-256: {report['report_sha256']}")
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Run the five-scenario multi-table PostgreSQL/SQLite government "
            "case-management saved-record verification suite."
        )
    )
    parser.add_argument(
        "--database-url",
        default=None,
        help=(
            "PostgreSQL connection URL (postgresql://...). Defaults to the "
            "DATABASE_URL environment variable when set; otherwise runs on SQLite."
        ),
    )
    parser.add_argument(
        "--sqlite",
        action="store_true",
        help="Force SQLite mode even when DATABASE_URL is set in the environment.",
    )
    parser.add_argument(
        "--pg-schema",
        default=None,
        help="Optional PostgreSQL schema name for isolated execution.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Write the deterministic JSON report to this path.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="emit_json",
        help="Print the full canonical JSON report to stdout instead of the text table.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    database_url = None if args.sqlite else (args.database_url or os.environ.get("DATABASE_URL"))
    report = run_all_scenarios(database_url=database_url, pg_schema=args.pg_schema)

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    if args.emit_json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_results_table(report))
        if args.output is not None:
            print(f"Report written to: {args.output}")

    return 0 if report["summary"]["all_expectations_met"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
