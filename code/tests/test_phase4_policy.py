"""Phase 4 tests: Deletion policy engine."""

from __future__ import annotations

import sys
from pathlib import Path

CODE_DIR = Path(__file__).resolve().parent.parent
if str(CODE_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_DIR))

from data_loader import load_all_datasets, parse_iso_timestamp
from policy_engine import PolicyEngine


def test_policy_engine_rules() -> None:
    bundle = load_all_datasets()
    engine = PolicyEngine(bundle.deletion_rules)
    audit_at = parse_iso_timestamp("2026-09-15T12:00:00Z")
    assert audit_at is not None

    # USER_PROFILE present -> non-compliant, DELETE
    req, ok = engine.evaluate_resource("USER_PROFILE", "PRESENT", True, audit_at)
    assert not ok
    assert req.finding_operation == "REPORT_REMAINING_RECORD"
    assert req.remediation_operation == "DELETE_RECORD"
    assert req.verification_operation == "VERIFY_RECORD_ABSENT"

    # ACCOUNT_TOMBSTONE with exposed PII -> non-compliant, REDACT
    req, ok = engine.evaluate_resource("ACCOUNT_TOMBSTONE", "PRESENT", True, audit_at)
    assert not ok
    assert req.remediation_operation == "REDACT_RECORD"
    assert req.verification_operation == "VERIFY_RECORD_REDACTED"

    # ACCOUNT_TOMBSTONE redacted -> compliant
    req, ok = engine.evaluate_resource("ACCOUNT_TOMBSTONE", "REDACTED", False, audit_at)
    assert ok

    # SECURITY_AUDIT_LOG within retention -> compliant, VERIFY_RECORD_PRESENT
    req, ok = engine.evaluate_resource(
        "SECURITY_AUDIT_LOG", "PRESENT", False, audit_at, retention_until="2031-12-31T23:59:59Z"
    )
    assert ok
    assert req.verification_operation == "VERIFY_RECORD_PRESENT"

    # BACKUP_ARCHIVE active -> non-compliant, BLOCK_RESTORE
    req, ok = engine.evaluate_resource("BACKUP_ARCHIVE", "ACTIVE", False, audit_at)
    assert not ok
    assert req.finding_operation == "REPORT_RESTORE_RISK"
    assert req.remediation_operation == "BLOCK_RESTORE"
    assert req.verification_operation == "VERIFY_RESTORE_BLOCKED"

    # DATA_FLOW active -> non-compliant, DISABLE_DATA_FLOW
    req, ok = engine.evaluate_resource("DATA_FLOW", "ACTIVE", False, audit_at)
    assert not ok
    assert req.finding_operation == "REPORT_ACTIVE_DATA_FLOW"
    assert req.remediation_operation == "DISABLE_DATA_FLOW"
    assert req.verification_operation == "VERIFY_DATA_FLOW_DISABLED"
