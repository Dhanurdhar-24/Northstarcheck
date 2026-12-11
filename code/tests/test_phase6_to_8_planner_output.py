"""Phase 6-8 tests: Remediation planning, step ordering, and output CSV validation."""

from __future__ import annotations

import sys
from pathlib import Path

CODE_DIR = Path(__file__).resolve().parent.parent
if str(CODE_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_DIR))

from data_loader import load_all_datasets, parse_iso_timestamp
from output_generator import serialize_steps, validate_predictions
from policy_engine import PolicyEngine
from remediation_planner import EvaluatedResource, build_steps_for_case


def test_remediation_ordering_and_validation() -> None:
    bundle = load_all_datasets()
    engine = PolicyEngine(bundle.deletion_rules)
    audit_at = parse_iso_timestamp("2026-10-01T12:00:00Z")
    assert audit_at is not None

    req_flow, ok_flow = engine.evaluate_resource("DATA_FLOW", "ACTIVE", False, audit_at)
    req_srch, ok_srch = engine.evaluate_resource("SEARCH_INDEX_ENTRY", "PRESENT", True, audit_at)
    req_supp, ok_supp = engine.evaluate_resource("SUPPORT_MESSAGE", "PRESENT", True, audit_at)
    req_sec, ok_sec = engine.evaluate_resource(
        "SECURITY_AUDIT_LOG", "PRESENT", False, audit_at, retention_until="2033-12-31T23:59:59Z"
    )

    evaluated = [
        EvaluatedResource("search_service", "search_052", "SEARCH_INDEX_ENTRY", "PRESENT", True, "evidence_03", req_srch, ok_srch),
        EvaluatedResource("support_platform", "support_864", "SUPPORT_MESSAGE", "PRESENT", True, "evidence_03", req_supp, ok_supp),
        EvaluatedResource("integration_service", "data_flow_9522", "DATA_FLOW", "ACTIVE", False, "evidence_03", req_flow, ok_flow),
        EvaluatedResource("security_service", "audit_record_9394", "SECURITY_AUDIT_LOG", "PRESENT", False, "evidence_03", req_sec, ok_sec),
    ]
    steps = build_steps_for_case("INCOMPLETE", evaluated)
    assert [s["phase"] for s in steps] == [
        "FINDING", "FINDING", "FINDING",
        "REMEDIATION", "REMEDIATION", "REMEDIATION",
        "VERIFICATION", "VERIFICATION", "VERIFICATION", "VERIFICATION",
    ]
    # Flow must be disabled before record deletion/redaction
    remed_ops = [s["operation"] for s in steps if s["phase"] == "REMEDIATION"]
    assert remed_ops == ["DISABLE_DATA_FLOW", "DELETE_RECORD", "REDACT_RECORD"]
    # Step numbers must be consecutive 1..N
    assert [s["step_no"] for s in steps] == list(range(1, len(steps) + 1))

    errors = validate_predictions(
        [{"case_id": "case_test", "deletion_status": "INCOMPLETE", "steps_json": serialize_steps(steps)}]
    )
    assert errors == []


def test_not_applicable_validation() -> None:
    steps = build_steps_for_case("NOT_APPLICABLE", [])
    assert steps == []
    errors = validate_predictions(
        [{"case_id": "case_na", "deletion_status": "NOT_APPLICABLE", "steps_json": "[]"}]
    )
    assert errors == []
