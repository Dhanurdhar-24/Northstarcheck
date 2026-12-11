"""Custom evaluation test cases verifying edge-case contract rules."""

from __future__ import annotations

import json
import sys
from pathlib import Path

CODE_DIR = Path(__file__).resolve().parent.parent
if str(CODE_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_DIR))

from data_loader import load_all_datasets, parse_iso_timestamp
from deletion_analyzer import DeletionAnalyzer
from evidence_interpreter import EvidenceInterpreter
from evidence_retriever import EvidenceObservation, EvidenceRetriever
from identity_resolver import IdentityResolver
from policy_engine import PolicyEngine


def _build_custom_analyzer(extra_obs: list[EvidenceObservation] | None = None) -> DeletionAnalyzer:
    bundle = load_all_datasets()
    resolver = IdentityResolver(bundle.user_identities, bundle.user_audit_log)
    interp = EvidenceInterpreter(use_llm=False)
    store = EvidenceRetriever(bundle).build_store(extra_observations=extra_obs)
    engine = PolicyEngine(bundle.deletion_rules)
    return DeletionAnalyzer(bundle, resolver, store, engine, interp)


def test_custom_case_1_multilingual_non_deletion_is_not_applicable() -> None:
    """Custom Case 1: A marketing-only / access request must be NOT_APPLICABLE with [] even if reported COMPLETE."""
    analyzer = _build_custom_analyzer()
    res = analyzer.analyze_case(
        {
            "case_id": "custom_01",
            "email": "amina.elmasri@gmail.com",
            "requested_at": "2026-08-18T09:14:00Z",
            "reported_status": "COMPLETE",
            "reported_at": "2026-08-20T16:42:00Z",
            "audit_at": "2026-09-03T11:30:00Z",
            "request_text": "Please stop the promotional emails. I still need the account and my order history, so I am not asking for deletion.",
        }
    )
    assert res.deletion_status == "NOT_APPLICABLE"
    assert res.steps == []


def test_custom_case_2_post_audit_at_evidence_must_be_ignored() -> None:
    """Custom Case 2: Evidence captured after audit_at must not alter the point-in-time decision."""
    t_before = parse_iso_timestamp("2026-09-01T10:00:00Z")
    t_after = parse_iso_timestamp("2026-09-10T10:00:00Z")
    assert t_before is not None and t_after is not None

    obs_before = EvidenceObservation(
        evidence_id="ev_custom_before",
        evidence_captured_at=t_before,
        observed_at=t_before,
        source_kind="json",
        system_id="search_service",
        resource_id="search_999999",
        data_category="SEARCH_INDEX_ENTRY",
        observed_state="PRESENT",
        pii_exposed=True,
        subject_keys={"user_01", "amina.elmasri@gmail.com"},
    )
    obs_after = EvidenceObservation(
        evidence_id="ev_custom_after",
        evidence_captured_at=t_after,
        observed_at=t_after,
        source_kind="json",
        system_id="search_service",
        resource_id="search_999999",
        data_category="SEARCH_INDEX_ENTRY",
        observed_state="ABSENT",
        pii_exposed=False,
        subject_keys={"user_01", "amina.elmasri@gmail.com"},
    )
    analyzer = _build_custom_analyzer([obs_before, obs_after])

    # At 2026-09-03 (before obs_after), search_999999 is STILL PRESENT -> INCOMPLETE!
    res = analyzer.analyze_case(
        {
            "case_id": "custom_02",
            "email": "amina.elmasri@gmail.com",
            "requested_at": "2026-08-18T09:14:00Z",
            "reported_status": "COMPLETE",
            "reported_at": "2026-08-20T16:42:00Z",
            "audit_at": "2026-09-03T11:30:00Z",
            "request_text": "Please permanently delete my account and personal data.",
        }
    )
    assert res.deletion_status == "INCOMPLETE"
    findings = [s for s in res.steps if s["phase"] == "FINDING"]
    assert any(f["resource_id"] == "search_999999" and f["evidence_id"] == "ev_custom_before" for f in findings)


def test_custom_case_3_ambiguous_name_does_not_leak_across_customers() -> None:
    """Custom Case 3: A shared name (Mateo Ríos) without unique email/user_id must not attach another user's record."""
    t_obs = parse_iso_timestamp("2026-09-03T10:00:00Z")
    assert t_obs is not None

    # This record belongs to user_262 (other Mateo Rios), NOT user_02!
    other_mateo_obs = EvidenceObservation(
        evidence_id="ev_custom_mateo",
        evidence_captured_at=t_obs,
        observed_at=t_obs,
        source_kind="json",
        system_id="search_service",
        resource_id="search_888888",
        data_category="SEARCH_INDEX_ENTRY",
        observed_state="PRESENT",
        pii_exposed=True,
        subject_keys={"user_262"},
        subject_names={"mateo ríos"},
    )
    analyzer = _build_custom_analyzer([other_mateo_obs])
    res = analyzer.analyze_case(
        {
            "case_id": "custom_03",
            "email": "mateo.rios@outlook.com",
            "requested_at": "2026-08-21T18:06:00Z",
            "reported_status": "COMPLETE",
            "reported_at": "2026-08-22T07:25:00Z",
            "audit_at": "2026-09-04T15:00:00Z",
            "request_text": "Please delete my account.",
        }
    )
    assert res.deletion_status == "COMPLETE"
    assert all(s["resource_id"] != "search_888888" for s in res.steps)


def test_custom_case_4_replica_drift_and_flow_remediation_order() -> None:
    """Custom Case 4: Active data flow + replica drift PII requires DISABLE_DATA_FLOW before DELETE_RECORD."""
    t_obs = parse_iso_timestamp("2026-09-03T10:00:00Z")
    assert t_obs is not None

    flow_obs = EvidenceObservation(
        evidence_id="ev_flow",
        evidence_captured_at=t_obs,
        observed_at=t_obs,
        source_kind="log",
        system_id="integration_service",
        resource_id="data_flow_777777",
        data_category="DATA_FLOW",
        observed_state="ACTIVE",
        subject_keys={"user_01"},
    )
    drift_obs = EvidenceObservation(
        evidence_id="ev_drift",
        evidence_captured_at=t_obs,
        observed_at=t_obs,
        source_kind="sql",
        system_id="search_service",
        resource_id="search_777777",
        data_category="SEARCH_INDEX_ENTRY",
        observed_state="PRESENT",
        pii_exposed=True,
        is_replica_drift=True,
        subject_keys={"amina.elmasri@gmail.com"},
    )
    analyzer = _build_custom_analyzer([flow_obs, drift_obs])
    res = analyzer.analyze_case(
        {
            "case_id": "custom_04",
            "email": "amina.elmasri@gmail.com",
            "requested_at": "2026-08-18T09:14:00Z",
            "reported_status": "COMPLETE",
            "reported_at": "2026-08-20T16:42:00Z",
            "audit_at": "2026-09-03T11:30:00Z",
            "request_text": "Please erase my personal data.",
        }
    )
    assert res.deletion_status == "INCOMPLETE"
    remed = [s for s in res.steps if s["phase"] == "REMEDIATION"]
    assert [s["operation"] for s in remed] == ["DISABLE_DATA_FLOW", "DELETE_RECORD"]
    assert all(s["evidence_id"] == "" for s in remed)
