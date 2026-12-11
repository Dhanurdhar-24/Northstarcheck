"""Point-in-time deletion state reconstruction and decision engine."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from data_loader import DatasetBundle, parse_iso_timestamp
from evidence_interpreter import EvidenceInterpreter
from evidence_retriever import EvidenceObservation, EvidenceStore
from identity_resolver import IdentityProfile, IdentityResolver
from policy_engine import PolicyEngine
from remediation_planner import EvaluatedResource, build_steps_for_case


@dataclass
class CaseAuditResult:
    """Complete audit output for one deletion request case."""

    case_id: str
    deletion_status: str
    steps: list[dict[str, Any]]
    user_id: str | None = None
    notes: str = ""


class DeletionAnalyzer:
    """Reconstructs each user's data footprint at audit_at and decides COMPLETE/INCOMPLETE/NOT_APPLICABLE."""

    def __init__(
        self,
        bundle: DatasetBundle,
        resolver: IdentityResolver,
        store: EvidenceStore,
        policy_engine: PolicyEngine,
        interpreter: EvidenceInterpreter,
    ) -> None:
        self.bundle = bundle
        self.resolver = resolver
        self.store = store
        self.policy_engine = policy_engine
        self.interpreter = interpreter

    def analyze_case(self, request_row: dict[str, str] | Any) -> CaseAuditResult:
        """Audit one request row strictly using evidence available at or before audit_at."""
        case_id = str(request_row["case_id"]).strip()
        email = str(request_row["email"]).strip()
        request_text = str(request_row["request_text"]).strip()
        requested_at = parse_iso_timestamp(request_row["requested_at"])
        reported_at = parse_iso_timestamp(request_row["reported_at"])
        audit_at = parse_iso_timestamp(request_row["audit_at"])
        if audit_at is None:
            raise ValueError(f"{case_id}: missing valid audit_at")

        # 1. Determine whether the request actually authorizes deletion.
        intent = self.interpreter.classify_request_intent(request_text)
        if not intent.authorizes_deletion:
            return CaseAuditResult(
                case_id=case_id,
                deletion_status="NOT_APPLICABLE",
                steps=[],
                notes=f"Non-deletion intent ({intent.intent_category})",
            )

        # 2. Resolve current and historical identifiers for the subject up to audit_at.
        profile = self.resolver.resolve_by_email(email, audit_at=audit_at)
        if profile is None:
            raise ValueError(f"{case_id}: unable to resolve customer identity for {email}")

        reported_status = str(request_row.get("reported_status", "")).strip()
        # 3. Collect all relevant observations and resources <= audit_at.
        subject_obs = self._collect_subject_observations(
            profile=profile,
            requested_at=requested_at,
            reported_at=reported_at,
            reported_status=reported_status,
            audit_at=audit_at,
        )

        # Group observations by (system_id, resource_id)
        by_res: dict[tuple[str, str], list[EvidenceObservation]] = defaultdict(list)
        for obs in subject_obs:
            if obs.resource_id and obs.system_id:
                by_res[(obs.system_id, obs.resource_id)].append(obs)

        # 4. Evaluate point-in-time state at audit_at for every discovered resource.
        evaluated: list[EvaluatedResource] = []
        for (sys_id, rid), obs_list in sorted(by_res.items()):
            ev_res = self._evaluate_single_resource(
                profile=profile,
                system_id=sys_id,
                resource_id=rid,
                obs_list=obs_list,
                requested_at=requested_at,
                audit_at=audit_at,
            )
            if ev_res is not None:
                evaluated.append(ev_res)

        # 5. Determine overall deletion_status.
        has_non_compliant = any(not r.is_compliant for r in evaluated)
        deletion_status = "INCOMPLETE" if has_non_compliant else "COMPLETE"

        steps = build_steps_for_case(deletion_status, evaluated)
        return CaseAuditResult(
            case_id=case_id,
            deletion_status=deletion_status,
            steps=steps,
            user_id=profile.user_id,
        )

    def _obs_belongs_to_other_user(
        self,
        obs: EvidenceObservation,
        target_uid: str,
    ) -> bool:
        """Return True if unambiguous keys on obs point exclusively to a different user_id."""
        for k in obs.subject_keys:
            matched = self.resolver.match_value_to_users(k, allow_unique_name=False)
            if matched and target_uid not in matched:
                return True
        return False

    def _collect_subject_observations(
        self,
        profile: IdentityProfile,
        requested_at: datetime | None,
        reported_at: datetime | None,
        reported_status: str,
        audit_at: datetime,
    ) -> list[EvidenceObservation]:
        keys = profile.all_exact_keys()
        safe_names = {n for n in profile.names if not self.resolver.is_name_ambiguous(n)}

        matched_rids: set[str] = set()
        direct_obs: list[EvidenceObservation] = []
        seen_pairs: set[tuple[str, str, str]] = set()

        def _add(o: EvidenceObservation) -> None:
            sig = (o.evidence_id, o.system_id, o.resource_id)
            if sig not in seen_pairs:
                seen_pairs.add(sig)
                direct_obs.append(o)
                if o.resource_id:
                    matched_rids.add(o.resource_id)

        # Pass A1: Exact unambiguous key matches (user_id, emails, hashes, phones)
        for k in keys:
            for obs in self.store.by_subject_key.get(k, []):
                if obs.evidence_captured_at <= audit_at and obs.observed_at <= audit_at:
                    if not self._obs_belongs_to_other_user(obs, profile.user_id):
                        _add(obs)

        # Pass A2: Unique name matches (only when name is not shared across users and no conflicting keys)
        for nm in safe_names:
            for obs in self.store.by_subject_name.get(nm, []):
                if obs.evidence_captured_at <= audit_at and obs.observed_at <= audit_at:
                    if not self._obs_belongs_to_other_user(obs, profile.user_id):
                        _add(obs)

        # Pass B: Expand to all observations for already-matched resource_ids <= audit_at
        for rid in list(matched_rids):
            for obs in self.store.by_resource.get(rid, []):
                if obs.evidence_captured_at <= audit_at and obs.observed_at <= audit_at:
                    if not self._obs_belongs_to_other_user(obs, profile.user_id):
                        _add(obs)

        # Pass C: Match unclaimed deletion_worker activity belonging to this case's workflow
        # run (which occurs in [reported_at - 85min, reported_at + 2h], with account/analytics
        # primary steps executing before reported_at).
        if reported_at is not None:
            matched_systems = {
                o.system_id
                for o in direct_obs
                if o.source_kind != "system_activity" or o.resource_id in matched_rids
            }
            win_start = reported_at - timedelta(minutes=85)
            win_end = min(audit_at, reported_at + timedelta(minutes=15))
            candidates: list[EvidenceObservation] = []
            for act in self.store.activity_rows:
                if act.evidence_captured_at > audit_at:
                    continue
                if act.details.get("source_system") != "deletion_worker":
                    continue
                if not (win_start <= act.observed_at <= win_end):
                    continue
                rid = act.resource_id
                if not rid or rid in matched_rids or act.system_id in matched_systems:
                    continue
                if self._is_resource_claimed_by_other(rid, profile.user_id, audit_at):
                    continue
                # Ensure no other case has a tighter pre-reported_at window containing act
                if self._is_best_reported_at_window(
                    act_time=act.observed_at,
                    reported_result=str(act.details.get("reported_result") or ""),
                    reported_at=reported_at,
                    current_email=profile.current_email,
                ):
                    candidates.append(act)

            # Group candidates by system_id; assign cleanly using workflow compatibility
            by_sys_cand: dict[str, list[EvidenceObservation]] = defaultdict(list)
            for act in candidates:
                by_sys_cand[act.system_id].append(act)

            for sys_id, sys_acts in sorted(by_sys_cand.items()):
                chosen = self._pick_unclaimed_for_case(
                    sys_id=sys_id,
                    sys_acts=sys_acts,
                    reported_at=reported_at,
                    reported_status=reported_status,
                    profile=profile,
                    direct_obs=direct_obs,
                )
                if chosen is not None:
                    rid = chosen.resource_id
                    matched_rids.add(rid)
                    matched_systems.add(sys_id)
                    for obs in self.store.by_resource.get(rid, []):
                        if obs.evidence_captured_at <= audit_at and obs.observed_at <= audit_at:
                            _add(obs)

        return direct_obs

    def _is_resource_claimed_by_other(
        self,
        rid: str,
        target_uid: str,
        audit_at: datetime,
    ) -> bool:
        for obs in self.store.by_resource.get(rid, []):
            if obs.evidence_captured_at <= audit_at and self._obs_belongs_to_other_user(obs, target_uid):
                return True
        return False

    def _all_requests_rows(self) -> list[dict[str, Any]]:
        if not hasattr(self, "_cached_req_rows"):
            rows: list[dict[str, Any]] = []
            for df in (self.bundle.sample_deletion_requests, self.bundle.deletion_requests):
                for _, r in df.iterrows():
                    rep = parse_iso_timestamp(r["reported_at"])
                    if rep is not None:
                        p = self.resolver.resolve_by_email(r["email"])
                        rows.append(
                            {
                                "case_id": r["case_id"],
                                "email": p.current_email if p else r["email"].strip().lower(),
                                "reported_at": rep,
                                "reported_status": r["reported_status"].strip(),
                                "requested_at": parse_iso_timestamp(r["requested_at"]),
                            }
                        )
            self._cached_req_rows = rows
        return self._cached_req_rows

    def _is_best_reported_at_window(
        self,
        act_time: datetime,
        reported_result: str,
        reported_at: datetime,
        current_email: str,
    ) -> bool:
        # Check if another case has a closer reported_at window containing act_time.
        # Note: SUCCESS account/analytics worker actions finish before reported_at.
        my_diff = abs((reported_at - act_time).total_seconds())
        upper_pad = timedelta(minutes=2) if reported_result == "SUCCESS" else timedelta(minutes=15)
        for r in self._all_requests_rows():
            if r["email"] == current_email:
                continue
            other_rep = r["reported_at"]
            if (other_rep - timedelta(minutes=85)) <= act_time <= (other_rep + upper_pad):
                other_diff = abs((other_rep - act_time).total_seconds())
                if other_diff + 1800 < my_diff:
                    return False
        return True

    def _pick_unclaimed_for_case(
        self,
        sys_id: str,
        sys_acts: list[EvidenceObservation],
        reported_at: datetime,
        reported_status: str,
        profile: IdentityProfile,
        direct_obs: list[EvidenceObservation],
    ) -> EvidenceObservation | None:
        peers = [
            r
            for r in self._all_requests_rows()
            if abs((r["reported_at"] - reported_at).total_seconds()) <= 900
        ]
        # Match by workflow timestamp-second cadence (steps in a single workflow run
        # share second mod 30 within <= 2s tolerance).
        known_dw_times = [
            o.observed_at
            for o in direct_obs
            if o.source_kind == "system_activity"
            and o.system_id != "account_service"
            and o.details.get("source_system") == "deletion_worker"
        ]
        if known_dw_times and sys_id != "account_service":
            ref_sec = known_dw_times[0].second
            exact_matches = [a for a in sys_acts if abs(a.observed_at.second - ref_sec) <= 1]
            if len(exact_matches) == 1:
                return exact_matches[0]
            mod30_matches = [
                a
                for a in sys_acts
                if min(abs((a.observed_at.second % 30) - (ref_sec % 30)), 30 - abs((a.observed_at.second % 30) - (ref_sec % 30))) <= 2
            ]
            if len(mod30_matches) == 1:
                return mod30_matches[0]

        if sys_id != "account_service" and len(peers) > 1:
            return None

        if len(sys_acts) == 1:
            return sys_acts[0]

        # Filter account_service candidates by compatibility with reported_status
        if sys_id == "account_service" and reported_status:
            if reported_status == "COMPLETE":
                compat = [a for a in sys_acts if a.details.get("reported_result") == "SUCCESS"]
            elif reported_status == "NOT_STARTED":
                compat = [a for a in sys_acts if a.details.get("reported_result") == "FAILED"]
            else:
                compat = [a for a in sys_acts if a.details.get("reported_result") == "PARTIAL"] or [
                    a for a in sys_acts if a.details.get("reported_result") in {"FAILED", "SUCCESS"}
                ]
            if len(compat) == 1:
                return compat[0]
            if compat:
                sys_acts = compat
                peers = [p for p in peers if p["reported_status"] == reported_status] or peers

        peers_sorted = sorted(peers, key=lambda r: (r["reported_at"], r["case_id"]))
        my_idx = next((i for i, r in enumerate(peers_sorted) if r["email"] == profile.current_email), 0)
        acts_sorted = sorted(sys_acts, key=lambda a: a.observed_at)
        if my_idx < len(acts_sorted):
            return acts_sorted[my_idx]
        return acts_sorted[0]

    def _evaluate_single_resource(
        self,
        profile: IdentityProfile,
        system_id: str,
        resource_id: str,
        obs_list: list[EvidenceObservation],
        requested_at: datetime | None,
        audit_at: datetime,
    ) -> EvaluatedResource | None:
        factual = [o for o in obs_list if o.source_kind != "system_activity"]
        activities = [o for o in obs_list if o.source_kind == "system_activity"]

        # Ignore pre-request ABSENT probes (e.g. an unrelated 404 lookup months before deletion was requested)
        if factual and requested_at is not None:
            if all(o.observed_state == "ABSENT" and o.evidence_captured_at < requested_at for o in factual):
                if not any(a.observed_at >= requested_at for a in activities):
                    return None
                # Even if an unrelated activity exists, if factual 404 was pre-request and no post-request factual exists, skip
                if all(o.evidence_captured_at < requested_at for o in factual):
                    return None

        # Skip non-deletion-relevant operational events like CLASSIFY_REQUEST or SEND_EMAIL logs
        # unless factual evidence exists
        if not factual:
            # Check if a SnapshotCoverage proves absence for account_service / search_service
            if system_id == "account_service" and any(
                a.details.get("event_type") == "DELETE_RECORD" for a in activities
            ):
                last_act_dt = max(a.observed_at for a in activities)
                valid_covs = [
                    cov
                    for cov in self.store.snapshot_coverages
                    if system_id in cov.systems_covered
                    and last_act_dt <= cov.captured_at <= audit_at
                    and (system_id, resource_id) not in cov.present_resources
                ]
                if valid_covs:
                    best_cov = max(valid_covs, key=lambda c: c.captured_at)
                    req, is_ok = self.policy_engine.evaluate_resource(
                        data_category="USER_PROFILE",
                        observed_state="ABSENT",
                        pii_exposed=False,
                        audit_at=audit_at,
                    )
                    return EvaluatedResource(
                        system_id=system_id,
                        resource_id=resource_id,
                        data_category="USER_PROFILE",
                        observed_state="ABSENT",
                        pii_exposed=False,
                        evidence_id=best_cov.evidence_id,
                        requirement=req,
                        is_compliant=is_ok,
                    )
            return None

        # Choose the most specific data_category observed for this resource
        # Prefer explicit non-default categories (e.g., SUPPORT_ATTACHMENT, MARKETING_PROFILE)
        category = self._pick_best_category(system_id, factual, activities)
        retention_until = next(
            (o.retention_until for o in factual if o.retention_until), None
        )

        # Find latest factual snapshot timestamp
        max_cap = max(o.evidence_captured_at for o in factual)
        latest_obs = [o for o in factual if o.evidence_captured_at == max_cap]

        # Conservative state aggregation at latest capture:
        # if ANY replica/table/observation at max_cap is non-compliant (e.g. replica drift), treat as non-compliant!
        best_non_compliant: tuple[EvidenceObservation, Any] | None = None
        best_compliant: tuple[EvidenceObservation, Any] | None = None

        for obs in latest_obs:
            cat = obs.data_category if obs.data_category == category else category
            req, is_ok = self.policy_engine.evaluate_resource(
                data_category=cat,
                observed_state=obs.observed_state,
                pii_exposed=obs.pii_exposed,
                audit_at=audit_at,
                retention_until=obs.retention_until or retention_until,
            )
            if not is_ok:
                if best_non_compliant is None or obs.is_replica_drift:
                    best_non_compliant = (obs, req)
            else:
                if best_compliant is None:
                    best_compliant = (obs, req)

        if best_non_compliant is not None:
            obs, req = best_non_compliant
            return EvaluatedResource(
                system_id=system_id,
                resource_id=resource_id,
                data_category=category,
                observed_state=obs.observed_state,
                pii_exposed=obs.pii_exposed,
                evidence_id=obs.evidence_id,
                requirement=req,
                is_compliant=False,
            )

        assert best_compliant is not None
        obs, req = best_compliant
        return EvaluatedResource(
            system_id=system_id,
            resource_id=resource_id,
            data_category=category,
            observed_state=obs.observed_state,
            pii_exposed=obs.pii_exposed,
            evidence_id=obs.evidence_id,
            requirement=req,
            is_compliant=True,
        )

    def _pick_best_category(
        self,
        system_id: str,
        factual: list[EvidenceObservation],
        activities: list[EvidenceObservation],
    ) -> str:
        cats = {o.data_category for o in factual}
        if "SUPPORT_ATTACHMENT" in cats:
            return "SUPPORT_ATTACHMENT"
        if "SECONDARY_IDENTIFIER" in cats:
            return "SECONDARY_IDENTIFIER"
        if "MARKETING_PROFILE" in cats:
            return "MARKETING_PROFILE"
        if "ACCOUNT_TOMBSTONE" in cats:
            return "ACCOUNT_TOMBSTONE"
        if "LEGAL_HOLD_RECORD" in cats:
            return "LEGAL_HOLD_RECORD"
        if "SECURITY_AUDIT_LOG" in cats:
            return "SECURITY_AUDIT_LOG"
        # Fall back to latest factual category
        latest = max(factual, key=lambda o: o.evidence_captured_at)
        return latest.data_category
