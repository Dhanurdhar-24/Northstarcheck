"""Ordered remediation and verification step planning."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import config
from policy_engine import PolicyRequirement


@dataclass
class EvaluatedResource:
    """Final point-in-time state and policy assessment for one customer resource."""

    system_id: str
    resource_id: str
    data_category: str
    observed_state: str
    pii_exposed: bool
    evidence_id: str
    requirement: PolicyRequirement
    is_compliant: bool


def _sort_steps(steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Order steps by phase, operation rank, system_id, and resource_id, then number 1..N."""
    ordered = sorted(
        steps,
        key=lambda s: (
            config.PHASE_RANK[s["phase"]],
            config.OPERATION_RANK[s["operation"]],
            s["system_id"],
            s["resource_id"],
        ),
    )
    for idx, step in enumerate(ordered, start=1):
        step["step_no"] = idx
    return ordered


def build_steps_for_case(
    deletion_status: str,
    evaluated_resources: list[EvaluatedResource],
) -> list[dict[str, Any]]:
    """Generate the ordered steps_json array for a single case."""
    if deletion_status == "NOT_APPLICABLE":
        return []

    steps: list[dict[str, Any]] = []

    if deletion_status == "COMPLETE":
        for res in evaluated_resources:
            steps.append(
                {
                    "step_no": 0,
                    "phase": "VERIFICATION",
                    "system_id": res.system_id,
                    "resource_id": res.resource_id,
                    "operation": res.requirement.verification_operation,
                    "state": res.requirement.verification_state,
                    "evidence_id": res.evidence_id,
                }
            )
        return _sort_steps(steps)

    # INCOMPLETE: findings (with evidence_id), remediation (""), verification ("")
    for res in evaluated_resources:
        if not res.is_compliant:
            if res.requirement.finding_operation and res.requirement.finding_state:
                steps.append(
                    {
                        "step_no": 0,
                        "phase": "FINDING",
                        "system_id": res.system_id,
                        "resource_id": res.resource_id,
                        "operation": res.requirement.finding_operation,
                        "state": res.requirement.finding_state,
                        "evidence_id": res.evidence_id,
                    }
                )
            if res.requirement.remediation_operation and res.requirement.remediation_state:
                steps.append(
                    {
                        "step_no": 0,
                        "phase": "REMEDIATION",
                        "system_id": res.system_id,
                        "resource_id": res.resource_id,
                        "operation": res.requirement.remediation_operation,
                        "state": res.requirement.remediation_state,
                        "evidence_id": "",
                    }
                )

        steps.append(
            {
                "step_no": 0,
                "phase": "VERIFICATION",
                "system_id": res.system_id,
                "resource_id": res.resource_id,
                "operation": res.requirement.verification_operation,
                "state": res.requirement.verification_state,
                "evidence_id": "",
            }
        )

    return _sort_steps(steps)
