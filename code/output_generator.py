"""CSV serialization and strict contract validation for output.csv."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
import pandas as pd

import config


def serialize_steps(steps: list[dict[str, Any]]) -> str:
    """Serialize steps list to compact valid JSON."""
    return json.dumps(steps, separators=(",", ":"), ensure_ascii=False)


def validate_predictions(
    rows: list[dict[str, Any]],
    expected_case_ids: set[str] | None = None,
) -> list[str]:
    """Validate output rows against the challenge contract; return list of error strings."""
    errors: list[str] = []
    seen_cases: set[str] = set()

    for idx, row in enumerate(rows):
        cid = row.get("case_id", "")
        status = row.get("deletion_status", "")
        steps_raw = row.get("steps_json", "")

        if not cid:
            errors.append(f"Row {idx}: empty case_id")
        if cid in seen_cases:
            errors.append(f"Duplicate case_id: {cid}")
        seen_cases.add(cid)

        if status not in config.ALLOWED_DELETION_STATUSES:
            errors.append(f"{cid}: invalid deletion_status '{status}'")

        try:
            steps = json.loads(steps_raw) if isinstance(steps_raw, str) else steps_raw
        except json.JSONDecodeError as exc:
            errors.append(f"{cid}: invalid JSON in steps_json: {exc}")
            continue

        if not isinstance(steps, list):
            errors.append(f"{cid}: steps_json is not a JSON array")
            continue

        if status == "NOT_APPLICABLE" and len(steps) != 0:
            errors.append(f"{cid}: NOT_APPLICABLE must have empty steps_json []")

        if status == "COMPLETE" and len(steps) == 0:
            errors.append(f"{cid}: COMPLETE case must have at least 1 verification step")

        if status == "INCOMPLETE":
            phases = {s.get("phase") for s in steps}
            if "FINDING" not in phases or "REMEDIATION" not in phases or "VERIFICATION" not in phases:
                errors.append(f"{cid}: INCOMPLETE must have FINDING, REMEDIATION, and VERIFICATION steps")

        prev_sort_key = None
        for step_idx, s in enumerate(steps, start=1):
            if s.get("step_no") != step_idx:
                errors.append(f"{cid}: expected step_no {step_idx}, got {s.get('step_no')}")
            phase = s.get("phase")
            op = s.get("operation")
            state = s.get("state")
            ev_id = s.get("evidence_id")

            if phase not in config.PHASE_RANK:
                errors.append(f"{cid} step {step_idx}: invalid phase '{phase}'")
                continue
            if op not in config.OPERATION_PHASE or config.OPERATION_PHASE[op] != phase:
                errors.append(f"{cid} step {step_idx}: operation '{op}' invalid for phase '{phase}'")
                continue
            if state != config.OPERATION_EXPECTED_STATE.get(op):
                errors.append(f"{cid} step {step_idx}: state '{state}' invalid for op '{op}'")

            if status == "COMPLETE" and not ev_id:
                errors.append(f"{cid} step {step_idx}: COMPLETE verification step missing evidence_id")
            if status == "INCOMPLETE":
                if phase == "FINDING" and not ev_id:
                    errors.append(f"{cid} step {step_idx}: FINDING step missing evidence_id")
                if phase in {"REMEDIATION", "VERIFICATION"} and ev_id != "":
                    errors.append(f"{cid} step {step_idx}: {phase} step must have empty evidence_id")

            sort_key = (
                config.PHASE_RANK[phase],
                config.OPERATION_RANK[op],
                str(s.get("system_id", "")),
                str(s.get("resource_id", "")),
            )
            if prev_sort_key is not None and sort_key < prev_sort_key:
                errors.append(f"{cid} step {step_idx}: step ordering violation")
            prev_sort_key = sort_key

    if expected_case_ids is not None:
        missing = sorted(expected_case_ids - seen_cases)
        extra = sorted(seen_cases - expected_case_ids)
        if missing:
            errors.append(f"Missing case_ids ({len(missing)}): {missing[:5]}")
        if extra:
            errors.append(f"Extra case_ids ({len(extra)}): {extra[:5]}")

    return errors


def write_output_csv(
    predictions: list[dict[str, Any]],
    output_path: Path,
    expected_case_ids: set[str] | None = None,
) -> Path:
    """Sort by case_id, validate, and write CSV with exact required columns."""
    formatted: list[dict[str, str]] = []
    for item in predictions:
        steps = item["steps"] if "steps" in item else json.loads(item["steps_json"])
        formatted.append(
            {
                "case_id": str(item["case_id"]),
                "deletion_status": str(item["deletion_status"]),
                "steps_json": serialize_steps(steps),
            }
        )

    formatted.sort(key=lambda r: r["case_id"])
    errors = validate_predictions(formatted, expected_case_ids=expected_case_ids)
    if errors:
        raise ValueError("Output validation failed:\n" + "\n".join(errors[:20]))

    df = pd.DataFrame(formatted, columns=["case_id", "deletion_status", "steps_json"])
    output_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output_path, index=False, encoding="utf-8", lineterminator="\n")
    return output_path
