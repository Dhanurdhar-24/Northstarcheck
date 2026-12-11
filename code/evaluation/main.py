"""Evaluation pipeline measuring status, step, field, sequence, and citation accuracy."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import sys
from typing import Any

CODE_DIR = Path(__file__).resolve().parent.parent
if str(CODE_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_DIR))

import config
from data_loader import load_all_datasets
from main import run_audit


@dataclass
class EvaluationMetrics:
    total_cases: int
    status_correct: int
    exact_case_match: int
    sequence_correct: int
    gt_steps_total: int
    pred_steps_total: int
    matched_steps: int
    field_correct: dict[str, int]
    field_total: int
    evidence_citation_correct: int
    evidence_citation_total: int
    mismatches: list[dict[str, Any]]


def evaluate_against_ground_truth(
    predictions: list[dict[str, Any]],
    ground_truth_df: Any,
) -> EvaluationMetrics:
    """Compare predicted case results against ground-truth CSV dataframe."""
    pred_by_id = {p["case_id"]: p for p in predictions}
    status_correct = 0
    exact_case_match = 0
    sequence_correct = 0
    gt_steps_total = 0
    pred_steps_total = 0
    matched_steps = 0
    field_correct = {
        "step_no": 0,
        "phase": 0,
        "system_id": 0,
        "resource_id": 0,
        "operation": 0,
        "state": 0,
        "evidence_id": 0,
    }
    field_total = 0
    ev_correct = 0
    ev_total = 0
    mismatches: list[dict[str, Any]] = []

    for _, gt_row in ground_truth_df.iterrows():
        cid = gt_row["case_id"]
        gt_status = gt_row["deletion_status"]
        gt_steps = json.loads(gt_row["steps_json"])

        pred = pred_by_id.get(cid, {"deletion_status": "MISSING", "steps": []})
        pred_status = pred["deletion_status"]
        pred_steps = pred["steps"]

        if pred_status == gt_status:
            status_correct += 1

        gt_steps_total += len(gt_steps)
        pred_steps_total += len(pred_steps)

        gt_sigs = [
            (s["phase"], s["system_id"], s["resource_id"], s["operation"], s["state"])
            for s in gt_steps
        ]
        pred_sigs = [
            (s["phase"], s["system_id"], s["resource_id"], s["operation"], s["state"])
            for s in pred_steps
        ]

        gt_set = set(gt_sigs)
        pred_set = set(pred_sigs)
        matched_steps += len(gt_set & pred_set)

        if pred_sigs == gt_sigs:
            sequence_correct += 1

        # Field-level comparison aligned by step position up to min length
        for gs, ps in zip(gt_steps, pred_steps):
            field_total += 1
            for k in field_correct:
                if gs.get(k) == ps.get(k):
                    field_correct[k] += 1

        # Evidence citation comparison on matched step signatures
        pred_by_sig = {
            (s["phase"], s["system_id"], s["resource_id"], s["operation"], s["state"]): s["evidence_id"]
            for s in pred_steps
        }
        for gs in gt_steps:
            sig = (gs["phase"], gs["system_id"], gs["resource_id"], gs["operation"], gs["state"])
            ev_total += 1
            if pred_by_sig.get(sig) == gs["evidence_id"]:
                ev_correct += 1

        if pred_status != gt_status or pred_steps != gt_steps:
            mismatches.append(
                {
                    "case_id": cid,
                    "gt_status": gt_status,
                    "pred_status": pred_status,
                    "gt_sigs": gt_sigs,
                    "pred_sigs": pred_sigs,
                    "gt_evs": [s["evidence_id"] for s in gt_steps],
                    "pred_evs": [s["evidence_id"] for s in pred_steps],
                }
            )
        else:
            exact_case_match += 1

    return EvaluationMetrics(
        total_cases=len(ground_truth_df),
        status_correct=status_correct,
        exact_case_match=exact_case_match,
        sequence_correct=sequence_correct,
        gt_steps_total=gt_steps_total,
        pred_steps_total=pred_steps_total,
        matched_steps=matched_steps,
        field_correct=field_correct,
        field_total=field_total,
        evidence_citation_correct=ev_correct,
        evidence_citation_total=ev_total,
        mismatches=mismatches,
    )


def print_metrics(m: EvaluationMetrics) -> None:
    print(f"\n=== Sample Evaluation ({m.total_cases} cases) ===")
    print(f"Case-level status accuracy : {m.status_correct}/{m.total_cases} ({100*m.status_correct/m.total_cases:.1f}%)")
    print(f"Exact full-case match      : {m.exact_case_match}/{m.total_cases} ({100*m.exact_case_match/m.total_cases:.1f}%)")
    print(f"Sequence accuracy          : {m.sequence_correct}/{m.total_cases} ({100*m.sequence_correct/m.total_cases:.1f}%)")
    prec = m.matched_steps / m.pred_steps_total if m.pred_steps_total else 0.0
    rec = m.matched_steps / m.gt_steps_total if m.gt_steps_total else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    print(f"Step precision / recall/F1 : {prec:.3f} / {rec:.3f} / {f1:.3f} ({m.matched_steps}/{m.gt_steps_total} GT, {m.pred_steps_total} pred)")
    print(f"Evidence citation accuracy : {m.evidence_citation_correct}/{m.evidence_citation_total} ({100*m.evidence_citation_correct/max(1,m.evidence_citation_total):.1f}%)")
    if m.field_total:
        print("Field-level accuracy (aligned positions):")
        for k, v in m.field_correct.items():
            print(f"  {k:12s}: {v}/{m.field_total} ({100*v/m.field_total:.1f}%)")
    print(f"\nMismatches ({len(m.mismatches)}):")
    for mm in m.mismatches:
        print(f"  {mm['case_id']}: status GT={mm['gt_status']} PRED={mm['pred_status']}")
        gt_set = set(mm["gt_sigs"])
        pred_set = set(mm["pred_sigs"])
        missing = sorted(gt_set - pred_set)
        extra = sorted(pred_set - gt_set)
        if missing:
            print(f"    missing steps: {missing}")
        if extra:
            print(f"    extra steps  : {extra}")
        if not missing and not extra:
            print(f"    evidence diff: GT={mm['gt_evs']} PRED={mm['pred_evs']}")


def main() -> None:
    bundle = load_all_datasets()
    results, _ = run_audit(mode="sample", output_path=config.DEFAULT_SAMPLE_OUTPUT_PATH, use_llm=True)
    preds = [{"case_id": r.case_id, "deletion_status": r.deletion_status, "steps": r.steps} for r in results]
    metrics = evaluate_against_ground_truth(preds, bundle.sample_output)
    print_metrics(metrics)


if __name__ == "__main__":
    main()
