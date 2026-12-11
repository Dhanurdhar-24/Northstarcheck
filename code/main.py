"""CLI entry point for Northstar Shop AI Deletion Audit Agent."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
import time

CODE_DIR = Path(__file__).resolve().parent
if str(CODE_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_DIR))

import config
from data_loader import DatasetBundle, load_all_datasets
from deletion_analyzer import CaseAuditResult, DeletionAnalyzer
from evidence_interpreter import EvidenceInterpreter
from evidence_retriever import EvidenceRetriever, EvidenceStore
from identity_resolver import IdentityResolver
from output_generator import write_output_csv
from policy_engine import PolicyEngine


def build_pipeline(
    use_llm: bool = True,
    dataset_dir: Path | None = None,
) -> tuple[DatasetBundle, DeletionAnalyzer, EvidenceInterpreter]:
    """Initialize dataset bundle, identity resolver, multi-format evidence store, and analyzer."""
    bundle = load_all_datasets(dataset_dir)
    resolver = IdentityResolver(bundle.user_identities, bundle.user_audit_log)
    interpreter = EvidenceInterpreter(use_llm=use_llm)
    image_obs = interpreter.extract_image_observations(bundle, dataset_dir=dataset_dir)
    store: EvidenceStore = EvidenceRetriever(bundle, dataset_dir=dataset_dir).build_store(
        extra_observations=image_obs
    )
    policy_engine = PolicyEngine(bundle.deletion_rules)
    analyzer = DeletionAnalyzer(
        bundle=bundle,
        resolver=resolver,
        store=store,
        policy_engine=policy_engine,
        interpreter=interpreter,
    )
    return bundle, analyzer, interpreter


def run_audit(
    mode: str = "full",
    output_path: Path | None = None,
    use_llm: bool = True,
) -> tuple[list[CaseAuditResult], EvidenceInterpreter]:
    """Run the audit pipeline on sample (32) or full (518) requests and write output CSV."""
    t0 = time.time()
    bundle, analyzer, interpreter = build_pipeline(use_llm=use_llm)

    req_df = bundle.sample_deletion_requests if mode == "sample" else bundle.deletion_requests
    results: list[CaseAuditResult] = []
    for _, row in req_df.iterrows():
        results.append(analyzer.analyze_case(row))

    target_path = output_path or (
        config.DEFAULT_SAMPLE_OUTPUT_PATH if mode == "sample" else config.DEFAULT_OUTPUT_PATH
    )
    payload = [
        {"case_id": r.case_id, "deletion_status": r.deletion_status, "steps": r.steps}
        for r in results
    ]
    expected_ids = set(req_df["case_id"].tolist())
    write_output_csv(payload, target_path, expected_case_ids=expected_ids)

    elapsed = time.time() - t0
    print(f"Completed {mode} audit ({len(results)} cases) in {elapsed:.2f}s -> {target_path}")
    return results, interpreter


def main() -> None:
    parser = argparse.ArgumentParser(description="Northstar Shop AI Deletion Audit Agent")
    parser.add_argument(
        "--mode",
        choices=["full", "sample"],
        default="full",
        help="Run on full 518 deletion_requests.csv or 32 sample_deletion_requests.csv",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional path for output CSV (defaults to repo-root output.csv for full mode)",
    )
    parser.add_argument(
        "--no-llm",
        action="store_true",
        help="Disable LLM API calls and use deterministic + local OCR fallbacks only",
    )
    args = parser.parse_args()
    run_audit(mode=args.mode, output_path=args.output, use_llm=not args.no_llm)


if __name__ == "__main__":
    main()
