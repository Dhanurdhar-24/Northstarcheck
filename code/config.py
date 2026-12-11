"""Central configuration, path resolution, and policy/operation constants."""

from __future__ import annotations

import os
from pathlib import Path

# Resolve paths relative to the repository root so execution works from any cwd
# and across Windows, macOS, and Linux.
CODE_DIR = Path(__file__).resolve().parent
REPO_ROOT = CODE_DIR.parent
DATASET_DIR = REPO_ROOT / "dataset"
EVIDENCE_DIR = DATASET_DIR / "evidence"
PROMPTS_DIR = CODE_DIR / "prompts"
EVALUATION_DIR = CODE_DIR / "evaluation"
CACHE_DIR = CODE_DIR / ".cache"

DEFAULT_OUTPUT_PATH = REPO_ROOT / "output.csv"
DEFAULT_SAMPLE_OUTPUT_PATH = CODE_DIR / "sample_predictions.csv"

DELETION_REQUESTS_FILE = DATASET_DIR / "deletion_requests.csv"
SAMPLE_DELETION_REQUESTS_FILE = DATASET_DIR / "sample_deletion_requests.csv"
SAMPLE_OUTPUT_FILE = DATASET_DIR / "sample_output.csv"
USER_IDENTITIES_FILE = DATASET_DIR / "user_identities.csv"
USER_AUDIT_LOG_FILE = DATASET_DIR / "user_audit_log.csv"
SYSTEM_ACTIVITY_FILE = DATASET_DIR / "system_activity.csv"
DELETION_RULES_FILE = DATASET_DIR / "deletion_rules.csv"
EVIDENCE_FILES_MANIFEST = DATASET_DIR / "evidence_files.csv"

# Allowed deletion statuses
ALLOWED_DELETION_STATUSES = ("COMPLETE", "INCOMPLETE", "NOT_APPLICABLE")

# Canonical phase ordering
PHASE_ORDER = ("FINDING", "REMEDIATION", "VERIFICATION")
PHASE_RANK = {phase: idx for idx, phase in enumerate(PHASE_ORDER)}

# Allowed operations and their canonical states, ordered per problem_statement.md
FINDING_OPERATIONS = (
    ("REPORT_REMAINING_RECORD", "PRESENT"),
    ("REPORT_EXPOSED_PII", "PRESENT"),
    ("REPORT_ACTIVE_DATA_FLOW", "ACTIVE"),
    ("REPORT_RESTORE_RISK", "ACTIVE"),
)

REMEDIATION_OPERATIONS = (
    ("DISABLE_DATA_FLOW", "DISABLED"),
    ("BLOCK_RESTORE", "BLOCKED"),
    ("DELETE_RECORD", "ABSENT"),
    ("REDACT_RECORD", "REDACTED"),
    ("ANONYMIZE_RECORD", "ANONYMIZED"),
)

VERIFICATION_OPERATIONS = (
    ("VERIFY_RECORD_ABSENT", "ABSENT"),
    ("VERIFY_RECORD_PRESENT", "PRESENT"),
    ("VERIFY_RECORD_REDACTED", "REDACTED"),
    ("VERIFY_RECORD_ANONYMIZED", "ANONYMIZED"),
    ("VERIFY_DATA_FLOW_DISABLED", "DISABLED"),
    ("VERIFY_RESTORE_BLOCKED", "BLOCKED"),
)

OPERATION_EXPECTED_STATE = {
    op: state
    for group in (FINDING_OPERATIONS, REMEDIATION_OPERATIONS, VERIFICATION_OPERATIONS)
    for op, state in group
}

OPERATION_PHASE = {
    **{op: "FINDING" for op, _ in FINDING_OPERATIONS},
    **{op: "REMEDIATION" for op, _ in REMEDIATION_OPERATIONS},
    **{op: "VERIFICATION" for op, _ in VERIFICATION_OPERATIONS},
}

OPERATION_RANK = {
    op: idx
    for group in (FINDING_OPERATIONS, REMEDIATION_OPERATIONS, VERIFICATION_OPERATIONS)
    for idx, (op, _) in enumerate(group)
}

# Optional LLM configuration (read strictly from environment variables)
DEFAULT_GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")
GEMINI_PRICING_PER_1M = {
    "gemini-2.5-flash": {"input": 0.15, "output": 0.60},
    "gemini-2.5-flash-lite": {"input": 0.075, "output": 0.30},
    "gemini-2.5-pro": {"input": 1.25, "output": 10.00},
}
