"""Data loading and timestamp utilities for all participant-facing CSV datasets."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import pandas as pd

import config


def parse_iso_timestamp(ts: str | None) -> datetime | None:
    """Parse an ISO-8601 or human-readable UTC date/timestamp string into an aware datetime."""
    if ts is None:
        return None
    text = str(ts).strip()
    if not text or text.lower() in {"nan", "none", "null"}:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        for fmt in (
            "%d %b %Y",
            "%d %B %Y",
            "%d %b %Y %H %M UTC",
            "%d %b %Y %H:%M UTC",
            "%Y-%m-%d",
        ):
            try:
                dt = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        else:
            raise ValueError(f"Unrecognized timestamp format: {ts!r}")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _read_csv_clean(path: Path) -> pd.DataFrame:
    """Read a CSV as clean strings with missing values normalized to empty string."""
    if not path.exists():
        raise FileNotFoundError(f"Required dataset file not found: {path}")
    df = pd.read_csv(path, dtype=str, keep_default_na=False)
    return df


@dataclass
class DatasetBundle:
    """Container holding all participant-facing CSV tables."""

    deletion_requests: pd.DataFrame
    sample_deletion_requests: pd.DataFrame
    sample_output: pd.DataFrame
    user_identities: pd.DataFrame
    user_audit_log: pd.DataFrame
    system_activity: pd.DataFrame
    deletion_rules: pd.DataFrame
    evidence_files: pd.DataFrame


def load_all_datasets(dataset_dir: Path | None = None) -> DatasetBundle:
    """Load and validate all participant-facing CSV files from dataset/."""
    base = dataset_dir or config.DATASET_DIR

    deletion_requests = _read_csv_clean(base / "deletion_requests.csv")
    sample_deletion_requests = _read_csv_clean(base / "sample_deletion_requests.csv")
    sample_output = _read_csv_clean(base / "sample_output.csv")
    user_identities = _read_csv_clean(base / "user_identities.csv")
    user_audit_log = _read_csv_clean(base / "user_audit_log.csv")
    system_activity = _read_csv_clean(base / "system_activity.csv")
    deletion_rules = _read_csv_clean(base / "deletion_rules.csv")
    evidence_files = _read_csv_clean(base / "evidence_files.csv")

    _validate_columns(
        deletion_requests,
        ["case_id", "email", "requested_at", "reported_status", "reported_at", "audit_at", "request_text"],
        "deletion_requests.csv",
    )
    _validate_columns(
        user_identities,
        ["user_id", "name", "email", "phone", "email_hash", "updated_at"],
        "user_identities.csv",
    )
    _validate_columns(
        user_audit_log,
        ["audit_id", "user_id", "event_time", "field_name", "old_value", "new_value"],
        "user_audit_log.csv",
    )
    _validate_columns(
        system_activity,
        ["activity_id", "event_time", "event_type", "source_system", "target_system", "resource_id", "reported_result", "details"],
        "system_activity.csv",
    )
    _validate_columns(
        deletion_rules,
        ["rule_id", "data_category", "condition", "required_action"],
        "deletion_rules.csv",
    )
    _validate_columns(
        evidence_files,
        ["file_id", "file_path", "origin", "captured_at"],
        "evidence_files.csv",
    )

    return DatasetBundle(
        deletion_requests=deletion_requests,
        sample_deletion_requests=sample_deletion_requests,
        sample_output=sample_output,
        user_identities=user_identities,
        user_audit_log=user_audit_log,
        system_activity=system_activity,
        deletion_rules=deletion_rules,
        evidence_files=evidence_files,
    )


def _validate_columns(df: pd.DataFrame, expected: list[str], filename: str) -> None:
    missing = [col for col in expected if col not in df.columns]
    if missing:
        raise ValueError(f"{filename} is missing expected columns: {missing}")
