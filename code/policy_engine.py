"""Policy evaluation engine applying deletion_rules.csv to discovered resources."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import pandas as pd

from data_loader import parse_iso_timestamp


@dataclass(frozen=True)
class PolicyRequirement:
    """Required treatment and step mappings for one resource under deletion_rules.csv."""

    rule_id: str
    data_category: str
    required_action: str
    target_state: str
    finding_operation: str | None
    finding_state: str | None
    remediation_operation: str | None
    remediation_state: str | None
    verification_operation: str
    verification_state: str


class PolicyEngine:
    """Applies deletion_rules.csv deterministically to resource categories and states."""

    def __init__(self, deletion_rules: pd.DataFrame) -> None:
        self.rules: dict[str, dict[str, str]] = {}
        for _, row in deletion_rules.iterrows():
            cat = row["data_category"].strip()
            self.rules[cat] = {
                "rule_id": row["rule_id"].strip(),
                "data_category": cat,
                "condition": row["condition"].strip(),
                "required_action": row["required_action"].strip().upper(),
            }

    def evaluate_resource(
        self,
        data_category: str,
        observed_state: str,
        pii_exposed: bool,
        audit_at: datetime,
        retention_until: str | None = None,
    ) -> tuple[PolicyRequirement, bool]:
        """Determine the policy requirement for a resource and whether it is currently compliant.

        Returns (PolicyRequirement, is_compliant).
        """
        cat = data_category.strip().upper()

        if cat == "DATA_FLOW":
            req = PolicyRequirement(
                rule_id="rule_flow",
                data_category="DATA_FLOW",
                required_action="DISABLE",
                target_state="DISABLED",
                finding_operation="REPORT_ACTIVE_DATA_FLOW",
                finding_state="ACTIVE",
                remediation_operation="DISABLE_DATA_FLOW",
                remediation_state="DISABLED",
                verification_operation="VERIFY_DATA_FLOW_DISABLED",
                verification_state="DISABLED",
            )
            return req, (observed_state == "DISABLED")

        rule = self.rules.get(cat)
        if rule is None:
            # Fallback for unmapped system categories
            rule = self.rules["USER_PROFILE"]

        action = rule["required_action"]
        rule_id = rule["rule_id"]

        if cat == "BACKUP_ARCHIVE":
            req = PolicyRequirement(
                rule_id=rule_id,
                data_category=cat,
                required_action="BLOCK_RESTORE",
                target_state="BLOCKED",
                finding_operation="REPORT_RESTORE_RISK",
                finding_state="ACTIVE",
                remediation_operation="BLOCK_RESTORE",
                remediation_state="BLOCKED",
                verification_operation="VERIFY_RESTORE_BLOCKED",
                verification_state="BLOCKED",
            )
            return req, (observed_state == "BLOCKED")

        if action == "RETAIN":
            ret_dt = parse_iso_timestamp(retention_until) if retention_until else None
            within_retention = ret_dt is None or audit_at <= ret_dt
            if within_retention:
                req = PolicyRequirement(
                    rule_id=rule_id,
                    data_category=cat,
                    required_action="RETAIN",
                    target_state="PRESENT",
                    finding_operation=None,
                    finding_state=None,
                    remediation_operation=None,
                    remediation_state=None,
                    verification_operation="VERIFY_RECORD_PRESENT",
                    verification_state="PRESENT",
                )
                return req, (observed_state == "PRESENT")
            # If retention window has expired, record should be deleted
            action = "DELETE"

        if action == "DELETE":
            req = PolicyRequirement(
                rule_id=rule_id,
                data_category=cat,
                required_action="DELETE",
                target_state="ABSENT",
                finding_operation="REPORT_REMAINING_RECORD",
                finding_state="PRESENT",
                remediation_operation="DELETE_RECORD",
                remediation_state="ABSENT",
                verification_operation="VERIFY_RECORD_ABSENT",
                verification_state="ABSENT",
            )
            return req, (observed_state == "ABSENT")

        if action == "REDACT":
            req = PolicyRequirement(
                rule_id=rule_id,
                data_category=cat,
                required_action="REDACT",
                target_state="REDACTED",
                finding_operation="REPORT_EXPOSED_PII",
                finding_state="PRESENT",
                remediation_operation="REDACT_RECORD",
                remediation_state="REDACTED",
                verification_operation="VERIFY_RECORD_REDACTED",
                verification_state="REDACTED",
            )
            compliant = observed_state in {"REDACTED", "ABSENT"} and not pii_exposed
            return req, compliant

        if action == "ANONYMIZE":
            req = PolicyRequirement(
                rule_id=rule_id,
                data_category=cat,
                required_action="ANONYMIZE",
                target_state="ANONYMIZED",
                finding_operation="REPORT_EXPOSED_PII",
                finding_state="PRESENT",
                remediation_operation="ANONYMIZE_RECORD",
                remediation_state="ANONYMIZED",
                verification_operation="VERIFY_RECORD_ANONYMIZED",
                verification_state="ANONYMIZED",
            )
            compliant = observed_state in {"ANONYMIZED", "ABSENT"} and not pii_exposed
            return req, compliant

        raise ValueError(f"Unsupported required_action '{action}' for category '{cat}'")
