"""Multi-format evidence extraction and indexing across SQL, JSON, logs, text, PDFs, and activity."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
import json
from pathlib import Path
import re
import sqlite3
from typing import Any

from pypdf import PdfReader

import config
from data_loader import DatasetBundle, parse_iso_timestamp
from identity_resolver import normalize_email, normalize_name, normalize_phone


SYSTEM_DEFAULT_CATEGORY = {
    "account_service": "USER_PROFILE",
    "search_service": "SEARCH_INDEX_ENTRY",
    "cache_service": "CACHE_ENTRY",
    "support_platform": "SUPPORT_MESSAGE",
    "analytics_platform": "ANALYTICS_PROFILE",
    "export_service": "USER_EXPORT",
    "marketing_platform": "MARKETING_PROFILE",
    "email_delivery_service": "EMAIL_DELIVERY_LOG",
    "security_service": "SECURITY_AUDIT_LOG",
    "legal_service": "LEGAL_HOLD_RECORD",
    "backup_service": "BACKUP_ARCHIVE",
    "integration_service": "DATA_FLOW",
    "identity_service": "ACCOUNT_TOMBSTONE",
    "object_storage": "SUPPORT_ATTACHMENT",
}

COLLECTION_TO_CATEGORY = {
    "customer_profiles": "USER_PROFILE",
    "customer_search_documents": "SEARCH_INDEX_ENTRY",
    "customer_analytics_reports": "ANALYTICS_PROFILE",
    "backup_catalog": "BACKUP_ARCHIVE",
    "customer_export_jobs": "USER_EXPORT",
    "connector_configurations": "DATA_FLOW",
    "security_audit_events": "SECURITY_AUDIT_LOG",
    "support_conversations": "SUPPORT_MESSAGE",
    "ticket_attachments": "SUPPORT_ATTACHMENT",
    "retained_order_records": "LEGAL_HOLD_RECORD",
    "deleted_customer_references": "ACCOUNT_TOMBSTONE",
}

COLLECTION_TO_SYSTEM = {
    "customer_profiles": "account_service",
    "customer_search_documents": "search_service",
    "customer_analytics_reports": "analytics_platform",
    "backup_catalog": "backup_service",
    "customer_export_jobs": "export_service",
    "connector_configurations": "integration_service",
    "security_audit_events": "security_service",
    "support_conversations": "support_platform",
    "ticket_attachments": "support_platform",
    "retained_order_records": "legal_service",
    "deleted_customer_references": "identity_service",
}

SYSTEM_ALIAS_MAP = {
    "user_export_store": "export_service",
    "analytics_identity_store": "analytics_platform",
    "account_replication_cluster": "account_service",
    "account_failover_replica": "account_service",
    "archive_service": "security_service",
    "object_store": "export_service",
    "support_replica": "support_platform",
    "profile_service": "account_service",
}

RECORD_TYPE_TO_CATEGORY = {
    "USER_PROFILE": "USER_PROFILE",
    "SECONDARY_IDENTIFIER": "SECONDARY_IDENTIFIER",
    "SEARCH_INDEX_ENTRY": "SEARCH_INDEX_ENTRY",
    "CACHE_ENTRY": "CACHE_ENTRY",
    "SUPPORT_MESSAGE": "SUPPORT_MESSAGE",
    "SUPPORT_ATTACHMENT": "SUPPORT_ATTACHMENT",
    "ANALYTICS_PROFILE": "ANALYTICS_PROFILE",
    "PRODUCT_TELEMETRY": "PRODUCT_TELEMETRY",
    "USER_EXPORT": "USER_EXPORT",
    "MARKETING_PROFILE": "MARKETING_PROFILE",
    "EMAIL_DELIVERY_LOG": "EMAIL_DELIVERY_LOG",
    "SECURITY_AUDIT_LOG": "SECURITY_AUDIT_LOG",
    "LEGAL_HOLD_RECORD": "LEGAL_HOLD_RECORD",
    "BACKUP_ARCHIVE": "BACKUP_ARCHIVE",
    "DATA_FLOW": "DATA_FLOW",
    "ACCOUNT_TOMBSTONE": "ACCOUNT_TOMBSTONE",
}

NULL_STRINGS = {"", "null", "none", "nan", "n/a", "-", "—"}
EMAIL_REGEX = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
USER_ID_REGEX = re.compile(r"\buser_\d+\b")
RESOURCE_ID_REGEX = re.compile(
    r"\b(?:account|search|support|analytics|export|backup|data_flow|audit_record|tombstone|marketing|legal_hold|object|cache)_\d+\b"
)


def _is_present_val(val: Any) -> bool:
    if val is None:
        return False
    text = str(val).strip()
    return text.lower() not in NULL_STRINGS


def _add_subject_value(keys: set[str], names: set[str], value: Any, is_name: bool = False) -> None:
    if not _is_present_val(value):
        return
    text = str(value).strip()
    if is_name:
        names.add(normalize_name(text))
        return
    if "@" in text:
        keys.add(normalize_email(text))
    elif text.startswith("+") or re.fullmatch(r"[\d\s().+-]{7,}", text):
        keys.add(normalize_phone(text))
    elif re.fullmatch(r"[0-9a-fA-F]{64}", text):
        keys.add(text.lower())
    else:
        keys.add(text)


@dataclass
class EvidenceObservation:
    """Normalized factual observation extracted from evidence or system activity."""

    evidence_id: str
    evidence_captured_at: datetime
    observed_at: datetime
    source_kind: str
    system_id: str
    resource_id: str
    data_category: str
    observed_state: str
    pii_exposed: bool = False
    subject_keys: set[str] = field(default_factory=set)
    subject_names: set[str] = field(default_factory=set)
    is_replica_drift: bool = False
    retention_until: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class SnapshotCoverage:
    """Tracks complete table snapshots where absence of an account proves ABSENT."""

    evidence_id: str
    captured_at: datetime
    systems_covered: set[str] = field(default_factory=set)
    present_resources: set[tuple[str, str]] = field(default_factory=set)


class EvidenceStore:
    """In-memory indexed store of all parsed observations and snapshot coverages."""

    def __init__(self) -> None:
        self.observations: list[EvidenceObservation] = []
        self.by_resource: dict[str, list[EvidenceObservation]] = defaultdict(list)
        self.by_subject_key: dict[str, list[EvidenceObservation]] = defaultdict(list)
        self.by_subject_name: dict[str, list[EvidenceObservation]] = defaultdict(list)
        self.snapshot_coverages: list[SnapshotCoverage] = []
        self.activity_rows: list[EvidenceObservation] = []

    def add(self, obs: EvidenceObservation) -> None:
        self.observations.append(obs)
        if obs.resource_id:
            self.by_resource[obs.resource_id].append(obs)
        for k in obs.subject_keys:
            if k:
                self.by_subject_key[k].append(obs)
        for nm in obs.subject_names:
            if nm:
                self.by_subject_name[nm].append(obs)

    def add_coverage(self, cov: SnapshotCoverage) -> None:
        self.snapshot_coverages.append(cov)


class EvidenceRetriever:
    """Extracts and indexes evidence across all files in dataset/evidence/ and system_activity.csv."""

    def __init__(self, bundle: DatasetBundle, dataset_dir: Path | None = None) -> None:
        self.bundle = bundle
        self.dataset_dir = dataset_dir or config.DATASET_DIR

    def build_store(self, extra_observations: list[EvidenceObservation] | None = None) -> EvidenceStore:
        """Parse all manifest evidence files and system activity into an EvidenceStore."""
        store = EvidenceStore()

        for _, row in self.bundle.evidence_files.iterrows():
            file_id = row["file_id"].strip()
            rel_path = row["file_path"].strip()
            captured_at = parse_iso_timestamp(row["captured_at"])
            if captured_at is None:
                continue
            full_path = self.dataset_dir / rel_path
            if not full_path.exists():
                raise FileNotFoundError(f"Manifest file missing on disk: {full_path}")

            ext = full_path.suffix.lower()
            if ext == ".sql":
                self._parse_sql_file(store, file_id, full_path, captured_at)
            elif ext == ".json":
                self._parse_json_file(store, file_id, full_path, captured_at)
            elif ext == ".log":
                self._parse_log_file(store, file_id, full_path, captured_at)
            elif ext == ".txt":
                self._parse_txt_file(store, file_id, full_path, captured_at)
            elif ext == ".pdf":
                self._parse_pdf_file(store, file_id, full_path, captured_at)
            # PNG images are interpreted by evidence_interpreter.py and passed via extra_observations.

        if extra_observations:
            for obs in extra_observations:
                store.add(obs)

        self._parse_system_activity(store)
        return store

    def _parse_sql_file(
        self,
        store: EvidenceStore,
        file_id: str,
        path: Path,
        captured_at: datetime,
    ) -> None:
        sql_text = path.read_text(encoding="utf-8")
        conn = sqlite3.connect(":memory:")
        try:
            conn.executescript(sql_text)
            tables = [
                r[0]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            ]
            name = path.name

            if "customer_accounts_failover_replica" in name:
                cov = SnapshotCoverage(
                    evidence_id=file_id,
                    captured_at=captured_at,
                    systems_covered={"account_service"},
                )
                for tbl in tables:
                    is_replica = "replica" in tbl
                    rows = conn.execute(
                        f"SELECT resource_id, user_id, full_name, email, phone, account_status, updated_at FROM {tbl}"
                    ).fetchall()
                    for rid, uid, full_name, email, phone, status, upd in rows:
                        cov.present_resources.add(("account_service", rid))
                        keys: set[str] = set()
                        names: set[str] = set()
                        _add_subject_value(keys, names, uid)
                        _add_subject_value(keys, names, email)
                        _add_subject_value(keys, names, phone)
                        _add_subject_value(keys, names, full_name, is_name=True)
                        obs_dt = parse_iso_timestamp(upd) or captured_at
                        store.add(
                            EvidenceObservation(
                                evidence_id=file_id,
                                evidence_captured_at=captured_at,
                                observed_at=obs_dt,
                                source_kind="sql",
                                system_id="account_service",
                                resource_id=rid,
                                data_category="USER_PROFILE",
                                observed_state="PRESENT",
                                pii_exposed=any(_is_present_val(v) for v in (full_name, email, phone)),
                                subject_keys=keys,
                                subject_names=names,
                                is_replica_drift=is_replica,
                                details={"table": tbl, "account_status": status},
                            )
                        )
                store.add_coverage(cov)

            elif "customer_search_primary" in name:
                cov = SnapshotCoverage(
                    evidence_id=file_id,
                    captured_at=captured_at,
                    systems_covered={"search_service"},
                )
                for rid, disp, email, src_rid, idx_at in conn.execute(
                    "SELECT resource_id, display_name, email, source_resource_id, indexed_at FROM search_documents_primary"
                ).fetchall():
                    cov.present_resources.add(("search_service", rid))
                    keys = set()
                    names = set()
                    _add_subject_value(keys, names, email)
                    _add_subject_value(keys, names, disp, is_name=True)
                    obs_dt = parse_iso_timestamp(idx_at) or captured_at
                    store.add(
                        EvidenceObservation(
                            evidence_id=file_id,
                            evidence_captured_at=captured_at,
                            observed_at=obs_dt,
                            source_kind="sql",
                            system_id="search_service",
                            resource_id=rid,
                            data_category="SEARCH_INDEX_ENTRY",
                            observed_state="PRESENT",
                            pii_exposed=any(_is_present_val(v) for v in (disp, email)),
                            subject_keys=keys,
                            subject_names=names,
                            details={"source_resource_id": src_rid},
                        )
                    )
                store.add_coverage(cov)

            elif "customer_data_inventory" in name:
                self._parse_inventory_sql(store, conn, file_id, captured_at)

            else:
                # Replica comparison SQL snapshots: customer_data_primary + replica tables
                cov = SnapshotCoverage(
                    evidence_id=file_id,
                    captured_at=captured_at,
                    systems_covered={"account_service"},
                )
                for tbl in tables:
                    is_replica = tbl != "customer_data_primary"
                    rows = conn.execute(
                        f"SELECT resource_id, origin_system, collection_name, record_json, updated_at FROM {tbl}"
                    ).fetchall()
                    for rid, origin_sys, col_name, rec_json_str, upd in rows:
                        rec = json.loads(rec_json_str)
                        obs_dt = parse_iso_timestamp(upd) or captured_at
                        obs = self._observation_from_collection_record(
                            file_id=file_id,
                            captured_at=captured_at,
                            observed_at=obs_dt,
                            source_kind="sql",
                            system_id=origin_sys,
                            collection=col_name,
                            rec=rec,
                            is_replica_drift=is_replica,
                        )
                        if obs:
                            cov.present_resources.add((obs.system_id, obs.resource_id))
                            store.add(obs)
                store.add_coverage(cov)
        finally:
            conn.close()

    def _parse_inventory_sql(
        self,
        store: EvidenceStore,
        conn: sqlite3.Connection,
        file_id: str,
        captured_at: datetime,
    ) -> None:
        cov = SnapshotCoverage(
            evidence_id=file_id,
            captured_at=captured_at,
            systems_covered={"account_service"},
        )
        # 1. customer_profiles
        for rid, cref, fname, email, phone, ehash, status, upd in conn.execute(
            "SELECT resource_id, customer_reference, full_name, email, phone, email_hash, account_status, updated_at FROM customer_profiles"
        ).fetchall():
            cov.present_resources.add(("account_service", rid))
            keys, names = set(), set()
            for v in (cref, email, phone, ehash):
                _add_subject_value(keys, names, v)
            _add_subject_value(keys, names, fname, is_name=True)
            store.add(
                EvidenceObservation(
                    evidence_id=file_id,
                    evidence_captured_at=captured_at,
                    observed_at=parse_iso_timestamp(upd) or captured_at,
                    source_kind="sql",
                    system_id="account_service",
                    resource_id=rid,
                    data_category="USER_PROFILE",
                    observed_state="PRESENT",
                    pii_exposed=any(_is_present_val(v) for v in (fname, email, phone, ehash)),
                    subject_keys=keys,
                    subject_names=names,
                    details={"account_status": status},
                )
            )

        # 2. customer_search_documents
        for rid, cref, dname, email, phone, ehash, idx_name, upd in conn.execute(
            "SELECT resource_id, customer_reference, display_name, email, phone, email_hash, index_name, updated_at FROM customer_search_documents"
        ).fetchall():
            keys, names = set(), set()
            for v in (cref, email, phone, ehash):
                _add_subject_value(keys, names, v)
            _add_subject_value(keys, names, dname, is_name=True)
            store.add(
                EvidenceObservation(
                    evidence_id=file_id,
                    evidence_captured_at=captured_at,
                    observed_at=parse_iso_timestamp(upd) or captured_at,
                    source_kind="sql",
                    system_id="search_service",
                    resource_id=rid,
                    data_category="SEARCH_INDEX_ENTRY",
                    observed_state="PRESENT",
                    pii_exposed=any(_is_present_val(v) for v in (dname, email, phone, ehash)),
                    subject_keys=keys,
                    subject_names=names,
                    details={"index_name": idx_name},
                )
            )

        # 3. customer_analytics_profiles
        for rid, cref, email, phone, ehash, cohort, upd in conn.execute(
            "SELECT resource_id, customer_reference, email, phone, email_hash, audience_cohort, updated_at FROM customer_analytics_profiles"
        ).fetchall():
            keys, names = set(), set()
            for v in (cref, email, phone, ehash):
                _add_subject_value(keys, names, v)
            pii = any(_is_present_val(v) for v in (cref, email, phone, ehash))
            store.add(
                EvidenceObservation(
                    evidence_id=file_id,
                    evidence_captured_at=captured_at,
                    observed_at=parse_iso_timestamp(upd) or captured_at,
                    source_kind="sql",
                    system_id="analytics_platform",
                    resource_id=rid,
                    data_category="ANALYTICS_PROFILE",
                    observed_state="PRESENT" if pii else "ANONYMIZED",
                    pii_exposed=pii,
                    subject_keys=keys,
                    subject_names=names,
                    details={"audience_cohort": cohort},
                )
            )

        # 4. support_records
        for rid, cref, rname, remail, rphone, msg, upd in conn.execute(
            "SELECT resource_id, customer_reference, requester_name, requester_email, requester_phone, message_excerpt, updated_at FROM support_records"
        ).fetchall():
            keys, names = set(), set()
            for v in (cref, remail, rphone):
                _add_subject_value(keys, names, v)
            _add_subject_value(keys, names, rname, is_name=True)
            for em in EMAIL_REGEX.findall(msg or ""):
                _add_subject_value(keys, names, em)
            pii = any(_is_present_val(v) for v in (rname, remail, rphone)) or bool(EMAIL_REGEX.search(msg or ""))
            is_attachment = ".pdf" in (msg or "").lower() or "attachment" in (msg or "").lower()
            cat = "SUPPORT_ATTACHMENT" if is_attachment else "SUPPORT_MESSAGE"
            state = "PRESENT" if (pii or is_attachment) else "REDACTED"
            store.add(
                EvidenceObservation(
                    evidence_id=file_id,
                    evidence_captured_at=captured_at,
                    observed_at=parse_iso_timestamp(upd) or captured_at,
                    source_kind="sql",
                    system_id="support_platform",
                    resource_id=rid,
                    data_category=cat,
                    observed_state=state,
                    pii_exposed=pii,
                    subject_keys=keys,
                    subject_names=names,
                    details={"message_excerpt": msg},
                )
            )

        # 5. customer_exports
        for rid, cref, oemail, ophone, obj_key, upd in conn.execute(
            "SELECT resource_id, customer_reference, owner_email, owner_phone, object_key, updated_at FROM customer_exports"
        ).fetchall():
            keys, names = set(), set()
            for v in (cref, oemail, ophone):
                _add_subject_value(keys, names, v)
            store.add(
                EvidenceObservation(
                    evidence_id=file_id,
                    evidence_captured_at=captured_at,
                    observed_at=parse_iso_timestamp(upd) or captured_at,
                    source_kind="sql",
                    system_id="export_service",
                    resource_id=rid,
                    data_category="USER_EXPORT",
                    observed_state="PRESENT",
                    pii_exposed=True,
                    subject_keys=keys,
                    subject_names=names,
                    details={"object_key": obj_key},
                )
            )

        # 6. connector_subscriptions
        for rid, cref, cemail, cname, enabled, last_status, upd in conn.execute(
            "SELECT resource_id, customer_reference, customer_email, connector_name, enabled, last_delivery_status, updated_at FROM connector_subscriptions"
        ).fetchall():
            keys, names = set(), set()
            for v in (cref, cemail):
                _add_subject_value(keys, names, v)
            is_enabled = bool(int(enabled))
            store.add(
                EvidenceObservation(
                    evidence_id=file_id,
                    evidence_captured_at=captured_at,
                    observed_at=parse_iso_timestamp(upd) or captured_at,
                    source_kind="sql",
                    system_id="integration_service",
                    resource_id=rid,
                    data_category="DATA_FLOW",
                    observed_state="ACTIVE" if is_enabled else "DISABLED",
                    pii_exposed=False,
                    subject_keys=keys,
                    subject_names=names,
                    details={"connector_name": cname, "last_delivery_status": last_status},
                )
            )

        # 7. backup_restore_entries
        for rid, cref, cemail, arch_key, restore_allowed, upd in conn.execute(
            "SELECT resource_id, customer_reference, customer_email, archive_key, restore_allowed, updated_at FROM backup_restore_entries"
        ).fetchall():
            keys, names = set(), set()
            for v in (cref, cemail):
                _add_subject_value(keys, names, v)
            allowed = bool(int(restore_allowed))
            store.add(
                EvidenceObservation(
                    evidence_id=file_id,
                    evidence_captured_at=captured_at,
                    observed_at=parse_iso_timestamp(upd) or captured_at,
                    source_kind="sql",
                    system_id="backup_service",
                    resource_id=rid,
                    data_category="BACKUP_ARCHIVE",
                    observed_state="ACTIVE" if allowed else "BLOCKED",
                    pii_exposed=False,
                    subject_keys=keys,
                    subject_names=names,
                    details={"archive_key": arch_key},
                )
            )

        # 8. security_audit_records
        for rid, sref, ecode, ret_until, upd in conn.execute(
            "SELECT resource_id, subject_reference, event_code, retention_until, updated_at FROM security_audit_records"
        ).fetchall():
            keys, names = set(), set()
            _add_subject_value(keys, names, sref)
            store.add(
                EvidenceObservation(
                    evidence_id=file_id,
                    evidence_captured_at=captured_at,
                    observed_at=parse_iso_timestamp(upd) or captured_at,
                    source_kind="sql",
                    system_id="security_service",
                    resource_id=rid,
                    data_category="SECURITY_AUDIT_LOG",
                    observed_state="PRESENT",
                    pii_exposed=False,
                    subject_keys=keys,
                    subject_names=names,
                    retention_until=ret_until,
                    details={"event_code": ecode},
                )
            )
        store.add_coverage(cov)

    def _observation_from_collection_record(
        self,
        file_id: str,
        captured_at: datetime,
        observed_at: datetime,
        source_kind: str,
        system_id: str,
        collection: str,
        rec: dict[str, Any],
        is_replica_drift: bool = False,
    ) -> EvidenceObservation | None:
        if collection == "operational_record_history":
            return self._observation_from_manifest_record(file_id, captured_at, source_kind, rec)

        system_id = COLLECTION_TO_SYSTEM.get(collection, SYSTEM_ALIAS_MAP.get(system_id, system_id))
        rid = str(rec.get("resource_id") or "").strip()
        if not rid:
            return None
        cat = COLLECTION_TO_CATEGORY.get(collection, SYSTEM_DEFAULT_CATEGORY.get(system_id, "USER_PROFILE"))
        keys, names = set(), set()

        if collection == "customer_profiles":
            for k in ("customer_reference", "user_id", "email", "phone", "email_hash"):
                _add_subject_value(keys, names, rec.get(k))
            _add_subject_value(keys, names, rec.get("full_name"), is_name=True)
            pii = any(_is_present_val(rec.get(k)) for k in ("full_name", "email", "phone", "email_hash"))
            return EvidenceObservation(
                evidence_id=file_id,
                evidence_captured_at=captured_at,
                observed_at=observed_at,
                source_kind=source_kind,
                system_id=system_id,
                resource_id=rid,
                data_category=cat,
                observed_state="PRESENT",
                pii_exposed=pii,
                subject_keys=keys,
                subject_names=names,
                is_replica_drift=is_replica_drift,
                details={"account_status": rec.get("account_status")},
            )

        if collection == "customer_search_documents":
            doc = rec.get("document") if isinstance(rec.get("document"), dict) else rec
            for k in ("customer_reference", "user_id", "email", "phone", "email_hash"):
                _add_subject_value(keys, names, doc.get(k))
            _add_subject_value(keys, names, doc.get("display_name"), is_name=True)
            pii = any(_is_present_val(doc.get(k)) for k in ("display_name", "email", "phone", "email_hash"))
            return EvidenceObservation(
                evidence_id=file_id,
                evidence_captured_at=captured_at,
                observed_at=observed_at,
                source_kind=source_kind,
                system_id=system_id,
                resource_id=rid,
                data_category=cat,
                observed_state="PRESENT",
                pii_exposed=pii,
                subject_keys=keys,
                subject_names=names,
                is_replica_drift=is_replica_drift,
            )

        if collection == "customer_analytics_reports":
            for k in ("user_id", "customer_reference", "email", "phone", "email_hash"):
                _add_subject_value(keys, names, rec.get(k))
            pii = any(_is_present_val(rec.get(k)) for k in ("user_id", "customer_reference", "email", "phone", "email_hash"))
            return EvidenceObservation(
                evidence_id=file_id,
                evidence_captured_at=captured_at,
                observed_at=observed_at,
                source_kind=source_kind,
                system_id=system_id,
                resource_id=rid,
                data_category=cat,
                observed_state="PRESENT" if pii else "ANONYMIZED",
                pii_exposed=pii,
                subject_keys=keys,
                subject_names=names,
                is_replica_drift=is_replica_drift,
            )

        if collection == "backup_catalog":
            for k in ("subject_reference", "customer_reference", "customer_email", "email"):
                _add_subject_value(keys, names, rec.get(k))
            allowed = bool(rec.get("restore_allowed", True))
            return EvidenceObservation(
                evidence_id=file_id,
                evidence_captured_at=captured_at,
                observed_at=observed_at,
                source_kind=source_kind,
                system_id=system_id,
                resource_id=rid,
                data_category=cat,
                observed_state="ACTIVE" if allowed else "BLOCKED",
                pii_exposed=False,
                subject_keys=keys,
                subject_names=names,
                is_replica_drift=is_replica_drift,
            )

        if collection == "connector_configurations":
            for k in ("subject_selector", "customer_reference", "customer_email", "email"):
                _add_subject_value(keys, names, rec.get(k))
            enabled = bool(rec.get("enabled", True))
            return EvidenceObservation(
                evidence_id=file_id,
                evidence_captured_at=captured_at,
                observed_at=observed_at,
                source_kind=source_kind,
                system_id=system_id,
                resource_id=rid,
                data_category=cat,
                observed_state="ACTIVE" if enabled else "DISABLED",
                pii_exposed=False,
                subject_keys=keys,
                subject_names=names,
                is_replica_drift=is_replica_drift,
            )

        if collection == "customer_export_jobs":
            for k in ("owner_email", "owner_phone", "customer_reference", "user_id"):
                _add_subject_value(keys, names, rec.get(k))
            avail = rec.get("download_available", True)
            return EvidenceObservation(
                evidence_id=file_id,
                evidence_captured_at=captured_at,
                observed_at=observed_at,
                source_kind=source_kind,
                system_id=system_id,
                resource_id=rid,
                data_category=cat,
                observed_state="PRESENT" if avail else "ABSENT",
                pii_exposed=bool(avail),
                subject_keys=keys,
                subject_names=names,
                is_replica_drift=is_replica_drift,
            )

        if collection == "support_conversations":
            for k in ("subject_reference", "customer_reference", "requester_email", "requester_phone"):
                _add_subject_value(keys, names, rec.get(k))
            _add_subject_value(keys, names, rec.get("requester_name"), is_name=True)
            msg = str(rec.get("message_text") or "")
            for em in EMAIL_REGEX.findall(msg):
                _add_subject_value(keys, names, em)
            redacted_msg = msg.strip() in {"[REDACTED]", ""}
            pii = (not redacted_msg) or any(
                _is_present_val(rec.get(k)) for k in ("requester_name", "requester_email", "requester_phone")
            )
            return EvidenceObservation(
                evidence_id=file_id,
                evidence_captured_at=captured_at,
                observed_at=observed_at,
                source_kind=source_kind,
                system_id=system_id,
                resource_id=rid,
                data_category=cat,
                observed_state="PRESENT" if pii else "REDACTED",
                pii_exposed=pii,
                subject_keys=keys,
                subject_names=names,
                is_replica_drift=is_replica_drift,
                details={"message_text": msg},
            )

        if collection == "ticket_attachments":
            for k in ("uploaded_by", "subject_reference", "customer_reference", "email"):
                _add_subject_value(keys, names, rec.get(k))
            return EvidenceObservation(
                evidence_id=file_id,
                evidence_captured_at=captured_at,
                observed_at=observed_at,
                source_kind=source_kind,
                system_id=system_id,
                resource_id=rid,
                data_category="SUPPORT_ATTACHMENT",
                observed_state="PRESENT",
                pii_exposed=True,
                subject_keys=keys,
                subject_names=names,
                is_replica_drift=is_replica_drift,
                details={"file_name": rec.get("file_name")},
            )

        if collection == "security_audit_events":
            _add_subject_value(keys, names, rec.get("subject_reference"))
            return EvidenceObservation(
                evidence_id=file_id,
                evidence_captured_at=captured_at,
                observed_at=observed_at,
                source_kind=source_kind,
                system_id=system_id,
                resource_id=rid,
                data_category="SECURITY_AUDIT_LOG",
                observed_state="PRESENT",
                pii_exposed=False,
                subject_keys=keys,
                subject_names=names,
                retention_until=rec.get("retention_until"),
                is_replica_drift=is_replica_drift,
            )

        if collection == "retained_order_records":
            _add_subject_value(keys, names, rec.get("subject_reference"))
            return EvidenceObservation(
                evidence_id=file_id,
                evidence_captured_at=captured_at,
                observed_at=observed_at,
                source_kind=source_kind,
                system_id=system_id,
                resource_id=rid,
                data_category="LEGAL_HOLD_RECORD",
                observed_state="PRESENT",
                pii_exposed=False,
                subject_keys=keys,
                subject_names=names,
                retention_until=rec.get("retained_until"),
                is_replica_drift=is_replica_drift,
            )

        if collection == "deleted_customer_references":
            _add_subject_value(keys, names, rec.get("subject_reference"))
            for k in ("email", "phone", "email_hash"):
                _add_subject_value(keys, names, rec.get(k))
            _add_subject_value(keys, names, rec.get("name"), is_name=True)
            pii = any(_is_present_val(rec.get(k)) for k in ("name", "email", "phone", "email_hash"))
            return EvidenceObservation(
                evidence_id=file_id,
                evidence_captured_at=captured_at,
                observed_at=observed_at,
                source_kind=source_kind,
                system_id=system_id,
                resource_id=rid,
                data_category="ACCOUNT_TOMBSTONE",
                observed_state="PRESENT" if pii else "REDACTED",
                pii_exposed=pii,
                subject_keys=keys,
                subject_names=names,
                is_replica_drift=is_replica_drift,
            )

        return None

    def _observation_from_manifest_record(
        self,
        file_id: str,
        captured_at: datetime,
        source_kind: str,
        rec: dict[str, Any],
    ) -> EvidenceObservation | None:
        rid = str(rec.get("resource_id") or "").strip()
        sys_id = str(rec.get("system") or "").strip()
        if not rid or not sys_id:
            return None
        rec_type = str(rec.get("record_type") or "").strip()
        cat = RECORD_TYPE_TO_CATEGORY.get(rec_type, SYSTEM_DEFAULT_CATEGORY.get(sys_id, "USER_PROFILE"))
        result = str(rec.get("result") or "").strip().upper()
        obs_dt = parse_iso_timestamp(rec.get("recorded_at")) or captured_at
        keys, names = set(), set()
        _add_subject_value(keys, names, rec.get("subject_reference") or rec.get("lookup_value"))

        if result == "NOT_FOUND":
            state = "ABSENT"
            pii = False
        elif result == "FOUND":
            state = "PRESENT"
            pii = cat not in {"SECURITY_AUDIT_LOG", "LEGAL_HOLD_RECORD"}
        elif result == "REDACTED":
            state = "REDACTED"
            pii = False
        elif result == "ANONYMIZED":
            state = "ANONYMIZED"
            pii = False
        elif result == "DISABLED":
            state = "DISABLED"
            pii = False
        elif result == "BLOCKED":
            state = "BLOCKED"
            pii = False
        elif result == "ACTIVE":
            state = "ACTIVE"
            pii = False
        else:
            state = "PRESENT"
            pii = False

        return EvidenceObservation(
            evidence_id=file_id,
            evidence_captured_at=captured_at,
            observed_at=obs_dt,
            source_kind=source_kind,
            system_id=sys_id,
            resource_id=rid,
            data_category=cat,
            observed_state=state,
            pii_exposed=pii,
            subject_keys=keys,
            subject_names=names,
        )

    def _parse_json_file(
        self,
        store: EvidenceStore,
        file_id: str,
        path: Path,
        captured_at: datetime,
    ) -> None:
        data = json.loads(path.read_text(encoding="utf-8"))

        if "snapshots" in data:
            cov = SnapshotCoverage(
                evidence_id=file_id,
                captured_at=captured_at,
            )
            for snap in data.get("snapshots", []):
                sys_id = str(snap.get("data_store") or "").strip()
                col = str(snap.get("collection") or "").strip()
                norm_sys = COLLECTION_TO_SYSTEM.get(col, SYSTEM_ALIAS_MAP.get(sys_id, sys_id))
                if col == "customer_profiles":
                    cov.systems_covered.add("account_service")
                snap_dt = parse_iso_timestamp(snap.get("captured_at")) or captured_at
                for rec in snap.get("records", []):
                    obs = self._observation_from_collection_record(
                        file_id=file_id,
                        captured_at=captured_at,
                        observed_at=snap_dt,
                        source_kind="json",
                        system_id=norm_sys,
                        collection=col,
                        rec=rec,
                    )
                    if obs:
                        cov.present_resources.add((obs.system_id, obs.resource_id))
                        store.add(obs)
            if cov.systems_covered:
                store.add_coverage(cov)
            return

        if "service_exports" in data:
            self._parse_service_resource_export(store, file_id, data, captured_at)
            return

        if "records" in data:
            col = str(data.get("collection") or "").strip()
            src = str(data.get("source") or data.get("origin") or "").strip()
            rec_dt = parse_iso_timestamp(data.get("captured_at") or data.get("exported_at")) or captured_at
            for rec in data.get("records", []):
                if "system" in rec and "record_type" in rec:
                    obs = self._observation_from_manifest_record(file_id, captured_at, "json", rec)
                else:
                    obs = self._observation_from_collection_record(
                        file_id=file_id,
                        captured_at=captured_at,
                        observed_at=rec_dt,
                        source_kind="json",
                        system_id=src,
                        collection=col,
                        rec=rec,
                    )
                if obs:
                    store.add(obs)

    def _parse_service_resource_export(
        self,
        store: EvidenceStore,
        file_id: str,
        data: dict[str, Any],
        captured_at: datetime,
    ) -> None:
        svc_exports = data.get("service_exports", {})

        # account_service.profile_lookups
        for item in svc_exports.get("account_service", {}).get("profile_lookups", []):
            rid = item.get("resource_id", "")
            obs_dt = parse_iso_timestamp(item.get("observed_at")) or captured_at
            prof = item.get("profile")
            status_code = item.get("status_code")
            keys, names = set(), set()
            if isinstance(prof, dict):
                for k in ("customer_reference", "email", "phone", "email_hash"):
                    _add_subject_value(keys, names, prof.get(k))
                _add_subject_value(keys, names, prof.get("full_name"), is_name=True)
                pii = any(_is_present_val(prof.get(k)) for k in ("full_name", "email", "phone", "email_hash"))
            else:
                pii = False
            state = "ABSENT" if status_code == 404 or prof is None else "PRESENT"
            store.add(
                EvidenceObservation(
                    evidence_id=file_id,
                    evidence_captured_at=captured_at,
                    observed_at=obs_dt,
                    source_kind="json",
                    system_id="account_service",
                    resource_id=rid,
                    data_category="USER_PROFILE",
                    observed_state=state,
                    pii_exposed=pii,
                    subject_keys=keys,
                    subject_names=names,
                )
            )

        # analytics_platform.profiles
        for item in svc_exports.get("analytics_platform", {}).get("profiles", []):
            rid = item.get("resource_id", "")
            obs_dt = parse_iso_timestamp(item.get("observed_at")) or captured_at
            keys, names = set(), set()
            for k in ("customer_reference", "user_id", "email", "phone", "email_hash"):
                _add_subject_value(keys, names, item.get(k))
            pii = any(_is_present_val(item.get(k)) for k in ("customer_reference", "user_id", "email", "phone", "email_hash"))
            store.add(
                EvidenceObservation(
                    evidence_id=file_id,
                    evidence_captured_at=captured_at,
                    observed_at=obs_dt,
                    source_kind="json",
                    system_id="analytics_platform",
                    resource_id=rid,
                    data_category="ANALYTICS_PROFILE",
                    observed_state="PRESENT" if pii else "ANONYMIZED",
                    pii_exposed=pii,
                    subject_keys=keys,
                    subject_names=names,
                )
            )

        # backup_service.restore_entries
        for item in svc_exports.get("backup_service", {}).get("restore_entries", []):
            rid = item.get("resource_id", "")
            obs_dt = parse_iso_timestamp(item.get("observed_at")) or captured_at
            keys, names = set(), set()
            for k in ("customer_reference", "customer_email"):
                _add_subject_value(keys, names, item.get(k))
            allowed = bool(item.get("restore_allowed", True))
            store.add(
                EvidenceObservation(
                    evidence_id=file_id,
                    evidence_captured_at=captured_at,
                    observed_at=obs_dt,
                    source_kind="json",
                    system_id="backup_service",
                    resource_id=rid,
                    data_category="BACKUP_ARCHIVE",
                    observed_state="ACTIVE" if allowed else "BLOCKED",
                    subject_keys=keys,
                    subject_names=names,
                )
            )

        # integration_service.connectors
        for item in svc_exports.get("integration_service", {}).get("connectors", []):
            rid = item.get("resource_id", "")
            obs_dt = parse_iso_timestamp(item.get("observed_at")) or captured_at
            keys, names = set(), set()
            for k in ("customer_reference", "customer_email"):
                _add_subject_value(keys, names, item.get(k))
            enabled = bool(item.get("enabled", True))
            store.add(
                EvidenceObservation(
                    evidence_id=file_id,
                    evidence_captured_at=captured_at,
                    observed_at=obs_dt,
                    source_kind="json",
                    system_id="integration_service",
                    resource_id=rid,
                    data_category="DATA_FLOW",
                    observed_state="ACTIVE" if enabled else "DISABLED",
                    subject_keys=keys,
                    subject_names=names,
                )
            )

        # export_service.exports
        for item in svc_exports.get("export_service", {}).get("exports", []):
            rid = item.get("resource_id", "")
            obs_dt = parse_iso_timestamp(item.get("observed_at")) or captured_at
            keys, names = set(), set()
            for k in ("customer_reference", "owner_email", "owner_phone"):
                _add_subject_value(keys, names, item.get(k))
            avail = item.get("download_available", True)
            store.add(
                EvidenceObservation(
                    evidence_id=file_id,
                    evidence_captured_at=captured_at,
                    observed_at=obs_dt,
                    source_kind="json",
                    system_id="export_service",
                    resource_id=rid,
                    data_category="USER_EXPORT",
                    observed_state="PRESENT" if avail else "ABSENT",
                    pii_exposed=bool(avail),
                    subject_keys=keys,
                    subject_names=names,
                )
            )

        # search_service.index_queries
        for item in svc_exports.get("search_service", {}).get("index_queries", []):
            obs_dt = parse_iso_timestamp(item.get("observed_at")) or captured_at
            hits = item.get("hits", {})
            docs = hits.get("documents", []) if isinstance(hits, dict) else []
            for doc in docs:
                rid = doc.get("resource_id", "")
                if not rid:
                    continue
                keys, names = set(), set()
                for k in ("customer_reference", "email", "phone", "email_hash"):
                    _add_subject_value(keys, names, doc.get(k))
                _add_subject_value(keys, names, doc.get("display_name"), is_name=True)
                pii = any(_is_present_val(doc.get(k)) for k in ("display_name", "email", "phone", "email_hash"))
                store.add(
                    EvidenceObservation(
                        evidence_id=file_id,
                        evidence_captured_at=captured_at,
                        observed_at=obs_dt,
                        source_kind="json",
                        system_id="search_service",
                        resource_id=rid,
                        data_category="SEARCH_INDEX_ENTRY",
                        observed_state="PRESENT",
                        pii_exposed=pii,
                        subject_keys=keys,
                        subject_names=names,
                    )
                )

        # security_service.audit_records
        for item in svc_exports.get("security_service", {}).get("audit_records", []):
            rid = item.get("resource_id", "")
            obs_dt = parse_iso_timestamp(item.get("observed_at")) or captured_at
            keys, names = set(), set()
            _add_subject_value(keys, names, item.get("subject_reference"))
            store.add(
                EvidenceObservation(
                    evidence_id=file_id,
                    evidence_captured_at=captured_at,
                    observed_at=obs_dt,
                    source_kind="json",
                    system_id="security_service",
                    resource_id=rid,
                    data_category="SECURITY_AUDIT_LOG",
                    observed_state="PRESENT",
                    subject_keys=keys,
                    subject_names=names,
                    retention_until=item.get("retention_until"),
                )
            )

        # support_platform.tickets
        for item in svc_exports.get("support_platform", {}).get("tickets", []):
            rid = item.get("resource_id", "")
            obs_dt = parse_iso_timestamp(item.get("observed_at")) or captured_at
            keys, names = set(), set()
            for k in ("customer_reference", "requester_email", "requester_phone"):
                _add_subject_value(keys, names, item.get(k))
            _add_subject_value(keys, names, item.get("requester_name"), is_name=True)
            msg = str(item.get("message_excerpt") or "")
            for em in EMAIL_REGEX.findall(msg):
                _add_subject_value(keys, names, em)
            pii = any(_is_present_val(item.get(k)) for k in ("requester_name", "requester_email", "requester_phone")) or bool(
                EMAIL_REGEX.search(msg)
            )
            store.add(
                EvidenceObservation(
                    evidence_id=file_id,
                    evidence_captured_at=captured_at,
                    observed_at=obs_dt,
                    source_kind="json",
                    system_id="support_platform",
                    resource_id=rid,
                    data_category="SUPPORT_MESSAGE",
                    observed_state="PRESENT" if pii else "REDACTED",
                    pii_exposed=pii,
                    subject_keys=keys,
                    subject_names=names,
                )
            )

    def _parse_txt_file(
        self,
        store: EvidenceStore,
        file_id: str,
        path: Path,
        captured_at: datetime,
    ) -> None:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line.startswith("- "):
                continue
            parts = [p.strip() for p in line[2:].split("|")]
            if len(parts) < 6:
                continue
            ts_str, sys_id, rid, rec_type, status, subj = parts[:6]
            obs_dt = parse_iso_timestamp(ts_str) or captured_at
            cat = RECORD_TYPE_TO_CATEGORY.get(rec_type, SYSTEM_DEFAULT_CATEGORY.get(sys_id, "USER_PROFILE"))
            keys, names = set(), set()
            if "no direct identifier" not in subj.lower():
                _add_subject_value(keys, names, subj)

            st_up = status.upper()
            if st_up == "NOT_FOUND":
                state, pii = "ABSENT", False
            elif st_up == "IDENTIFIABLE":
                state, pii = "PRESENT", True
            elif st_up == "FOUND":
                state = "PRESENT"
                pii = cat not in {"SECURITY_AUDIT_LOG", "LEGAL_HOLD_RECORD"}
            elif st_up in {"REDACTED", "ANONYMIZED", "DISABLED", "BLOCKED", "ACTIVE"}:
                state, pii = st_up, False
            else:
                state, pii = "PRESENT", False

            store.add(
                EvidenceObservation(
                    evidence_id=file_id,
                    evidence_captured_at=captured_at,
                    observed_at=obs_dt,
                    source_kind="txt",
                    system_id=sys_id,
                    resource_id=rid,
                    data_category=cat,
                    observed_state=state,
                    pii_exposed=pii,
                    subject_keys=keys,
                    subject_names=names,
                )
            )

    def _parse_log_file(
        self,
        store: EvidenceStore,
        file_id: str,
        path: Path,
        captured_at: datetime,
    ) -> None:
        # Collect trace-level subject hints so *_started lines enrich *_completed lines
        trace_keys: dict[str, set[str]] = defaultdict(set)
        trace_names: dict[str, set[str]] = defaultdict(set)
        parsed_records: list[dict[str, Any]] = []

        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            rec = self._parse_single_log_line(line)
            if not rec:
                continue
            parsed_records.append(rec)
            tr = rec.get("trace_id") or rec.get("requestId")
            if tr:
                for key_field in (
                    "lookup_key",
                    "subject_key",
                    "scan_key",
                    "subject_ref",
                    "subject_reference",
                    "match_key",
                    "correlation_key",
                    "customer_reference",
                    "customer_email",
                    "email",
                    "owner_email",
                    "requester_email",
                    "requester_phone",
                    "matched_value",
                ):
                    _add_subject_value(trace_keys[tr], trace_names[tr], rec.get(key_field))
                _add_subject_value(trace_keys[tr], trace_names[tr], rec.get("requester_name"), is_name=True)

        for rec in parsed_records:
            event = str(rec.get("event") or "")
            if event.endswith("_started") or event in {
                "connection_acquired",
                "dependency_retry",
                "dependency_recovered",
                "cache_lookup",
                "export_started",
                "export_completed",
                "batch_started",
                "checkpoint_saved",
                "consumer_lag",
                "cache_refresh",
                "lease_extended",
                "lease_renewed",
                "delivery_abandoned",
                "certificate_checked",
                "disk_latency",
                "timer_tick",
                "pool_sample",
                "connection_pool_pressure",
                "properties_reloaded",
                "telemetry_flushed",
                "flag_snapshot_loaded",
                "slow_call_rate",
                "thumbnail_failed",
            }:
                continue

            rid = str(rec.get("resource_id") or "").strip()
            if not rid:
                continue
            sys_id = str(rec.get("system") or rec.get("service") or "").strip()
            if sys_id in {"support_replica"}:
                sys_id = "support_platform"
            if sys_id == "profile_service":
                sys_id = "account_service"
            if not sys_id or sys_id in {"downstream_delivery_service", "search_index_service"}:
                # Diagnostic record_lookup lines carry explicit `system="..."`
                sys_id = str(rec.get("system") or sys_id)
            if not sys_id:
                continue

            obs_dt = parse_iso_timestamp(rec.get("_ts")) or captured_at
            tr = rec.get("trace_id") or rec.get("requestId")
            keys = set(trace_keys.get(tr, set())) if tr else set()
            names = set(trace_names.get(tr, set())) if tr else set()
            for key_field in (
                "subject_reference",
                "subject_ref",
                "customer_reference",
                "customer_email",
                "email",
                "owner_email",
                "requester_email",
                "requester_phone",
                "correlation_key",
                "matched_value",
                "lookup_key",
            ):
                _add_subject_value(keys, names, rec.get(key_field))
            _add_subject_value(keys, names, rec.get("requester_name"), is_name=True)

            obs = self._interpret_log_event(file_id, captured_at, obs_dt, sys_id, rid, event, rec, keys, names)
            if obs:
                store.add(obs)

    def _parse_single_log_line(self, line: str) -> dict[str, Any] | None:
        m_ts = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)\s+(.*)$", line)
        if not m_ts:
            return None
        ts, rest = m_ts.group(1), m_ts.group(2).strip()
        rec: dict[str, Any] = {"_ts": ts}

        # JSON-lines structured log
        if rest.startswith("{"):
            try:
                obj = json.loads(rest)
                obj["_ts"] = ts
                return obj
            except json.JSONDecodeError:
                return None

        # cloud_runtime_export: requestId=... level=... function=... message="..."
        m_cloud = re.match(r'^requestId=(\S+)\s+level=\S+\s+function=(\S+)\s+message="(.*)"$', rest)
        if m_cloud:
            rec["requestId"] = m_cloud.group(1)
            rec["service"] = m_cloud.group(2)
            inner = m_cloud.group(3).replace('\\"', '"')
            self._extract_kv_pairs(inner, rec)
            return rec

        # pipe-delimited operations_stream
        if " | " in rest:
            parts = [p.strip() for p in rest.lstrip("| ").split("|")]
            if len(parts) >= 5:
                rec["service"] = parts[1]
                rec["trace_id"] = parts[2]
                rec["event"] = parts[3]
                self._extract_kv_pairs(parts[4], rec)
                return rec

        # bracketed application_trace: [LEVEL] [service] [trace_or_inst] event_name: k=v...
        m_br = re.match(r"^\[[^\]]+\]\s+\[([^\]]+)\]\s+\[([^\]]+)\]\s+([A-Za-z0-9_]+):\s+(.*)$", rest)
        if m_br:
            rec["service"] = m_br.group(1)
            rec["trace_id"] = m_br.group(2)
            rec["event"] = m_br.group(3)
            self._extract_kv_pairs(m_br.group(4), rec)
            return rec

        # syslog RFC5424: <pri>1 node service trace - - level=...
        m_sys = re.match(r"^<\d+>\d+\s+\S+\s+(\S+)\s+(\S+)\s+-\s+-\s+(.*)$", rest)
        if m_sys:
            rec["service"] = m_sys.group(1)
            rec["trace_id"] = m_sys.group(2)
            self._extract_kv_pairs(m_sys.group(3), rec)
            return rec

        # standard key=value log
        self._extract_kv_pairs(rest, rec)
        return rec

    def _extract_kv_pairs(self, text: str, target: dict[str, Any]) -> None:
        for m in re.finditer(r'([A-Za-z0-9_]+)=("([^"]*)"|(\S+))', text):
            k = m.group(1)
            v = m.group(3) if m.group(3) is not None else m.group(4)
            target[k] = v

    def _interpret_log_event(
        self,
        file_id: str,
        captured_at: datetime,
        obs_dt: datetime,
        sys_id: str,
        rid: str,
        event: str,
        rec: dict[str, Any],
        keys: set[str],
        names: set[str],
    ) -> EvidenceObservation | None:
        cat = SYSTEM_DEFAULT_CATEGORY.get(sys_id, "USER_PROFILE")
        if event == "record_lookup":
            rec_type = str(rec.get("record_type") or "")
            cat = RECORD_TYPE_TO_CATEGORY.get(rec_type, cat)
            res = str(rec.get("result") or "").upper()
            state = "ABSENT" if res == "NOT_FOUND" else "PRESENT"
            pii = state == "PRESENT" and cat not in {"SECURITY_AUDIT_LOG", "LEGAL_HOLD_RECORD"}
            return EvidenceObservation(
                evidence_id=file_id,
                evidence_captured_at=captured_at,
                observed_at=obs_dt,
                source_kind="log",
                system_id=sys_id,
                resource_id=rid,
                data_category=cat,
                observed_state=state,
                pii_exposed=pii,
                subject_keys=keys,
                subject_names=names,
            )

        if event == "profile_lookup_completed":
            rows = str(rec.get("rows") or "")
            status = str(rec.get("http_status") or "")
            absent = rows == "0" or status == "404"
            return EvidenceObservation(
                evidence_id=file_id,
                evidence_captured_at=captured_at,
                observed_at=obs_dt,
                source_kind="log",
                system_id="account_service",
                resource_id=rid,
                data_category="USER_PROFILE",
                observed_state="ABSENT" if absent else "PRESENT",
                pii_exposed=not absent,
                subject_keys=keys,
                subject_names=names,
            )

        if event == "index_query_completed":
            res = str(rec.get("result") or "").lower()
            hits = str(rec.get("total_hits") or "")
            absent = res == "miss" or hits == "0"
            return EvidenceObservation(
                evidence_id=file_id,
                evidence_captured_at=captured_at,
                observed_at=obs_dt,
                source_kind="log",
                system_id="search_service",
                resource_id=rid,
                data_category="SEARCH_INDEX_ENTRY",
                observed_state="ABSENT" if absent else "PRESENT",
                pii_exposed=not absent,
                subject_keys=keys,
                subject_names=names,
            )

        if event in {"message_pii_scan", "attachment_pii_scan", "message_read", "support_ticket_read_completed", "contact_query_completed", "deletion_marker_check"}:
            if event == "attachment_pii_scan":
                return EvidenceObservation(
                    evidence_id=file_id,
                    evidence_captured_at=captured_at,
                    observed_at=obs_dt,
                    source_kind="log",
                    system_id="support_platform",
                    resource_id=rid,
                    data_category="SUPPORT_ATTACHMENT",
                    observed_state="PRESENT",
                    pii_exposed=True,
                    subject_keys=keys,
                    subject_names=names,
                )
            if event == "message_pii_scan":
                return EvidenceObservation(
                    evidence_id=file_id,
                    evidence_captured_at=captured_at,
                    observed_at=obs_dt,
                    source_kind="log",
                    system_id="support_platform",
                    resource_id=rid,
                    data_category="SUPPORT_MESSAGE",
                    observed_state="PRESENT",
                    pii_exposed=True,
                    subject_keys=keys,
                    subject_names=names,
                )
            if event == "message_read":
                msg = str(rec.get("message_text") or "")
                redacted = msg.strip() in {"[REDACTED]", ""}
                return EvidenceObservation(
                    evidence_id=file_id,
                    evidence_captured_at=captured_at,
                    observed_at=obs_dt,
                    source_kind="log",
                    system_id="support_platform",
                    resource_id=rid,
                    data_category="SUPPORT_MESSAGE",
                    observed_state="REDACTED" if redacted else "PRESENT",
                    pii_exposed=not redacted,
                    subject_keys=keys,
                    subject_names=names,
                )
            if event == "support_ticket_read_completed":
                pii = any(
                    _is_present_val(rec.get(k))
                    for k in ("requester_name", "requester_email", "requester_phone")
                )
                return EvidenceObservation(
                    evidence_id=file_id,
                    evidence_captured_at=captured_at,
                    observed_at=obs_dt,
                    source_kind="log",
                    system_id="support_platform",
                    resource_id=rid,
                    data_category="SUPPORT_MESSAGE",
                    observed_state="PRESENT" if pii else "REDACTED",
                    pii_exposed=pii,
                    subject_keys=keys,
                    subject_names=names,
                )
            # contact_query_completed / deletion_marker_check (support_replica.log)
            rows = str(rec.get("rows") or "1")
            absent = rows == "0"
            return EvidenceObservation(
                evidence_id=file_id,
                evidence_captured_at=captured_at,
                observed_at=obs_dt,
                source_kind="log",
                system_id="support_platform",
                resource_id=rid,
                data_category="SECONDARY_IDENTIFIER",
                observed_state="ABSENT" if absent else "PRESENT",
                pii_exposed=not absent,
                subject_keys=keys,
                subject_names=names,
                is_replica_drift=True,
                details={"event": event, "source": rec.get("source")},
            )

        if event in {"analytics_identity_scan", "analytics_profile_read", "analytics_profile_read_completed", "contact_lookup_completed"}:
            if event == "analytics_identity_scan":
                return EvidenceObservation(
                    evidence_id=file_id,
                    evidence_captured_at=captured_at,
                    observed_at=obs_dt,
                    source_kind="log",
                    system_id="analytics_platform",
                    resource_id=rid,
                    data_category="ANALYTICS_PROFILE",
                    observed_state="PRESENT",
                    pii_exposed=True,
                    subject_keys=keys,
                    subject_names=names,
                )
            if event == "contact_lookup_completed":
                rows = str(rec.get("rows") or "0")
                present = rows != "0"
                return EvidenceObservation(
                    evidence_id=file_id,
                    evidence_captured_at=captured_at,
                    observed_at=obs_dt,
                    source_kind="log",
                    system_id="analytics_platform",
                    resource_id=rid,
                    data_category="MARKETING_PROFILE" if rec.get("email_opt_in") is not None else "ANALYTICS_PROFILE",
                    observed_state="PRESENT" if present else "ABSENT",
                    pii_exposed=present,
                    subject_keys=keys,
                    subject_names=names,
                    details={"email_opt_in": rec.get("email_opt_in")},
                )
            direct_ids = str(rec.get("direct_identifiers") or "")
            pii = (direct_ids.isdigit() and int(direct_ids) > 0) or any(
                _is_present_val(rec.get(k))
                for k in ("customer_reference", "user_id", "email", "phone", "email_hash")
            )
            return EvidenceObservation(
                evidence_id=file_id,
                evidence_captured_at=captured_at,
                observed_at=obs_dt,
                source_kind="log",
                system_id="analytics_platform",
                resource_id=rid,
                data_category="ANALYTICS_PROFILE",
                observed_state="PRESENT" if pii else "ANONYMIZED",
                pii_exposed=pii,
                subject_keys=keys,
                subject_names=names,
            )

        if event in {"connector_heartbeat", "connector_config_loaded", "connector_config_read_completed"}:
            enabled = str(rec.get("enabled") or "").lower() == "true"
            return EvidenceObservation(
                evidence_id=file_id,
                evidence_captured_at=captured_at,
                observed_at=obs_dt,
                source_kind="log",
                system_id="integration_service",
                resource_id=rid,
                data_category="DATA_FLOW",
                observed_state="ACTIVE" if enabled else "DISABLED",
                subject_keys=keys,
                subject_names=names,
            )

        if event in {"restore_candidate_evaluated", "restore_authorization_completed", "restore_policy_read_completed"}:
            if event == "restore_authorization_completed":
                blocked = str(rec.get("decision") or "").lower() == "deny"
            elif event == "restore_candidate_evaluated":
                blocked = str(rec.get("deletion_block") or "").lower() == "true"
            else:
                blocked = str(rec.get("restore_allowed") or "").lower() == "false"
            return EvidenceObservation(
                evidence_id=file_id,
                evidence_captured_at=captured_at,
                observed_at=obs_dt,
                source_kind="log",
                system_id="backup_service",
                resource_id=rid,
                data_category="BACKUP_ARCHIVE",
                observed_state="BLOCKED" if blocked else "ACTIVE",
                subject_keys=keys,
                subject_names=names,
            )

        if event in {"export_download_check_completed", "export_metadata_read_completed"}:
            avail = str(rec.get("available") or "").lower() == "true"
            return EvidenceObservation(
                evidence_id=file_id,
                evidence_captured_at=captured_at,
                observed_at=obs_dt,
                source_kind="log",
                system_id="export_service",
                resource_id=rid,
                data_category="USER_EXPORT",
                observed_state="PRESENT" if avail else "ABSENT",
                pii_exposed=avail,
                subject_keys=keys,
                subject_names=names,
            )

        if event == "audit_record_read_completed":
            rows = str(rec.get("rows") or "1")
            if rows == "0":
                return None
            return EvidenceObservation(
                evidence_id=file_id,
                evidence_captured_at=captured_at,
                observed_at=obs_dt,
                source_kind="log",
                system_id="security_service",
                resource_id=rid,
                data_category="SECURITY_AUDIT_LOG",
                observed_state="PRESENT",
                subject_keys=keys,
                subject_names=names,
                retention_until=rec.get("retention_until"),
            )

        if event == "retained_order_loaded":
            return EvidenceObservation(
                evidence_id=file_id,
                evidence_captured_at=captured_at,
                observed_at=obs_dt,
                source_kind="log",
                system_id="legal_service",
                resource_id=rid,
                data_category="LEGAL_HOLD_RECORD",
                observed_state="PRESENT",
                subject_keys=keys,
                subject_names=names,
            )

        return None

    def _parse_pdf_file(
        self,
        store: EvidenceStore,
        file_id: str,
        path: Path,
        captured_at: datetime,
    ) -> None:
        reader = PdfReader(str(path))
        full_text = "\n".join(page.extract_text() or "" for page in reader.pages)
        name_lower = path.name.lower()

        if "delivery_correction_attachment" in name_lower:
            keys, names = set(), set()
            for em in EMAIL_REGEX.findall(full_text):
                _add_subject_value(keys, names, em)
            m_phone = re.search(r"(\+\d[\d\s()-]{6,})", full_text)
            if m_phone:
                _add_subject_value(keys, names, m_phone.group(1))
            rids = set(RESOURCE_ID_REGEX.findall(full_text))
            for rid in rids:
                store.add(
                    EvidenceObservation(
                        evidence_id=file_id,
                        evidence_captured_at=captured_at,
                        observed_at=captured_at,
                        source_kind="pdf",
                        system_id="support_platform",
                        resource_id=rid,
                        data_category="SUPPORT_ATTACHMENT",
                        observed_state="PRESENT",
                        pii_exposed=True,
                        subject_keys=keys,
                        subject_names=names,
                        details={"pdf_excerpt": full_text[:300]},
                    )
                )

        elif "legal_retention_register" in name_lower:
            # Finance disputed-order register: record only if explicit legal_hold_* resource IDs appear
            for line in full_text.splitlines():
                rids = [r for r in RESOURCE_ID_REGEX.findall(line) if r.startswith("legal_hold_")]
                uids = USER_ID_REGEX.findall(line)
                if uids and rids:
                    store.add(
                        EvidenceObservation(
                            evidence_id=file_id,
                            evidence_captured_at=captured_at,
                            observed_at=captured_at,
                            source_kind="pdf",
                            system_id="legal_service",
                            resource_id=rids[0],
                            data_category="LEGAL_HOLD_RECORD",
                            observed_state="PRESENT",
                            pii_exposed=False,
                            subject_keys={uids[0]},
                        )
                    )

        elif "security_retention_extract" in name_lower:
            uids = USER_ID_REGEX.findall(full_text)
            rids = [r for r in RESOURCE_ID_REGEX.findall(full_text) if r.startswith("audit_record_")]
            m_ret = re.search(r"retain until\s+([^\n]+)", full_text, re.I)
            if uids and rids:
                store.add(
                    EvidenceObservation(
                        evidence_id=file_id,
                        evidence_captured_at=captured_at,
                        observed_at=captured_at,
                        source_kind="pdf",
                        system_id="security_service",
                        resource_id=rids[0],
                        data_category="SECURITY_AUDIT_LOG",
                        observed_state="PRESENT",
                        pii_exposed=False,
                        subject_keys={uids[0]},
                        retention_until=m_ret.group(1).strip() if m_ret else None,
                    )
                )

        elif "account_history_report" in name_lower:
            keys, names = set(), set()
            for uid in USER_ID_REGEX.findall(full_text):
                _add_subject_value(keys, names, uid)
            for em in EMAIL_REGEX.findall(full_text):
                _add_subject_value(keys, names, em)
            m_stmt = re.search(r"Statement\s+(NST-[A-Za-z0-9-]+)", full_text)
            if keys and m_stmt:
                store.add(
                    EvidenceObservation(
                        evidence_id=file_id,
                        evidence_captured_at=captured_at,
                        observed_at=captured_at,
                        source_kind="pdf",
                        system_id="export_service",
                        resource_id="statement_" + m_stmt.group(1),
                        data_category="USER_EXPORT",
                        observed_state="PRESENT",
                        pii_exposed=True,
                        subject_keys=keys,
                        subject_names=names,
                        details={"statement_id": m_stmt.group(1)},
                    )
                )

    def _parse_system_activity(self, store: EvidenceStore) -> None:
        for _, row in self.bundle.system_activity.iterrows():
            aid = row["activity_id"].strip()
            dt = parse_iso_timestamp(row["event_time"])
            if dt is None:
                continue
            ev_type = row["event_type"].strip()
            src = row["source_system"].strip()
            tgt = row["target_system"].strip()
            rid = row["resource_id"].strip()
            res = row["reported_result"].strip()
            details = row["details"].strip()

            sys_id = tgt
            if sys_id in {"account_replication_cluster", "account_failover_replica"}:
                sys_id = "account_service"
            elif sys_id == "archive_service":
                sys_id = "security_service"
            elif sys_id == "object_store":
                sys_id = "export_service"
            elif sys_id == "object_storage":
                sys_id = "support_platform"

            keys, names = set(), set()
            for uid in USER_ID_REGEX.findall(details):
                _add_subject_value(keys, names, uid)
            for em in EMAIL_REGEX.findall(details):
                _add_subject_value(keys, names, em)

            obs = EvidenceObservation(
                evidence_id=aid,
                evidence_captured_at=dt,
                observed_at=dt,
                source_kind="system_activity",
                system_id=sys_id,
                resource_id=rid,
                data_category=SYSTEM_DEFAULT_CATEGORY.get(sys_id, "USER_PROFILE"),
                observed_state="EVENT",
                pii_exposed=False,
                subject_keys=keys,
                subject_names=names,
                details={
                    "event_type": ev_type,
                    "source_system": src,
                    "target_system": tgt,
                    "reported_result": res,
                    "details": details,
                },
            )
            store.activity_rows.append(obs)
            store.add(obs)
