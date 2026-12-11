"""Phase 3 tests: Multi-format evidence extraction and retrieval."""

from __future__ import annotations

import sys
from pathlib import Path

CODE_DIR = Path(__file__).resolve().parent.parent
if str(CODE_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_DIR))

from data_loader import load_all_datasets
from evidence_retriever import EvidenceRetriever


def test_evidence_store_extracts_all_formats() -> None:
    bundle = load_all_datasets()
    store = EvidenceRetriever(bundle).build_store()

    kinds = {obs.source_kind for obs in store.observations}
    assert {"sql", "json", "log", "txt", "pdf", "system_activity"}.issubset(kinds)
    assert len(store.snapshot_coverages) >= 2


def test_sql_replica_drift_and_inventory() -> None:
    bundle = load_all_datasets()
    store = EvidenceRetriever(bundle).build_store()

    # case_05: account_005 present in failover_replica in evidence_54
    acc5 = [o for o in store.by_resource["account_005"] if o.evidence_id == "evidence_54"]
    assert len(acc5) == 1
    assert acc5[0].observed_state == "PRESENT"
    assert acc5[0].is_replica_drift is True

    # case_09: backup_4978 active in inventory SQL evidence_93
    bk = [o for o in store.by_resource["backup_4978"] if o.evidence_id == "evidence_93"]
    assert len(bk) == 1
    assert bk[0].observed_state == "ACTIVE"
    assert "k.appiah88@gmail.com" in bk[0].subject_keys


def test_pdf_and_txt_and_log_extraction() -> None:
    bundle = load_all_datasets()
    store = EvidenceRetriever(bundle).build_store()

    # PDF evidence_58 -> support_001
    sup1 = [o for o in store.by_resource["support_001"] if o.evidence_id == "evidence_58"]
    assert len(sup1) == 1
    assert sup1[0].data_category == "SUPPORT_ATTACHMENT"
    assert "priya.raman@gmail.com" in sup1[0].subject_keys

    # TXT evidence_03 -> search_052
    srch52 = [o for o in store.by_resource["search_052"] if o.evidence_id == "evidence_03"]
    assert len(srch52) == 1
    assert srch52[0].observed_state == "PRESENT"

    # LOG evidence_94 -> account_7566 linked via trace_id to l.fontaine46@yahoo.com
    acc7566 = [o for o in store.by_resource["account_7566"] if o.evidence_id == "evidence_94"]
    assert len(acc7566) == 1
    assert acc7566[0].observed_state == "ABSENT"
    assert "l.fontaine46@yahoo.com" in acc7566[0].subject_keys
