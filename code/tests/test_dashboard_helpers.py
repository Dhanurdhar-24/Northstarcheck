"""Dashboard helper tests verifying Streamlit app imports and evidence preview loading."""

from __future__ import annotations

import sys
from pathlib import Path

CODE_DIR = Path(__file__).resolve().parent.parent
if str(CODE_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_DIR))

from data_loader import load_all_datasets
import app


def test_evidence_preview_formats() -> None:
    bundle = load_all_datasets()
    ev_manifest = {r["file_id"]: r for _, r in bundle.evidence_files.iterrows()}

    # PNG screenshot preview
    meta, msg, img_path = app._load_evidence_preview("evidence_04", ev_manifest, "account_5762")
    assert "evidence_04" in meta
    assert img_path is not None and img_path.exists()

    # PDF preview
    meta_pdf, txt_pdf, img_pdf = app._load_evidence_preview("evidence_58", ev_manifest, "support_001")
    assert "evidence_58" in meta_pdf
    assert img_pdf is None
    assert "Priya Raman" in txt_pdf

    # Log snippet preview
    meta_log, txt_log, img_log = app._load_evidence_preview("evidence_01", ev_manifest, "analytics_9914")
    assert "evidence_01" in meta_log
    assert img_log is None
    assert "analytics_9914" in txt_log
