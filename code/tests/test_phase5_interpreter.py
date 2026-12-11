"""Phase 5 tests: Multilingual intent classification and image OCR interpretation."""

from __future__ import annotations

import sys
from pathlib import Path

CODE_DIR = Path(__file__).resolve().parent.parent
if str(CODE_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_DIR))

from data_loader import load_all_datasets
from evidence_interpreter import EvidenceInterpreter


def test_multilingual_and_non_deletion_intent() -> None:
    interp = EvidenceInterpreter(use_llm=False)

    # Deletion requests across 6 languages
    assert interp.classify_request_intent("Please delete my account and personal data.").authorizes_deletion is True
    assert interp.classify_request_intent("Solicito la eliminación permanente de la cuenta.").authorizes_deletion is True
    assert interp.classify_request_intent("Je demande la suppression définitive du compte.").authorizes_deletion is True
    assert interp.classify_request_intent("Solicito a exclusão permanente da conta.").authorizes_deletion is True
    assert interp.classify_request_intent("アカウントの完全な削除を依頼します。").authorizes_deletion is True
    assert interp.classify_request_intent("계정의 영구 삭제를 요청합니다.").authorizes_deletion is True

    # Non-deletion requests
    assert interp.classify_request_intent("This is an information request, not a request to erase it.").authorizes_deletion is False
    assert interp.classify_request_intent("Please remove me from marketing lists only. I still want receipts.").authorizes_deletion is False
    assert interp.classify_request_intent("The mobile number on my profile is out of date. Please replace it and leave the account active.").authorizes_deletion is False
    assert interp.classify_request_intent("Could you send me a copy of the information held on my account? I still use it, so please don't delete or change anything.").authorizes_deletion is False


def test_image_ocr_extraction_on_all_pngs() -> None:
    bundle = load_all_datasets()
    interp = EvidenceInterpreter(use_llm=False)
    obs = interp.extract_image_observations(bundle)

    by_rid = {o.resource_id: o for o in obs}
    # account_admin_console_20260926.png -> account_5762 & support_9538 linked to haruka.s1838@zoho.com / user_11
    assert "account_5762" in by_rid
    assert "haruka.s1838@zoho.com" in by_rid["account_5762"].subject_keys
    # search_index_inspector_20260901.png -> search_428 linked to g.silva76@gmail.com, search_1874 to g.silva76.jr@gmail.com
    assert "search_428" in by_rid
    assert "g.silva76@gmail.com" in by_rid["search_428"].subject_keys
    assert "search_1874" in by_rid
    assert "g.silva76.jr@gmail.com" in by_rid["search_1874"].subject_keys
    # backup_restore_console_20260429.png -> backup_9287 linked to areed1433@gmail.com
    assert "backup_9287" in by_rid
    assert "areed1433@gmail.com" in by_rid["backup_9287"].subject_keys
    # security_audit_explorer_20260905.png -> audit_record_003 linked to user_03
    assert "audit_record_003" in by_rid
    assert "user_03" in by_rid["audit_record_003"].subject_keys
