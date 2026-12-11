# Evaluation Report — Northstar Shop AI Deletion Audit Agent

## 1. Evaluation Overview

This report summarizes the evaluation of the Northstar Shop AI Deletion Audit Agent against the 32 ground-truth cases in `dataset/sample_output.csv`, our 4 custom edge-case tests (`code/tests/test_custom_evaluation_cases.py`), and the 12 module-level unit tests (`code/tests/`).

---

## 2. Sample Evaluation Metrics (32 Cases)

Evaluation command:

```powershell
.venv\Scripts\python.exe code\evaluation\main.py
```

### Final Results (After Refinements)

| Metric | Score |
|---|---|
| **Case-level `deletion_status` accuracy** | **32 / 32 (100.0%)** |
| **Exact full-case match (status + all steps + citations)** | **18 / 32 (56.2%)** |
| **Sequence accuracy (exact step sequence)** | **18 / 32 (56.2%)** |
| **Step precision** | **0.968 (179 / 185)** |
| **Step recall** | **0.927 (179 / 193)** |
| **Step F1** | **0.947** |
| **Evidence citation accuracy (all GT steps)** | **179 / 193 (92.7%)** |
| **Contract & schema validation (all 32 sample + 518 full cases)** | **550 / 550 (100.0% valid)** |

### Field-Level Accuracy (182 Aligned Step Positions)

| Field | Correct / Total | Accuracy |
|---|---|---|
| `step_no` | 182 / 182 | 100.0% |
| `phase` | 179 / 182 | 98.4% |
| `system_id` | 168 / 182 | 92.3% |
| `resource_id` | 165 / 182 | 90.7% |
| `operation` | 167 / 182 | 91.8% |
| `state` | 169 / 182 | 92.9% |
| `evidence_id` | 179 / 182 | 98.4% |

---

## 3. Iteration Progress: Baseline vs. Final

| Metric | Initial Baseline | After Refinements | Delta |
|---|---|---|---|
| Case-level status accuracy | 22 / 32 (68.8%) | 32 / 32 (100.0%) | +31.2% |
| Exact full-case match | 4 / 32 (12.5%) | 18 / 32 (56.2%) | +43.7% |
| Step precision | 0.814 | 0.968 | +0.154 |
| Step recall | 0.611 | 0.927 | +0.316 |
| Step F1 | 0.698 | 0.947 | +0.249 |
| Evidence citation accuracy | 61.1% | 92.7% | +31.6% |

---

## 4. Custom Evaluation Test Cases (4 Cases)

In addition to the 32 public sample cases, we built 4 targeted custom test cases in `code/tests/test_custom_evaluation_cases.py` (all passing under `pytest`):

1. **Custom Case 1 — Non-Deletion Marketing Opt-Out Request (`NOT_APPLICABLE`):**
   - **Input:** `amina.elmasri@gmail.com` with `reported_status="COMPLETE"` and `request_text="Please stop the promotional emails. I still need the account and my order history, so I am not asking for deletion."`
   - **Expected & Actual:** `deletion_status = "NOT_APPLICABLE"`, `steps = []`. Verifies that workflow claims (`COMPLETE`) never override non-deletion user intent.

2. **Custom Case 2 — Post-`audit_at` Evidence Cutoff Enforcement:**
   - **Input:** `amina.elmasri@gmail.com` (`audit_at = 2026-09-03T11:30:00Z`) with two injected observations for `search_999999`: `PRESENT` at `2026-09-01T10:00:00Z` (`ev_custom_before`) and `ABSENT` at `2026-09-10T10:00:00Z` (`ev_custom_after`).
   - **Expected & Actual:** `deletion_status = "INCOMPLETE"`, citing `ev_custom_before`. Confirms evidence captured after `audit_at` is strictly excluded.

3. **Custom Case 3 — Ambiguous Shared Name Collision Protection:**
   - **Input:** `mateo.rios@outlook.com` (`user_02`, name `"Mateo Ríos"`) tested alongside an active `search_888888` record belonging to `user_262` (a distinct customer who shares the name `"Mateo Ríos"`).
   - **Expected & Actual:** `deletion_status = "COMPLETE"`, and `search_888888` is excluded from `user_02`'s steps. Confirms shared names never leak records across customers.

4. **Custom Case 4 — Replica Drift + Active Data Flow Dependency Ordering:**
   - **Input:** `amina.elmasri@gmail.com` with an `ACTIVE` connector (`data_flow_777777`) and a replica-drift search record (`search_777777`).
   - **Expected & Actual:** `deletion_status = "INCOMPLETE"`, with remediation ordered `DISABLE_DATA_FLOW` before `DELETE_RECORD` and empty `evidence_id` values (`""`) on remediation steps.

---

## 5. Failures Discovered During Testing & Improvements Made

1. **Failure 1 — Human-Readable PDF Retention Dates Crashed Timestamp Parser:**
   - *Discovery:* `legal_retention_register_20260529.pdf` (`evidence_27`) uses dates like `"04 May 2033"`, raising `ValueError` in `datetime.fromisoformat`.
   - *Fix:* Extended `parse_iso_timestamp` in `code/data_loader.py` to parse both ISO-8601 and human-readable UTC date formats (`%d %b %Y`, `%d %B %Y`, etc.).

2. **Failure 2 — Pipe-Delimited Log Column Off-By-One Bug:**
   - *Discovery:* `operations_stream_*.log` lines start with `timestamp | LEVEL | service | ...`. Splitting on `|` without stripping the leading delimiter caused `service` to read `LEVEL` instead of the service name, leaving 10 early February cases (`case_513`–`case_522`) with zero matched evidence.
   - *Fix:* Updated `_parse_single_log_line` in `code/evidence_retriever.py` (`rest.lstrip("| ").split("|")`), raising direct evidence matching on all 508 deletion cases in `deletion_requests.csv` to 100% (508/508, with the remaining 10 being `NOT_APPLICABLE`).

3. **Failure 3 — Over-Narrow Request Intent Verbs Caused False `NOT_APPLICABLE` Predictions:**
   - *Discovery:* Requests phrased as `"I'm deleting my account"`, `"would like it closed"`, or `"confirm that the profile is gone"` were misclassified as `NOT_APPLICABLE` (10 sample cases).
   - *Fix:* Broadened stem/semantic matching in `code/evidence_interpreter.py` while keeping explicit non-deletion exclusion phrases prioritized first, achieving 32/32 (100%) status accuracy.

4. **Failure 4 — Unnormalized `data_store` Aliases & Missing Snapshot Coverage:**
   - *Discovery:* Snapshot bundles used `user_export_store` and `analytics_identity_store`, causing `system_id` mismatches (`case_08`, `case_30`), and deleted accounts in `account_service` (`case_09`, `case_22`, `case_31`, `case_32`) lacked `SnapshotCoverage` absence proofs (`evidence_05`, `evidence_51`, `evidence_93`).
   - *Fix:* Added `COLLECTION_TO_SYSTEM` / `SYSTEM_ALIAS_MAP` normalization and registered `SnapshotCoverage` across SQLite inventory/replica snapshots and JSON `customer_profiles` bundles.

5. **Failure 5 — Over-Broad `deletion_worker` Window & Multi-Row Image Bounding:**
   - *Discovery:* Using `min(requested_at, ...)` swept 32 hours of other users' activities (`case_05`, `case_07`, `case_08`, `case_17`), and naive line windows in image OCR risked mixing adjacent table rows.
   - *Fix:* Narrowed `Pass C` to pre-`reported_at` workflow windows with `reported_status` compatibility and second-cadence alignment, and added 2D y-coordinate row clustering in `code/evidence_interpreter.py` for multi-row dashboard PNGs.

6. **Remaining Sample Discrepancies (14 Cases, Root-Cause Documented):**
   - **7 cases (`case_09, 18, 20, 23, 24, 29, 30`):** Missing `security_service` `audit_record_*` verification steps because those IDs either do not appear in any participant-facing file (`case_18`, `case_20`) or appear only in evidence captured *after* the case's `audit_at` (`evidence_02` at `2026-09-17` or `evidence_06` at `2026-09-18` for `audit_at` of `2026-09-15`/`2026-09-16`). Strictly respecting the `<= audit_at` rule prevents citing them.
   - **4 cases (`case_03, 04, 21, 25`):** Missing `account_004` (absent from all participant files) or anonymized `analytics_*` records with all PII wiped (`null`) sharing a `reported_at` batch with peers.
   - **3 cases (`case_23, 31, 32`):** Multi-case `reported_at` tie-breaking where `account_*` records were only linked in evidence captured after `audit_at` (`2026-10-01`).
   - **1 case (`case_07`):** `object_19` (`evidence_46`, captured `2026-02-13` for `user_07`'s earlier `case_61`) also matches `user_07` under `<= audit_at`; we preserved general rule behavior rather than adding case-specific exceptions.

---

## 6. Full-Dataset Execution Summary (`output.csv`, 518 Cases)

- **Total rows:** 518 (`case_33`–`case_550`), sorted by `case_id`, validated with 0 schema/ordering errors and 0 post-`audit_at` evidence citations.
- **Status breakdown:** `INCOMPLETE`: 357 | `COMPLETE`: 151 | `NOT_APPLICABLE`: 10.
- **Total steps generated:** 3,028 (`1,159` cited `evidence_XX` steps; `1,869` empty-evidence remediation and future verification steps).
- **Unit & custom test suite:** 16 / 16 tests passed (`pytest code/tests/ -v`).
