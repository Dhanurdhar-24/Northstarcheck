# HackerRank Orchestrate - October 2026

## Ghost Data Still Exists

Build an AI agent that audits whether a user's personal data was actually deleted.

A deletion workflow may report **Complete** while data still exists in databases, logs, support attachments, exports, search indexes, archives, or backups. Sync and restore processes may also bring deleted data back.

For each request, the agent must first determine whether deletion was actually requested. It then returns `COMPLETE`, `INCOMPLETE`, or `NOT_APPLICABLE`, reports any remaining data or recreation risk, and produces the ordered remediation and verification steps required to finish an authorized deletion safely.

Read [`problem_statement.md`](./problem_statement.md) for the complete challenge contract.

---

## Quick Start

Clone the repository and move into the project directory:

```bash
git clone https://github.com/interviewstreet/hackerrank-orchestrate-october26.git
cd hackerrank-orchestrate-october26
```

Start your AI coding tool from the **repository root** so it automatically reads [`AGENTS.md`](./AGENTS.md) and logs your session turns to `log.txt` in the root directory.

Build your solution in `code/main.py`, or use another language and document its setup and run command clearly in your README.

Your solution must:

- Read the input files from `dataset/`
- Generate one prediction row for every request in `dataset/deletion_requests.csv`
- Write the final predictions to `output.csv` in the repository root

Run the starter Python entry point with:

```bash
python3 code/main.py
```

The blank template at `dataset/output.csv` is provided as a reference. Your final generated file for submission must be the root-level `output.csv`.

---

## Solution Architecture & Setup

### Approach Overview

The solution uses a **hybrid deterministic + AI architecture** to audit deletion compliance at each case's `audit_at` cutoff:
1. **Multilingual Request Intent Classification (`evidence_interpreter.py`):** Distinguishes authorized deletion requests (across English, Spanish, French, Portuguese, Japanese, and Korean) from non-deletion requests (access/export, profile updates, marketing-only opt-outs) using Gemini (`google-genai`) when `GEMINI_API_KEY` is provided or a deterministic multilingual semantic classifier offline.
2. **Collision-Safe Identity Resolution (`identity_resolver.py`):** Links `user_identities.csv` and `user_audit_log.csv` (`<= audit_at`) to recover current and historical emails, phone numbers, and SHA-256 email hashes while preventing cross-customer leaks on shared names.
3. **Multi-Format Evidence Extraction (`evidence_retriever.py` & `evidence_interpreter.py`):** Executes SQLite `.sql` snapshots (detecting primary vs. replica drift), parses 7 JSON schemas, 10 log formats (joining multi-line traces via `trace_id`), plain text handovers, PDFs (`pypdf`), and UI PNG screenshots (via Gemini Vision or `RapidOCR` with 2D row-coordinate clustering).
4. **Point-in-Time Policy & Remediation Engine (`policy_engine.py`, `deletion_analyzer.py`, `remediation_planner.py`):** Applies `deletion_rules.csv` (`DELETE`, `REDACT`, `ANONYMIZE`, `RETAIN`, `ACCOUNT_TOMBSTONE`), ignores workflow claims (`reported_status`/`reported_result`) in favor of evidence captured `<= audit_at`, and orders findings, remediation actions (disabling flows and blocking restores before modifying records), and verification steps deterministically.

### Directory Structure

```text
code/
├── config.py                   # Paths, allowed operations, sorting ranks, pricing constants
├── data_loader.py              # CSV loader & flexible UTC timestamp parsing
├── identity_resolver.py        # Current + historical identifier resolution (collision-safe)
├── evidence_retriever.py       # SQLite, JSON, log, text, PDF, and activity extractors
├── evidence_interpreter.py     # Multilingual intent & Gemini Vision / RapidOCR extraction + token tracker
├── policy_engine.py            # Deletion rules mapper (DELETE, REDACT, ANONYMIZE, RETAIN, TOMBSTONE)
├── deletion_analyzer.py        # Point-in-time state reconstruction at audit_at & status engine
├── remediation_planner.py      # Phase/operation/system/resource step ordering & numbering
├── output_generator.py         # Strict contract validator & CSV serializer
├── main.py                     # CLI entry point (--mode full|sample, --no-llm, --output)
├── app.py                      # Interactive Streamlit audit dashboard
├── requirements.txt            # Python dependencies
├── prompts/                    # Prompt templates for request intent, images, and PDFs
├── tests/                      # Unit tests and 4 custom evaluation edge-case tests
└── evaluation/
    ├── main.py                 # Sample evaluation harness
    ├── evaluation_report.md    # Accuracy metrics, custom cases, failures & fixes
    └── usage_report.md         # Token usage and cost report
```

### Setup Instructions

1. Create and activate a virtual environment at the repository root (outside `code/`):

   **Windows (PowerShell):**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

   **macOS / Linux:**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

2. *(Optional)* Configure Gemini API access in an uncommitted `.env` file at the repository root if you want to run multimodal extraction and intent classification via `google-genai`:

   ```text
   GEMINI_API_KEY=your_api_key_here
   GEMINI_MODEL=gemini-2.5-flash
   ```

   If `GEMINI_API_KEY` is not set, the pipeline runs automatically in offline hybrid mode using deterministic parsers, `pypdf`, multilingual semantic classification, and `rapidocr-onnxruntime`.

### Running & Testing

```powershell
# Run the full 518-case audit and write root output.csv
python code/main.py

# Run offline without any LLM API calls
python code/main.py --no-llm

# Evaluate against the 32 sample cases in dataset/sample_output.csv
python code/evaluation/main.py

# Run all 17 unit and custom evaluation tests
pytest code/tests/ -v

# Launch the interactive Streamlit dashboard
streamlit run code/app.py
```


## Dataset

All participant-facing files are in `dataset/`:

| File | Contents |
| --- | --- |
| `deletion_requests.csv` | 518 requests |
| `sample_deletion_requests.csv` | 32 sample requests |
| `sample_output.csv` | Correct sample answers |
| `user_identities.csv` | Current user identities |
| `user_audit_log.csv` | Historical identity changes |
| `system_activity.csv` | Activity across services and data processes |
| `deletion_rules.csv` | Required treatment for each data category |
| `evidence_files.csv` | Manifest of supplied evidence files |
| `output.csv` | Blank output template |

Evidence is stored under `dataset/evidence/` and may include PDFs, images, logs, JSON, plain text, or SQL snapshot exports. SQL captures may contain a primary database, regional replicas, a reporting replica, or a failover replica so replication drift can be investigated directly. The `.sql` files are readable as text and executable with SQLite.

Only `deletion_requests.csv` requires answers. The other files provide evidence and context.

---

## Output

Create `output.csv` with these columns in this exact order:

```text
case_id,deletion_status,steps_json
```

Produce exactly one row per request. `deletion_status` is `COMPLETE`, `INCOMPLETE`, or `NOT_APPLICABLE`. `steps_json` is an ordered JSON array containing findings, remediation actions, and verification checks. Use an empty array (`[]`) for `NOT_APPLICABLE`. Evidence references may be a `file_id`, `activity_id`, or `audit_id`. Determine the resource state at `audit_at` from the available evidence; reported workflow statuses and operation results are claims. Use `dataset/sample_output.csv` as the format reference.

The final file must contain 518 data rows sorted by `case_id` (plus the header row). The grader parses `steps_json` as JSON, so object-key order and whitespace do not matter; array order does. Order findings, remediation, and verification in that phase order. Within a phase, follow the operation order in the problem statement, then sort by `system_id` and `resource_id`.

---

## Evaluation

`output.csv` will be compared with hidden canonical answers. Scoring considers:

- deletion assessment accuracy;
- current and historical identity resolution;
- discovery of remaining data and recreation risks;
- correct policy application and evidence references; and
- completeness and ordering of remediation and verification steps.

Your `code.zip` must include:

```text
code/evaluation/evaluation_report.md
code/evaluation/usage_report.md
```

- `evaluation_report.md` must cover case, row, field, and sequence accuracy, at least three additional evaluation cases created by you, failures found, and improvements made.
- `usage_report.md` must cover the final full-dataset run, including model providers and names, model calls, input and output tokens, total and average tokens per request, and estimated total and per-request cost. Include per-model and overall totals when using multiple models.

**Important:** Place `evaluation_report.md` and `usage_report.md` inside `code/evaluation/` (matching `code/evaluation/main.py` in this starter layout), write your complete evaluation metrics, custom evaluation test cases, and token/cost breakdowns directly inside those Markdown files, and keep prompts in source code or Markdown files. Automated code evaluation ignores raw data files (`.csv`, `.tsv`, `.json`, `.jsonl`, `.sql`, `.log`), so content stored only in those formats will not be visible to the code judge or AI interviewer.

---

## Chat Transcript

This repository includes [`AGENTS.md`](./AGENTS.md), which instructs compatible AI coding tools to append conversation summaries to `log.txt` in the repository root:

| Platform | Path |
| --- | --- |
| macOS / Linux | `<repo root>/log.txt` |
| Windows | `<repo root>\log.txt` |

- Always launch your AI coding agent from the repository root (or explicitly ask it to read `./AGENTS.md` first) so every turn is logged to `log.txt` with the required `User Prompt`, `Agent Response Summary`, `Actions`, and `Context` sections.
- Upload `log.txt` directly as your `chat_transcript` submission on HackerRank.
- Do not include API keys, tokens, credentials, or secrets in prompts, code, configuration, or `log.txt`.

---

## Packaging `code.zip` and Submission

| Item | Description |
| --- | --- |
| `code.zip` | Runnable solution, prompts, configuration, `README.md`, and `evaluation/` reports |
| `output.csv` | One answer row for each of the 518 requests in `dataset/deletion_requests.csv` |
| `chat_transcript` | The root `log.txt` file generated by your coding agent |
| AI interview | Live explanation of your architecture, approach, and evaluation |

You may use any programming language, model, framework, or retrieval approach. Include clear setup and execution instructions in `README.md` inside `code.zip`.

To package `code.zip` from the repository root without bundling the dataset:

**macOS / Linux:**

```bash
zip -r code.zip README.md code -x "*/__pycache__/*" "*/.venv/*" "*/venv/*" "*/node_modules/*" "*/.git/*" "*/.DS_Store"
```

**Windows (PowerShell):**

```powershell
Compress-Archive -Path README.md, code -DestinationPath code.zip -Force
```

When packaging `code.zip`:

- Keep your evaluation reports in `code/evaluation/` so they are bundled automatically with `code` (or add `evaluation` to the archive command above if you placed them in a top-level `evaluation/` directory).
- Do **not** include `dataset/`, virtual environments (`.venv`, `venv`, `node_modules`), or build caches (`__pycache__`). On Windows, keep `.venv` at the repository root (outside `code/`) and remove any `code/__pycache__` folders before running `Compress-Archive`.
- Do **not** include nested archives (`.zip`, `.tar`, `.gz`, `.tgz`, `.7z`, `.rar`) inside `code.zip` — submissions containing nested archive files will be rejected.

Before submitting, confirm that:

- `output.csv` has the exact header `case_id,deletion_status,steps_json` and contains all 518 data rows sorted by `case_id`;
- every `steps_json` value is a valid JSON array with consecutive step numbers starting at `1`;
- findings cite valid evidence IDs, and `COMPLETE` verification steps cite evidence proving the current state;
- proposed remediation and future verification steps use an empty `evidence_id` (`""`);
- `code.zip` includes your runnable code, `README.md`, `code/evaluation/evaluation_report.md`, and `code/evaluation/usage_report.md`;
- `log.txt` follows the `AGENTS.md` turn format and is uploaded to the `chat_transcript` slot; and
- no API keys, credentials, real personal data, or sensitive configuration values are included.
