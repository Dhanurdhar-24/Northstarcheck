# Token Usage and Cost Report — Northstar Shop AI Deletion Audit Agent

## 1. Execution Mode Summary

This report documents the actual final full-dataset execution (`python code/main.py`) that generated the submission `output.csv` (518 cases, 3,028 total audit steps).

The codebase implements a **hybrid deterministic + AI architecture** (`code/evidence_interpreter.py`) powered by `google-genai` (`gemini-2.5-flash`) when `GEMINI_API_KEY` or `GOOGLE_API_KEY` is provided in environment variables, paired with deterministic parsing, `pypdf` PDF extraction, multilingual semantic classification, and local neural OCR (`rapidocr-onnxruntime`) as an offline zero-API-cost fallback.

During the final full-dataset run that produced `output.csv`, **no external LLM API key was configured in the runtime environment**, so `EvidenceInterpreter` ran deterministically with local `RapidOCR` image extraction (`0` external LLM API calls).

---

## 2. Actual Usage Breakdown (Final Full-Dataset Run)

| Provider | Model / Engine | Task | Calls | Input Tokens | Output Tokens | Total Tokens | Avg Tokens / Request (518) | Estimated Cost (USD) |
|---|---|---|---|---|---|---|---|---|
| None (Offline Hybrid) | Deterministic + Multilingual Semantic Classifier | Request intent classification (`518` cases) | 0 API calls | 0 | 0 | 0 | 0.0 | \$0.0000 |
| Local ONNX | `rapidocr-onnxruntime` v1.2.3 | UI screenshot OCR (`11` PNG files, cached locally) | 11 local inferences (0 API calls) | 0 | 0 | 0 | 0.0 | \$0.0000 |
| **Overall Total (Actual)** | — | **Full 518-case pipeline** | **0 external model calls** | **0** | **0** | **0** | **0.0** | **\$0.0000** |

- **Total execution time (with warm OCR cache):** `1.77s` for all 518 cases (`~56s` on cold run including local ONNX OCR across all 11 PNGs).
- **Credentials & secrets:** None used or stored in the codebase or archive.

---

## 3. Methodology & Projected Estimate When Running With Gemini API (`GEMINI_API_KEY` Set)

> **Note:** The figures below are **projected estimates** (not observed API counts) illustrating expected token usage if the user runs `python code/main.py` with `GEMINI_API_KEY` configured for `gemini-2.5-flash` (`\$0.15 / 1M` input tokens, `\$0.60 / 1M` output tokens).

1. **Request Intent Classification (with SHA-256 prompt deduplication cache):**
   - `deletion_requests.csv` contains 518 rows but only **375 unique `request_text` strings**.
   - Estimated ~220 input tokens + ~45 output tokens per unique request = `~82,500` input tokens and `~16,875` output tokens (`99,375` total tokens).
2. **Multimodal UI Screenshot Extraction (`11` PNG files, cached per `file_id`):**
   - Each PNG is analyzed once (not once per case).
   - Estimated ~1,400 input tokens (image + prompt) + ~250 output tokens per PNG = `~15,400` input tokens and `~2,750` output tokens (`18,150` total tokens).

| Provider (Estimated) | Model | Estimated Calls | Est. Input Tokens | Est. Output Tokens | Est. Total Tokens | Est. Avg Tokens / Request | Est. Total Cost (USD) | Est. Cost / Request |
|---|---|---|---|---|---|---|---|---|
| Google GenAI (Projected) | `gemini-2.5-flash` | ~386 | ~97,900 | ~19,625 | ~117,525 | ~226.9 | ~\$0.0265 | ~\$0.000051 |

Actual API usage is automatically metered at runtime via `response.usage_metadata` in `TokenUsageTracker` (`code/evidence_interpreter.py`) whenever `GEMINI_API_KEY` is supplied.
