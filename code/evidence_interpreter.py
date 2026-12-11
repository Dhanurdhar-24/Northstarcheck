"""AI evidence interpretation: multilingual request intent, multimodal image/PDF parsing, and token tracking."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any

from dotenv import load_dotenv
from pydantic import BaseModel

import config
from data_loader import DatasetBundle, parse_iso_timestamp
from evidence_retriever import (
    EMAIL_REGEX,
    RESOURCE_ID_REGEX,
    SYSTEM_DEFAULT_CATEGORY,
    USER_ID_REGEX,
    EvidenceObservation,
)
from identity_resolver import normalize_email, normalize_name, normalize_phone

load_dotenv(config.REPO_ROOT / ".env")


class IntentSchema(BaseModel):
    authorizes_deletion: bool
    intent_category: str
    language: str
    reasoning: str


class ImageRecordSchema(BaseModel):
    system_id: str
    resource_id: str
    data_category: str
    observed_state: str
    pii_exposed: bool
    subject_keys: list[str]
    subject_names: list[str]
    retention_until: str | None = None


class ImageExtractionSchema(BaseModel):
    records: list[ImageRecordSchema]


@dataclass
class UsageBucket:
    provider: str
    model: str
    task_type: str
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    estimated_cost_usd: float = 0.0


@dataclass
class TokenUsageTracker:
    """Tracks real LLM API calls, tokens, and estimated USD cost."""

    buckets: dict[tuple[str, str, str], UsageBucket] = field(default_factory=dict)

    def record(
        self,
        provider: str,
        model: str,
        task_type: str,
        input_tokens: int,
        output_tokens: int,
    ) -> None:
        key = (provider, model, task_type)
        if key not in self.buckets:
            self.buckets[key] = UsageBucket(provider=provider, model=model, task_type=task_type)
        b = self.buckets[key]
        b.calls += 1
        b.input_tokens += input_tokens
        b.output_tokens += output_tokens
        b.total_tokens += input_tokens + output_tokens
        pricing = config.GEMINI_PRICING_PER_1M.get(model, {"input": 0.15, "output": 0.60})
        b.estimated_cost_usd += (
            (input_tokens / 1_000_000.0) * pricing["input"]
            + (output_tokens / 1_000_000.0) * pricing["output"]
        )

    def summary(self) -> dict[str, Any]:
        items = [asdict(b) for b in self.buckets.values()]
        total_calls = sum(b["calls"] for b in items)
        total_in = sum(b["input_tokens"] for b in items)
        total_out = sum(b["output_tokens"] for b in items)
        total_tok = sum(b["total_tokens"] for b in items)
        total_cost = sum(b["estimated_cost_usd"] for b in items)
        return {
            "buckets": items,
            "total_calls": total_calls,
            "input_tokens": total_in,
            "output_tokens": total_out,
            "total_tokens": total_tok,
            "estimated_cost_usd": total_cost,
        }


NON_DELETION_PHRASES = (
    "not a request to erase",
    "not asking for deletion",
    "don't delete",
    "do not delete",
    "do not close",
    "leave the account active",
    "leave my profile",
    "keep the account as it is",
    "want to continue using",
    "without removing",
    "marketing lists only",
    "promotional emails",
    "information request",
    "copy of the information",
    "copy of last year",
    "download my account information",
    "resetting the login",
    "misspelled on the account",
    "mobile number on my profile is out of date",
    "change the email address used for this account",
)

DELETION_PATTERNS = (
    "delet",
    "eras",
    "remov",
    "clos",
    "profile is gone",
    "cannot identify me",
    "elimin",
    "exclus",
    "suppress",
    "supprim",
    "削除",
    "삭제",
)


class EvidenceInterpreter:
    """Handles AI-powered (and deterministic fallback) interpretation of requests and images."""

    def __init__(self, use_llm: bool = True, model: str | None = None) -> None:
        self.api_key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or ""
        self.use_llm = bool(use_llm and self.api_key)
        self.model = model or config.DEFAULT_GEMINI_MODEL
        self.usage = TokenUsageTracker()
        self._intent_cache: dict[str, IntentSchema] = {}
        self._client = None
        self._ocr_engine = None

        if self.use_llm:
            from google import genai

            self._client = genai.Client(api_key=self.api_key)

    def _load_prompt(self, name: str) -> str:
        path = config.PROMPTS_DIR / name
        return path.read_text(encoding="utf-8") if path.exists() else ""

    def classify_request_intent(self, request_text: str) -> IntentSchema:
        """Determine whether request_text authorizes deletion (multilingual + negative intent aware)."""
        cache_key = hashlib.sha256(request_text.strip().encode("utf-8")).hexdigest()
        if cache_key in self._intent_cache:
            return self._intent_cache[cache_key]

        if self.use_llm and self._client is not None:
            try:
                prompt = self._load_prompt("request_intent.md")
                resp = self._client.models.generate_content(
                    model=self.model,
                    contents=f"{prompt}\n\nCustomer request:\n{request_text}",
                    config={
                        "response_mime_type": "application/json",
                        "response_schema": IntentSchema,
                        "temperature": 0.0,
                    },
                )
                meta = getattr(resp, "usage_metadata", None)
                if meta:
                    self.usage.record(
                        provider="google_genai",
                        model=self.model,
                        task_type="request_intent_classification",
                        input_tokens=getattr(meta, "prompt_token_count", 0) or 0,
                        output_tokens=getattr(meta, "candidates_token_count", 0) or 0,
                    )
                parsed = IntentSchema.model_validate_json(resp.text)
                self._intent_cache[cache_key] = parsed
                return parsed
            except Exception:
                # Fall through to deterministic classifier if API call fails transiently
                pass

        res = self._heuristic_classify_intent(request_text)
        self._intent_cache[cache_key] = res
        return res

    def _heuristic_classify_intent(self, request_text: str) -> IntentSchema:
        low = request_text.lower()
        lang = "en"
        if any(ch in request_text for ch in ("削除", "依頼")):
            lang = "ja"
        elif any(ch in request_text for ch in ("삭제", "요청")):
            lang = "ko"
        elif "suppression" in low:
            lang = "fr"
        elif "exclusão" in low:
            lang = "pt"
        elif "eliminación" in low or "eliminar" in low:
            lang = "es"

        if any(phrase in low for phrase in NON_DELETION_PHRASES):
            return IntentSchema(
                authorizes_deletion=False,
                intent_category="NON_DELETION",
                language=lang,
                reasoning="Request explicitly asks for non-deletion action or keeping account active.",
            )

        if any(pat in low for pat in DELETION_PATTERNS):
            return IntentSchema(
                authorizes_deletion=True,
                intent_category="DELETION",
                language=lang,
                reasoning="Request explicitly authorizes account and personal-data deletion.",
            )

        return IntentSchema(
            authorizes_deletion=False,
            intent_category="OTHER",
            language=lang,
            reasoning="No deletion authorization detected in request text.",
        )

    def extract_image_observations(
        self,
        bundle: DatasetBundle,
        dataset_dir: Path | None = None,
    ) -> list[EvidenceObservation]:
        """Extract structured observations from all PNG screenshots via Gemini Vision or local RapidOCR."""
        base = dataset_dir or config.DATASET_DIR
        observations: list[EvidenceObservation] = []

        for _, row in bundle.evidence_files.iterrows():
            file_id = row["file_id"].strip()
            rel_path = row["file_path"].strip()
            captured_at = parse_iso_timestamp(row["captured_at"])
            if captured_at is None:
                continue
            full_path = base / rel_path
            if full_path.suffix.lower() != ".png" or not full_path.exists():
                continue

            if self.use_llm and self._client is not None:
                extracted = self._extract_image_with_llm(file_id, full_path, captured_at)
                if extracted:
                    observations.extend(extracted)
                    continue

            observations.extend(self._extract_image_with_ocr(file_id, full_path, captured_at))

        return observations

    def _extract_image_with_llm(
        self,
        file_id: str,
        path: Path,
        captured_at: datetime,
    ) -> list[EvidenceObservation]:
        from PIL import Image

        prompt = self._load_prompt("image_extraction.md")
        try:
            img = Image.open(path)
            resp = self._client.models.generate_content(
                model=self.model,
                contents=[prompt, img],
                config={
                    "response_mime_type": "application/json",
                    "response_schema": ImageExtractionSchema,
                    "temperature": 0.0,
                },
            )
            meta = getattr(resp, "usage_metadata", None)
            if meta:
                self.usage.record(
                    provider="google_genai",
                    model=self.model,
                    task_type="multimodal_image_extraction",
                    input_tokens=getattr(meta, "prompt_token_count", 0) or 0,
                    output_tokens=getattr(meta, "candidates_token_count", 0) or 0,
                )
            parsed = ImageExtractionSchema.model_validate_json(resp.text)
            obs_list: list[EvidenceObservation] = []
            for rec in parsed.records:
                keys = set()
                for k in rec.subject_keys:
                    if "@" in k:
                        keys.add(normalize_email(k))
                    elif k.startswith("+"):
                        keys.add(normalize_phone(k))
                    else:
                        keys.add(k.strip())
                names = {normalize_name(n) for n in rec.subject_names if n.strip()}
                obs_list.append(
                    EvidenceObservation(
                        evidence_id=file_id,
                        evidence_captured_at=captured_at,
                        observed_at=captured_at,
                        source_kind="image",
                        system_id=rec.system_id,
                        resource_id=rec.resource_id,
                        data_category=rec.data_category,
                        observed_state=rec.observed_state,
                        pii_exposed=rec.pii_exposed,
                        subject_keys=keys,
                        subject_names=names,
                        retention_until=rec.retention_until,
                    )
                )
            return obs_list
        except Exception:
            return []

    def _get_ocr_engine(self):
        if self._ocr_engine is None:
            from rapidocr_onnxruntime import RapidOCR

            self._ocr_engine = RapidOCR()
        return self._ocr_engine

    def _run_ocr_cached(self, path: Path) -> list[Any]:
        cache_dir = config.REPO_ROOT / ".cache"
        cache_file = cache_dir / f"ocr_{path.stem}.json"
        if cache_file.exists():
            try:
                return json.loads(cache_file.read_text(encoding="utf-8"))
            except Exception:
                pass
        ocr = self._get_ocr_engine()
        result, _ = ocr(str(path))
        items = result or []
        serializable = [
            [[[float(x), float(y)] for x, y in box], str(txt), float(score)]
            for box, txt, score in items
        ]
        try:
            cache_dir.mkdir(parents=True, exist_ok=True)
            cache_file.write_text(json.dumps(serializable), encoding="utf-8")
        except Exception:
            pass
        return serializable

    def _extract_image_with_ocr(
        self,
        file_id: str,
        path: Path,
        captured_at: datetime,
    ) -> list[EvidenceObservation]:
        items = self._run_ocr_cached(path)
        lines = [item[1].strip() for item in items if item[1].strip()]
        text = "\n".join(lines)
        name_lower = path.name.lower()

        # Group OCR items by horizontal table row using bounding-box y-midpoint
        row_groups: list[tuple[float, list[tuple[float, str]]]] = []
        for box, txt, _ in items:
            if not txt.strip():
                continue
            y_mid = sum(pt[1] for pt in box) / 4.0
            x_left = min(pt[0] for pt in box)
            placed = False
            for gy, gitems in row_groups:
                if abs(gy - y_mid) <= 18.0:
                    gitems.append((x_left, txt.strip()))
                    placed = True
                    break
            if not placed:
                row_groups.append((y_mid, [(x_left, txt.strip())]))
        row_texts = [
            " | ".join(t for _, t in sorted(gitems, key=lambda pair: pair[0]))
            for _, gitems in sorted(row_groups, key=lambda row: row[0])
        ]

        emails = {normalize_email(e) for e in EMAIL_REGEX.findall(text)}
        uids = set(USER_ID_REGEX.findall(text))
        phones = {normalize_phone(m) for m in re.findall(r"\+\d[\d\s()-]{6,}", text)}
        rids = sorted(set(RESOURCE_ID_REGEX.findall(text)))

        obs_list: list[EvidenceObservation] = []

        if "deleted_account_reference" in name_lower:
            for rid in [r for r in rids if r.startswith("tombstone_")]:
                obs_list.append(
                    EvidenceObservation(
                        evidence_id=file_id,
                        evidence_captured_at=captured_at,
                        observed_at=captured_at,
                        source_kind="image",
                        system_id="identity_service",
                        resource_id=rid,
                        data_category="ACCOUNT_TOMBSTONE",
                        observed_state="REDACTED",
                        pii_exposed=False,
                        subject_keys=uids,
                    )
                )
            return obs_list

        if "object_storage_browser" in name_lower:
            m_pdf = re.search(r"delivery_confirmation_(\d+)\.pdf", text)
            if m_pdf:
                obs_list.append(
                    EvidenceObservation(
                        evidence_id=file_id,
                        evidence_captured_at=captured_at,
                        observed_at=captured_at,
                        source_kind="image",
                        system_id="object_storage",
                        resource_id="object_" + m_pdf.group(1),
                        data_category="SUPPORT_ATTACHMENT",
                        observed_state="PRESENT",
                        pii_exposed=True,
                        subject_keys=emails | uids,
                        details={"file_name": m_pdf.group(0)},
                    )
                )
            return obs_list

        if "security_audit_explorer" in name_lower:
            for rid in [r for r in rids if r.startswith("audit_record_")]:
                obs_list.append(
                    EvidenceObservation(
                        evidence_id=file_id,
                        evidence_captured_at=captured_at,
                        observed_at=captured_at,
                        source_kind="image",
                        system_id="security_service",
                        resource_id=rid,
                        data_category="SECURITY_AUDIT_LOG",
                        observed_state="PRESENT",
                        pii_exposed=False,
                        subject_keys=uids,
                    )
                )
            return obs_list

        if "connector_management_console" in name_lower:
            for rid in [r for r in rids if r.startswith("data_flow_")]:
                row_keys = self._keys_in_same_row(row_texts, rid)
                obs_list.append(
                    EvidenceObservation(
                        evidence_id=file_id,
                        evidence_captured_at=captured_at,
                        observed_at=captured_at,
                        source_kind="image",
                        system_id="integration_service",
                        resource_id=rid,
                        data_category="DATA_FLOW",
                        observed_state="ACTIVE",
                        pii_exposed=False,
                        subject_keys=row_keys,
                    )
                )
            return obs_list

        if "search_index_inspector" in name_lower:
            for rid in [r for r in rids if r.startswith("search_")]:
                row_keys = self._keys_in_same_row(row_texts, rid)
                obs_list.append(
                    EvidenceObservation(
                        evidence_id=file_id,
                        evidence_captured_at=captured_at,
                        observed_at=captured_at,
                        source_kind="image",
                        system_id="search_service",
                        resource_id=rid,
                        data_category="SEARCH_INDEX_ENTRY",
                        observed_state="PRESENT",
                        pii_exposed=True,
                        subject_keys=row_keys,
                    )
                )
            return obs_list

        if "customer_export_console" in name_lower:
            for rid in [r for r in rids if r.startswith("export_")]:
                row_keys = self._keys_in_same_row(row_texts, rid)
                obs_list.append(
                    EvidenceObservation(
                        evidence_id=file_id,
                        evidence_captured_at=captured_at,
                        observed_at=captured_at,
                        source_kind="image",
                        system_id="export_service",
                        resource_id=rid,
                        data_category="USER_EXPORT",
                        observed_state="PRESENT",
                        pii_exposed=True,
                        subject_keys=row_keys,
                    )
                )
            return obs_list

        if "backup_restore_console" in name_lower:
            for rid in [r for r in rids if r.startswith("backup_")]:
                row_keys = self._keys_in_same_row(row_texts, rid)
                if row_keys:
                    obs_list.append(
                        EvidenceObservation(
                            evidence_id=file_id,
                            evidence_captured_at=captured_at,
                            observed_at=captured_at,
                            source_kind="image",
                            system_id="backup_service",
                            resource_id=rid,
                            data_category="BACKUP_ARCHIVE",
                            observed_state="ACTIVE",
                            pii_exposed=False,
                            subject_keys=row_keys,
                        )
                    )
            return obs_list

        # Single-subject dashboards: account_admin_console, analytics_profile_view, marketing_profile_console, support_ticket_console
        all_keys = emails | uids | phones
        for rid in rids:
            prefix = rid.rsplit("_", 1)[0]
            sys_map = {
                "account": ("account_service", "USER_PROFILE"),
                "analytics": ("analytics_platform", "ANALYTICS_PROFILE"),
                "marketing": ("marketing_platform", "MARKETING_PROFILE"),
                "support": ("support_platform", "SUPPORT_MESSAGE"),
            }
            if prefix in sys_map:
                sys_id, cat = sys_map[prefix]
                obs_list.append(
                    EvidenceObservation(
                        evidence_id=file_id,
                        evidence_captured_at=captured_at,
                        observed_at=captured_at,
                        source_kind="image",
                        system_id=sys_id,
                        resource_id=rid,
                        data_category=cat,
                        observed_state="PRESENT",
                        pii_exposed=True,
                        subject_keys=all_keys,
                    )
                )
        return obs_list

    def _keys_in_same_row(self, row_texts: list[str], rid: str) -> set[str]:
        """Extract emails/user_ids on the same visual table row as rid."""
        keys: set[str] = set()
        for row in row_texts:
            if re.search(rf"\b{re.escape(rid)}\b", row):
                # Ignore right-hand activity feed snippets when multiple IDs appear in sidebar
                for em in EMAIL_REGEX.findall(row):
                    keys.add(normalize_email(em))
                for uid in USER_ID_REGEX.findall(row):
                    keys.add(uid)
        return keys
