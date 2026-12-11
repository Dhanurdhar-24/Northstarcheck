"""Identity resolution across current snapshots and historical audit logs."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import re
import pandas as pd

from data_loader import parse_iso_timestamp


def normalize_email(value: str | None) -> str:
    """Normalize an email address for case-insensitive exact matching."""
    if not value:
        return ""
    return str(value).strip().lower()


def normalize_phone(value: str | None) -> str:
    """Normalize a phone string while keeping its canonical stripped representation."""
    if not value:
        return ""
    return re.sub(r"\s+", " ", str(value).strip())


def normalize_phone_digits(value: str | None) -> str:
    """Extract digits only from a phone number for format-tolerant matching."""
    if not value:
        return ""
    return re.sub(r"\D", "", str(value))


def normalize_name(value: str | None) -> str:
    """Normalize a personal name for comparison."""
    if not value:
        return ""
    return re.sub(r"\s+", " ", str(value).strip().lower())


def sha256_email(email: str) -> str:
    """Compute lowercase SHA-256 hex digest for an email address."""
    norm = normalize_email(email)
    if not norm:
        return ""
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


@dataclass
class AuditChange:
    """One historical field change from user_audit_log.csv."""

    audit_id: str
    user_id: str
    event_time: datetime
    field_name: str
    old_value: str
    new_value: str


@dataclass
class IdentityProfile:
    """Complete resolved identity profile for a customer at a cutoff timestamp."""

    user_id: str
    current_name: str
    current_email: str
    current_phone: str
    current_email_hash: str
    emails: set[str] = field(default_factory=set)
    phones: set[str] = field(default_factory=set)
    phone_digits: set[str] = field(default_factory=set)
    email_hashes: set[str] = field(default_factory=set)
    names: set[str] = field(default_factory=set)
    audit_ids: list[str] = field(default_factory=list)

    def all_exact_keys(self) -> set[str]:
        """Return all unambiguous direct lookup keys (user_id, emails, hashes, phones)."""
        keys: set[str] = {self.user_id}
        keys.update(self.emails)
        keys.update(self.email_hashes)
        keys.update(self.phones)
        return {k for k in keys if k}


class IdentityResolver:
    """Resolves customers across user_identities.csv and user_audit_log.csv without cross-user collisions."""

    def __init__(self, user_identities: pd.DataFrame, user_audit_log: pd.DataFrame) -> None:
        self._users: dict[str, dict[str, str]] = {}
        self._audits_by_user: dict[str, list[AuditChange]] = defaultdict(list)

        # Global collision tracking so shared names never cause cross-customer leaks.
        self._email_to_users: dict[str, set[str]] = defaultdict(set)
        self._hash_to_users: dict[str, set[str]] = defaultdict(set)
        self._phone_to_users: dict[str, set[str]] = defaultdict(set)
        self._phone_digits_to_users: dict[str, set[str]] = defaultdict(set)
        self._name_to_users: dict[str, set[str]] = defaultdict(set)

        for _, row in user_identities.iterrows():
            uid = row["user_id"].strip()
            self._users[uid] = {
                "user_id": uid,
                "name": row["name"].strip(),
                "email": normalize_email(row["email"]),
                "phone": normalize_phone(row["phone"]),
                "email_hash": row["email_hash"].strip().lower(),
                "updated_at": row["updated_at"].strip(),
            }
            if self._users[uid]["email"]:
                self._email_to_users[self._users[uid]["email"]].add(uid)
                self._hash_to_users[sha256_email(self._users[uid]["email"])].add(uid)
            if self._users[uid]["email_hash"]:
                self._hash_to_users[self._users[uid]["email_hash"]].add(uid)
            if self._users[uid]["phone"]:
                self._phone_to_users[self._users[uid]["phone"]].add(uid)
                digits = normalize_phone_digits(self._users[uid]["phone"])
                if digits:
                    self._phone_digits_to_users[digits].add(uid)
            norm_name = normalize_name(self._users[uid]["name"])
            if norm_name:
                self._name_to_users[norm_name].add(uid)

        for _, row in user_audit_log.iterrows():
            uid = row["user_id"].strip()
            dt = parse_iso_timestamp(row["event_time"])
            if dt is None:
                continue
            field_name = row["field_name"].strip()
            old_val = row["old_value"].strip()
            new_val = row["new_value"].strip()
            change = AuditChange(
                audit_id=row["audit_id"].strip(),
                user_id=uid,
                event_time=dt,
                field_name=field_name,
                old_value=old_val,
                new_value=new_val,
            )
            self._audits_by_user[uid].append(change)

            for val in (old_val, new_val):
                if not val:
                    continue
                if field_name == "email":
                    em = normalize_email(val)
                    self._email_to_users[em].add(uid)
                    self._hash_to_users[sha256_email(em)].add(uid)
                elif field_name == "email_hash":
                    self._hash_to_users[val.lower()].add(uid)
                elif field_name == "phone":
                    ph = normalize_phone(val)
                    self._phone_to_users[ph].add(uid)
                    digits = normalize_phone_digits(ph)
                    if digits:
                        self._phone_digits_to_users[digits].add(uid)
                elif field_name == "name":
                    nm = normalize_name(val)
                    self._name_to_users[nm].add(uid)

        for uid in self._audits_by_user:
            self._audits_by_user[uid].sort(key=lambda c: c.event_time)

    def get_profile(self, user_id: str, audit_at: datetime | None = None) -> IdentityProfile:
        """Build the IdentityProfile for user_id using audit history at or before audit_at."""
        if user_id not in self._users:
            raise KeyError(f"Unknown user_id: {user_id}")
        base = self._users[user_id]
        profile = IdentityProfile(
            user_id=user_id,
            current_name=base["name"],
            current_email=base["email"],
            current_phone=base["phone"],
            current_email_hash=base["email_hash"],
        )
        if base["email"]:
            profile.emails.add(base["email"])
            profile.email_hashes.add(sha256_email(base["email"]))
        if base["email_hash"]:
            profile.email_hashes.add(base["email_hash"])
        if base["phone"]:
            profile.phones.add(base["phone"])
            digits = normalize_phone_digits(base["phone"])
            if digits:
                profile.phone_digits.add(digits)
        if base["name"]:
            profile.names.add(normalize_name(base["name"]))

        for change in self._audits_by_user.get(user_id, []):
            if audit_at is not None and change.event_time > audit_at:
                continue
            profile.audit_ids.append(change.audit_id)
            for val in (change.old_value, change.new_value):
                if not val:
                    continue
                if change.field_name == "email":
                    em = normalize_email(val)
                    profile.emails.add(em)
                    profile.email_hashes.add(sha256_email(em))
                elif change.field_name == "email_hash":
                    profile.email_hashes.add(val.lower())
                elif change.field_name == "phone":
                    ph = normalize_phone(val)
                    profile.phones.add(ph)
                    digits = normalize_phone_digits(ph)
                    if digits:
                        profile.phone_digits.add(digits)
                elif change.field_name == "name":
                    profile.names.add(normalize_name(val))

        return profile

    def resolve_by_email(self, email: str, audit_at: datetime | None = None) -> IdentityProfile | None:
        """Resolve a deletion request email (current or historical) to a single IdentityProfile."""
        norm = normalize_email(email)
        if not norm:
            return None
        candidates = self._email_to_users.get(norm, set())
        if len(candidates) != 1:
            return None
        uid = next(iter(candidates))
        return self.get_profile(uid, audit_at=audit_at)

    def match_value_to_users(self, value: str | None, allow_unique_name: bool = False) -> set[str]:
        """Match an observed identifier string to zero or more user_ids safely."""
        if not value:
            return set()
        raw = str(value).strip()
        if not raw or raw.lower() in {"null", "none", "nan", "n/a"}:
            return set()

        if raw in self._users:
            return {raw}

        em = normalize_email(raw)
        if em in self._email_to_users:
            return set(self._email_to_users[em])

        low = raw.lower()
        if low in self._hash_to_users:
            return set(self._hash_to_users[low])

        ph = normalize_phone(raw)
        if ph in self._phone_to_users:
            return set(self._phone_to_users[ph])

        digits = normalize_phone_digits(raw)
        if len(digits) >= 7 and digits in self._phone_digits_to_users:
            return set(self._phone_digits_to_users[digits])

        if allow_unique_name:
            nm = normalize_name(raw)
            matched = self._name_to_users.get(nm, set())
            if len(matched) == 1:
                return set(matched)

        return set()

    def is_name_ambiguous(self, name: str | None) -> bool:
        """Return True if multiple distinct user_ids share this normalized name."""
        nm = normalize_name(name)
        return len(self._name_to_users.get(nm, set())) > 1
