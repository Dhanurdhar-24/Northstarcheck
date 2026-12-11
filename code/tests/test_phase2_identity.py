"""Phase 2 tests: Data loading and identity resolution."""

from __future__ import annotations

import sys
from pathlib import Path

CODE_DIR = Path(__file__).resolve().parent.parent
if str(CODE_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_DIR))

from data_loader import load_all_datasets, parse_iso_timestamp
from identity_resolver import IdentityResolver, sha256_email


def test_load_all_datasets_counts() -> None:
    bundle = load_all_datasets()
    assert len(bundle.deletion_requests) == 518
    assert len(bundle.sample_deletion_requests) == 32
    assert len(bundle.sample_output) == 32
    assert len(bundle.user_identities) == 850
    assert len(bundle.user_audit_log) == 306
    assert len(bundle.system_activity) == 4011
    assert len(bundle.deletion_rules) == 15
    assert len(bundle.evidence_files) == 94


def test_resolve_all_sample_and_full_requests() -> None:
    bundle = load_all_datasets()
    resolver = IdentityResolver(bundle.user_identities, bundle.user_audit_log)

    for _, row in bundle.sample_deletion_requests.iterrows():
        cutoff = parse_iso_timestamp(row["audit_at"])
        profile = resolver.resolve_by_email(row["email"], audit_at=cutoff)
        assert profile is not None, f"Failed to resolve {row['case_id']} ({row['email']})"

    for _, row in bundle.deletion_requests.iterrows():
        cutoff = parse_iso_timestamp(row["audit_at"])
        profile = resolver.resolve_by_email(row["email"], audit_at=cutoff)
        assert profile is not None, f"Failed to resolve {row['case_id']} ({row['email']})"


def test_historical_email_and_hash_resolution() -> None:
    bundle = load_all_datasets()
    resolver = IdentityResolver(bundle.user_identities, bundle.user_audit_log)

    # case_10 uses historical email nadia.ionescu@yahoo.com
    p10 = resolver.resolve_by_email("nadia.ionescu@yahoo.com")
    assert p10 is not None
    assert len(p10.emails) >= 2
    assert p10.current_email != "nadia.ionescu@yahoo.com"
    assert sha256_email("nadia.ionescu@yahoo.com") in p10.email_hashes


def test_ambiguous_name_protection() -> None:
    bundle = load_all_datasets()
    resolver = IdentityResolver(bundle.user_identities, bundle.user_audit_log)

    # Mateo Rios, Thandiwe Ndlovu, and Gabriel Costa appear on multiple distinct user_ids
    assert resolver.is_name_ambiguous("Mateo Ríos")
    assert resolver.match_value_to_users("Mateo Ríos", allow_unique_name=True) == set()
    # Direct unique email still resolves cleanly
    assert len(resolver.match_value_to_users("mateo.rios@outlook.com")) == 1
