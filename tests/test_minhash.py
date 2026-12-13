"""Unit tests for deterministic 128-permutation MinHash and string filtering."""

from __future__ import annotations

from engine.minhash import (
    compute_minhash,
    exact_jaccard,
    filter_dex_strings,
    minhash_jaccard,
    shingle_strings,
    to_pg_prefix,
)


def test_minhash_determinism() -> None:
    strings = [
        "https://api.stripe.com/v1",
        "X-Stripe-User-Agent",
        "okhttp/4.12.0",
        "OkHttp-Selected-Protocol",
    ]
    shingles = shingle_strings(strings)
    sig1 = compute_minhash(shingles)
    sig2 = compute_minhash(shingles)

    assert len(sig1) == 128
    assert sig1 == sig2
    assert len(to_pg_prefix(sig1)) == 16
    assert all(0 <= v < (1 << 61) - 1 for v in sig1)


def test_minhash_jaccard_accuracy() -> None:
    base = [f"sdk.unique.endpoint.{i}.example.com" for i in range(40)]
    overlap = base[:30] + [f"other.feature.token.{i}" for i in range(10)]
    disjoint = [f"completely.different.library.{i}" for i in range(40)]

    s_base = shingle_strings(base)
    s_overlap = shingle_strings(overlap)
    s_disjoint = shingle_strings(disjoint)

    sig_base = compute_minhash(s_base)
    sig_overlap = compute_minhash(s_overlap)
    sig_disjoint = compute_minhash(s_disjoint)

    est_overlap = minhash_jaccard(sig_base, sig_overlap)
    true_overlap = exact_jaccard(s_base, s_overlap)
    est_disjoint = minhash_jaccard(sig_base, sig_disjoint)

    assert abs(est_overlap - true_overlap) < 0.15
    assert est_overlap > 0.45
    assert est_disjoint < 0.15


def test_filter_dex_strings_discards_noise() -> None:
    raw = [
        "a",
        "12345678",
        "deadbeef",
        "Lcom/example/MainActivity;",
        "[Ljava/lang/String;",
        "android",
        "https://sentry.io/api/42/store/",
        "OkHttp ConnectionPool",
    ]
    filtered = filter_dex_strings(raw)
    assert filtered == [
        "https://sentry.io/api/42/store/",
        "OkHttp ConnectionPool",
    ]
