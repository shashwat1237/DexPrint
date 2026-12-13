"""Deterministic 128-permutation MinHash & Jaccard similarity over filtered DEX strings."""

from __future__ import annotations

import hashlib
import re
import zlib
from typing import Iterable, Sequence

MERSENNE_PRIME = (1 << 61) - 1
NUM_PERMUTATIONS = 128
MAX_CANDIDATE_STRINGS = 4_000
MAX_MINHASH_ELEMENTS = 1_500

TOKEN_RE = re.compile(r"[a-z0-9._:/-]{4,}")
HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")

GENERIC_STOPWORDS = frozenset(
    {
        "android",
        "androidx",
        "kotlin",
        "string",
        "object",
        "boolean",
        "integer",
        "default",
        "unknown",
        "content",
        "context",
        "builder",
        "factory",
        "manager",
        "service",
        "activity",
        "fragment",
        "adapter",
        "listener",
        "callback",
        "handler",
        "message",
        "version",
        "enabled",
        "disabled",
        "success",
        "failed",
        "timeout",
        "connect",
        "network",
        "request",
        "response",
        "headers",
        "metadata",
        "config",
        "options",
        "values",
        "params",
        "result",
        "status",
    }
)


def _generate_coefficients(num_perm: int = NUM_PERMUTATIONS) -> tuple[tuple[int, int], ...]:
    """Deterministically derive (a_i, b_i) universal hash coefficients from blake2b."""
    coeffs: list[tuple[int, int]] = []
    for i in range(num_perm):
        digest_a = hashlib.blake2b(f"dexprint:a:{i}".encode("ascii"), digest_size=8).digest()
        digest_b = hashlib.blake2b(f"dexprint:b:{i}".encode("ascii"), digest_size=8).digest()
        a_val = (int.from_bytes(digest_a, "little") % (MERSENNE_PRIME - 1)) + 1
        b_val = int.from_bytes(digest_b, "little") % MERSENNE_PRIME
        coeffs.append((a_val, b_val))
    return tuple(coeffs)


HASH_COEFFICIENTS = _generate_coefficients(NUM_PERMUTATIONS)


def is_noise_string(s: str) -> bool:
    """Return True if a DEX string is too short, too long, a descriptor, or generic boilerplate."""
    n = len(s)
    if n < 6 or n > 160:
        return True
    c0 = s[0]
    if (c0 == "L" or c0 == "[") and (";" in s or "/" in s):
        return True
    stripped = s.strip()
    if len(stripped) < 6:
        return True
    if stripped.isdigit() or HEX_ONLY_RE.fullmatch(stripped):
        return True
    if stripped.lower() in GENERIC_STOPWORDS:
        return True
    return False


def filter_dex_strings(strings: Iterable[str], max_unique: int = 80_000) -> list[str]:
    """Deduplicate and filter raw DEX strings down to distinctive literals."""
    seen: set[str] = set()
    filtered: list[str] = []
    add_seen = seen.add
    append_filtered = filtered.append
    for s in strings:
        if s in seen or is_noise_string(s):
            continue
        add_seen(s)
        append_filtered(s)
        if len(filtered) >= max_unique:
            break
    return filtered


def _crc61(data: bytes) -> int:
    """Fast C-speed 61-bit hash combining two seeded CRC32 passes."""
    h1 = zlib.crc32(data, 0) & 0xFFFFFFFF
    h2 = zlib.crc32(data, 0x9E3779B9) & 0x1FFFFFFF
    return (h1 << 29) | h2


def shingle_string(s: str, k: int = 5) -> set[str]:
    """Tokenize a literal string into normalized lowercase tokens and bounded k-char shingles."""
    lower = s.strip().lower()
    shingles: set[str] = set()
    for tok in TOKEN_RE.findall(lower):
        if tok not in GENERIC_STOPWORDS:
            shingles.add(tok)
    if len(lower) <= 48:
        if len(lower) >= k:
            for i in range(len(lower) - k + 1):
                shingles.add(lower[i : i + k])
        elif lower:
            shingles.add(lower)
    return shingles


def shingle_strings(
    strings: Iterable[str], k: int = 5, max_shingles: int = MAX_MINHASH_ELEMENTS
) -> set[str]:
    """Build a bounded shingle/token set across distinctive filtered strings."""
    out: set[str] = set()
    for s in strings:
        out.update(shingle_string(s, k=k))
        if len(out) >= max_shingles:
            break
    return out


def hash_filtered_strings(
    filtered_strings: Sequence[str],
    max_elements: int = MAX_MINHASH_ELEMENTS,
) -> list[int]:
    """Deterministically cap to <=4,000 distinctive filtered strings and pre-hash once to 32-bit ints."""
    if len(filtered_strings) > MAX_CANDIDATE_STRINGS:
        candidates = sorted(filtered_strings, key=lambda s: (-min(len(s), 64), s))[
            :MAX_CANDIDATE_STRINGS
        ]
    else:
        candidates = filtered_strings

    hash_set: set[int] = set()
    add_hash = hash_set.add
    crc32 = zlib.crc32

    for s in candidates:
        lower = s.strip().lower()
        add_hash(crc32(lower.encode("utf-8", errors="ignore")))
        for tok in TOKEN_RE.findall(lower):
            if tok not in GENERIC_STOPWORDS:
                add_hash(crc32(tok.encode("utf-8", errors="ignore")))
        if len(hash_set) >= max_elements * 2:
            break

    if not hash_set:
        return []
    if len(hash_set) > max_elements:
        return sorted(hash_set)[:max_elements]
    return sorted(hash_set)


def compute_minhash_from_hashes(
    elem_hashes: Sequence[int], num_perm: int = NUM_PERMUTATIONS
) -> list[int]:
    """Compute deterministic 128-permutation MinHash over a deduplicated integer set."""
    if not elem_hashes:
        return [0] * num_perm
    coeffs = HASH_COEFFICIENTS if num_perm == NUM_PERMUTATIONS else _generate_coefficients(num_perm)
    prime = MERSENNE_PRIME
    return [min((a * x + b) % prime for x in elem_hashes) for a, b in coeffs]


def compute_minhash(shingles: Iterable[str], num_perm: int = NUM_PERMUTATIONS) -> list[int]:
    """Compute a deterministic 128-permutation MinHash signature over `shingles`."""
    crc32 = zlib.crc32
    hash_set = {
        crc32(tok.encode("utf-8", errors="replace"))
        for tok in shingles
    }
    if not hash_set:
        return [0] * num_perm
    elem_hashes = sorted(hash_set)[:MAX_MINHASH_ELEMENTS]
    return compute_minhash_from_hashes(elem_hashes, num_perm=num_perm)


def minhash_jaccard(sig_a: Sequence[int], sig_b: Sequence[int]) -> float:
    """Estimate Jaccard similarity from two equal-length MinHash signatures."""
    if not sig_a or len(sig_a) != len(sig_b):
        return 0.0
    matches = sum(1 for a, b in zip(sig_a, sig_b) if a == b)
    return matches / len(sig_a)


def exact_jaccard(set_a: set[str], set_b: set[str]) -> float:
    """Compute exact Jaccard similarity |A ∩ B| / |A ∪ B|."""
    if not set_a or not set_b:
        return 0.0
    inter = len(set_a & set_b)
    if inter == 0:
        return 0.0
    return inter / len(set_a | set_b)


def to_pg_prefix(sig: Sequence[int], prefix_len: int = 16) -> list[int]:
    """Return the first `prefix_len` MinHash values (all < 2^61-1, safe for PostgreSQL BIGINT[])."""
    return [int(v) for v in sig[:prefix_len]]
