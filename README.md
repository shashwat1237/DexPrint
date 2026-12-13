# DexPrint: Obfuscation-Resilient Android APK Static Analyzer & SDK Churn Engine

DexPrint is a deterministic, pure-Python Android APK binary static analyzer, MinHash SDK fingerprinter, and PostgreSQL 15+ temporal SDK churn engine built for high-scale mobile telemetry without LLM wrappers, `apktool`, `jadx`, `aapt`, or `androguard`.

---

## Core Engineering Highlights

- **100% Pure-Python Binary Parsers (`engine/`)**:
  - `dex_parser.py`: Parses Dalvik Executable (`dex\n035`–`041`) 112-byte headers, inline-fastpath ULEB128 string lengths, MUTF-8 `string_ids`, `type_ids`, and `class_defs` via `memoryview` + `struct.iter_unpack`.
  - `axml_parser.py`: Parses Android Binary XML (`RES_XML_TYPE`, `RES_STRING_POOL_TYPE` UTF-8 & UTF-16LE, `RES_XML_RESOURCE_MAP_TYPE`, `RES_XML_START_ELEMENT_TYPE`) with graceful partial-parse fallback (`AXML_PARTIAL_PARSE`).
  - `elf_inspector.py`: Bounded `ELF32`/`ELF64` `.dynstr`/`.strtab` and stripped ASCII symbol scanner for native `.so` libraries.
- **Memory-Bounded Streaming & ZIP-Bomb Protection (`engine/analyzer.py`)**:
  - Reads only the ZIP Central Directory first, skipping media/resources (`res/`, `assets/`).
  - Enforces hard caps: `35 MB` max APK fetch, `30 MB` max single decompressed entry, `80 MB` max total decompressed bytes, `100x` max compression ratio, `<= 2 MB` per `.so` (max 10 `.so` files), and per-hop SSRF validation on HTTP redirects.
  - Reports split stage timings: `download_ms`, `parse_ms`, `fingerprint_ms`, and `total_ms`.
- **Obfuscation-Resilient Multi-Signal Fingerprinting (`engine/fingerprinter.py`, `engine/minhash.py`)**:
  - Curated 30-SDK signature registry combining native `.so` libraries (`+0.60`), Android OS-required manifest components (`+0.50`, ignoring opt-out `meta-data` flags like `value="false"`), distinctive DEX string literals (`+0.45`–`+0.55`), and package prefixes (`+0.35` baseline).
  - Deterministic 128-permutation MinHash over deduplicated 32-bit CRC32 hashes of capped distinctive DEX strings, storing the first 16 bands (`minhash_prefix BIGINT[]`) in PostgreSQL for structural similarity queries (`minhash_prefix && $1`).
- **PostgreSQL 15+ Temporal Churn & `EXPLAIN (ANALYZE, BUFFERS)` (`sql/`, `scripts/`)**:
  - Normalized schema (`apps`, `app_versions`, `sdks`, `sdk_detections`, `parse_warnings`, `benchmark_runs`) using raw parameterized SQL via `psycopg` v3 (`prepare_threshold=None`) and `pg` (PgBouncer/Transaction Pooler safe, zero ORMs).
  - Seeded live on Supabase PostgreSQL 17 with **26 real multi-version F-Droid APKs** across 9 apps + **150,000 synthetic `app_versions`** + **454,642 `sdk_detections`** (`180.47 MB` total database footprint with indexes, well inside free-tier 512 MB caps).

---

## 5-Step Free-Tier Deployment (Supabase / Neon + Vercel)

1. **Provision Free-Tier PostgreSQL 15+**:
   Create a free project on [Supabase](https://supabase.com) or [Neon](https://neon.tech) and copy the Transaction Pooler connection string (port `6543` for Supabase).

2. **Configure Local Environment & Python Dependencies**:
   ```bash
   cp .env.example .env
   # Edit .env and set DATABASE_URL=...
   python -m pip install -r requirements-dev.txt
   ```
   *(Root `requirements.txt` contains only `httpx>=0.27.0` so the Vercel Python Serverless bundle stays minimal.)*

3. **Seed Real F-Droid APKs + 150k Synthetic Scale Rows**:
   ```bash
   python scripts/seed_db.py
   ```

4. **Run Automated `EXPLAIN (ANALYZE, BUFFERS)` Benchmarks**:
   ```bash
   python scripts/run_benchmarks.py
   ```

5. **Deploy Monorepo to Vercel**:
   ```bash
   npm install
   npx vercel --prod
   ```
   Set `DATABASE_URL` in Vercel Project Environment Variables. Vercel deploys the Next.js App Router frontend/API routes alongside the Python Serverless Function at `api/py/analyze.py`.

---

## Local Development & CLI Usage

### CLI Scanner
```bash
python cli.py scan https://f-droid.org/repo/com.looker.droidify_780.apk
python cli.py scan https://f-droid.org/repo/com.looker.droidify_780.apk --simulate-r8 --json
```

### Run Unit Tests
```bash
pytest -v
```

### Run Full-Stack Locally (Next.js + Python Serverless Dev Proxy)
Terminal 1 (Python live analyzer on `127.0.0.1:8000`):
```bash
python api/py/analyze.py
```
Terminal 2 (Next.js frontend + Postgres API routes on `localhost:3000`):
```bash
npm run dev
```
*(In development only, `next.config.mjs` rewrites `/api/py/*` to `http://127.0.0.1:8000/api/py/*`; in Vercel production, `/api/py/analyze` routes directly to `api/py/analyze.py`.)*

---

## Measured Benchmarks (Observed Live)

### 1. Pure-Python Engine Optimization (`com.looker.droidify` v0.7.8, 7,015 classes / 46,054 strings)
- **Before optimization** (unbounded 120k-shingle MinHash + `tracemalloc` allocation hooks + 20 regex passes): `5,866.1`–`8,297.3 ms`
- **After optimization** (`memoryview` + `struct.iter_unpack` + C-speed `str.__contains__` + deduplicated CRC32 MinHash):
  - `parse_ms`: **`170.13 ms`**
  - `fingerprint_ms`: **`332.97 ms`**
  - Combined `parse_ms + fingerprint_ms`: **`503.10 ms`** (**11.7x–16.5x faster**; `download_ms = 2,233.04 ms` isolated separately)

### 2. 10-APK R8 Obfuscation Recall & Negative-Control Precision (`scripts/test_obfuscation_resilience.py`)

Measured across 10 real F-Droid APKs under `--simulate-r8` (100% of DEX class descriptors & package prefixes stripped):

| Package | Version | Baseline SDKs | Naive R8 | DexPrint R8 | Recall | Signals (SO / Manifest / DEX) | Parse+FP (ms) |
|---|---|---:|---:|---:|---:|---|---:|
| `com.looker.droidify` | v0.7.8 | 5 | 0 | 5 | **100.0%** | 0 / 2 / 4 | 446.9 |
| `com.beemdevelopment.aegis` | v3.4.3 | 2 | 0 | 2 | **100.0%** | 0 / 1 / 2 | 410.3 |
| `com.aurora.store` | v4.8.5 | 6 | 0 | 6 | **100.0%** | 0 / 2 / 5 | 723.5 |
| `de.danoeh.antennapod` | v3.13.0 | 7 | 0 | 7 | **100.0%** | 1 / 3 / 5 | 599.1 |
| `org.schabi.newpipe` | v0.29.3 | 8 | 0 | 8 | **100.0%** | 0 / 3 / 6 | 860.0 |
| `com.fsck.k9` | v26.0 | 7 | 0 | 7 | **100.0%** | 0 / 2 / 6 | 702.6 |
| `net.thunderbird.android` | v26.0 | 7 | 0 | 7 | **100.0%** | 0 / 2 / 6 | 712.3 |
| `org.fdroid.fdroid` | v2.0.3 | 8 | 0 | 8 | **100.0%** | 0 / 3 / 6 | 1412.0 |
| `me.zhanghai.android.files` | v1.7.5 | 1 | 0 | 1 | **100.0%** | 0 / 0 / 1 | 540.4 |
| `org.breezyweather` | v6.2.2_freenet | 6 | 0 | 6 | **100.0%** | 0 / 2 / 5 | 494.5 |

- **Overall R8 Recall**: Naive Package Matcher **`0.0%` (0/57)** vs. DexPrint Resilient Engine **`100.0%` (57/57)**
- **Negative-Control False Positives** (9 commercial Play-Store SDKs: `stripe`, `google-admob`, `appsflyer`, `facebook-sdk`, `adjust`, `firebase-core`, `firebase-crashlytics`, `onesignal`, `mixpanel` across all 10 F-Droid APKs): **`0`** (`100%` precision)
- **Resilient Signal Breakdown**: `native_so=1`, `manifest=20`, `dex_string=46`

### 3. Live PostgreSQL 17 `EXPLAIN (ANALYZE, BUFFERS)` (`scripts/run_benchmarks.py`)

Measured on live Supabase (`150,026` `app_versions` rows, `454,642` `sdk_detections` rows, `target sdk_id=6` OkHttp, warm buffer pool):
- **`COPY FROM STDIN` Ingestion**: `150,000` `app_versions` in `9.69s` (`15,481 rows/s`); `454,499` `sdk_detections` in `16.41s` (`27,690 rows/s`)
- **Database Footprint (`pg_database_size`)**: **`180.47 MB`** (`app_versions`: `90.34 MB`, `sdk_detections`: `74.29 MB`, `apps`: `4.87 MB`)

| Query Key | Before (ms) | After (ms) | Speedup | Before Buffers | After Buffers |
|---|---:|---:|---:|---|---|
| `sdk_churn_events` | 204.81 | 174.76 | **1.17x** | `shared hit=16457` | `shared hit=2849` |
| `obfuscated_sdk_adoption` | 42.99 | 0.75 | **57.16x** | `shared hit=5414` | `shared hit=522` |
| `sdk_cooccurrence` | 155.46 | 79.65 | **1.95x** | `shared hit=22278` | `shared hit=14949` |

---

## 4 Documented Failure Modes

1. **Packed / Encrypted DEX Stubs (Qihoo 360, Bangcle, SecNeo, Jiagu)**: App bytecode is encrypted in native `.so` / `assets/` payloads and decrypted at runtime, leaving only a stub `classes.dex`. *Mitigation*: Emit low-class stub warnings, retain native `.so` packer and manifest signals, and queue for dynamic instrumentation.
2. **Runtime `DexClassLoader` / Play Feature Delivery**: Dynamically loaded modules are absent from static `classes*.dex`. *Mitigation*: Surface `DexClassLoader` / `SplitCompat` markers as partial-visibility warnings.
3. **High-Collision Generic DEX Strings & Opt-Out Manifest Flags**: Common protocol strings (`http/1.1`) or opt-out `<meta-data>` toggles (`firebase_crashlytics_collection_enabled=false`) can cause false positives. *Mitigation*: Stopword/length filtering, requiring `>= 2` distinct resilient string hits or `>= 1` URL marker (`://`), and ignoring `meta-data` entries with `false`/`0` values.
4. **Write Amplification & Index Bloat at Daily Petabyte Scale**: Maintaining 4 composite/partial B-trees during continuous multi-billion-row crawls causes random page splits. *Mitigation*: Content-address DEX binaries by `dex_sha256`, hash-partition `sdk_detections` by `app_id`, and `COPY` into unindexed staging partitions before attaching.
