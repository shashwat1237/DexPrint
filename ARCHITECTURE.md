# DexPrint Architecture & Systems Design

DexPrint is a deterministic, obfuscation-resilient Android APK static analyzer and temporal SDK churn engine built in pure Python (3.11+ stdlib), PostgreSQL 15+, and Next.js App Router (TypeScript).

---

## 1. Memory-Bounded Streaming Ingestion (`engine/analyzer.py`)

Mobile APK archives are ZIP containers often bloated with tens of megabytes of PNG/WebP drawables, audio/video assets, and localized string tables. Calling `zipfile.extractall()` writes gigabytes of wasted disk I/O and exposes crawlers to ZIP-bomb decompression attacks.

DexPrint enforces a strict streaming pipeline:

1. **Bounded Fetch (`<= 35 MB`)**: Remote URLs are streamed via `httpx` with SSRF validation (blocking private, loopback, link-local, multicast, and reserved IP ranges) into a `SpooledTemporaryFile`.
2. **Central Directory Filtering**: `zipfile.ZipFile.infolist()` reads only the trailing ZIP Central Directory without decompressing any entry. Media (`res/`, `assets/`, `META-INF/`) is skipped entirely—achieving **30%–85% archive I/O savings** depending on asset density.
3. **ZIP-Bomb Guards**:
   - Declared per-entry cap: `info.file_size <= 30,000,000` bytes.
   - Compression ratio cap: `info.file_size / max(info.compress_size, 1) <= 100`.
   - Total decompressed budget per APK: `80,000,000` bytes.
   - Streamed chunk reader verifies *actual* decompressed byte count on the fly so spoofed Central Directory `file_size` headers cannot trigger OOM.
4. **Selective Extraction**: Only `AndroidManifest.xml`, `^classes\d*\.dex$`, and up to 10 `lib/<abi>/*.so` buffers (capped at `2 MB` each) are ever materialized in memory.

---

## 2. Pure-Python Binary Parsers

### A. Dalvik Executable (`engine/dex_parser.py`)
Implements the official DEX `035`–`041` binary specification without `dexdump` or `androguard`:
- Validates 112-byte little-endian header (`<8sI20s20I`), `dex\n` magic, and `0x12345678` endian tag.
- Decodes ULEB128 string length prefixes (`read_uleb128`) and Android Modified UTF-8 (`MUTF-8`, handling `0xC0 0x80` null encoding and surrogate pairs).
- Joins `class_defs` (`class_idx`) -> `type_ids` -> `string_ids` to reconstruct all class descriptors (`Lcom/...;`).
- Computes **Obfuscation Ratio** over non-stdlib classes (excluding `Ljava/`, `Ljavax/`, `Landroid/`, `Landroidx/`, `Lkotlin/`, `Ldalvik/`), flagging classes whose outer simple name or non-root package segment is `<= 2` characters (preserving legitimate 2-letter root TLDs like `Lio/sentry/...`).

### B. Android Binary XML (`engine/axml_parser.py`)
Parses compiled AXML chunk streams (`RES_XML_TYPE = 0x0003`):
- Walks sequential chunks (`offset += chunk_size`, guarding against `chunk_size < 8` infinite loops).
- Decodes `RES_STRING_POOL_TYPE` (`0x0001`) supporting both UTF-8 (`flags & 0x100`, dual length prefixes) and UTF-16LE encodings.
- Maps `RES_XML_RESOURCE_MAP_TYPE` (`0x0180`) Android attribute resource IDs (`0x01010003`, `0x0101021b`, etc.) as fallback for `aapt2`-stripped attribute names.
- Extracts `<manifest>`, `<uses-sdk>`, `<uses-permission>`, `<provider>` (`name` + `authorities`), `<service>`, `<receiver>`, `<activity>`, and `<meta-data>`.
- On corrupted/non-standard chunks, preserves already-decoded string pool entries and emits `AXML_PARTIAL_PARSE`.

### C. Bounded Native `.so` Inspector (`engine/elf_inspector.py`)
- Validates `\x7fELF` magic and parses `ELF32` / `ELF64` section headers for `SHT_STRTAB` (`.dynstr` / `.strtab`), falling back to a bounded printable ASCII symbol scan when section headers are stripped.

---

## 3. Obfuscation-Resilient SDK Fingerprinting & MinHash

R8/ProGuard renames Java/Kotlin class descriptors (`Lcom/squareup/okhttp3/OkHttpClient;` -> `La/b/c;`), breaking naive package-prefix scanners. DexPrint fuses 4 independent signal groups:

| Signal Group | Weight | Why It Survives R8 / ProGuard |
|---|---:|---|
| Native `.so` filename / ELF symbols | `+0.60` | JNI symbol names & ABI `.so` filenames are bound at C/C++ compile time (`libflutter.so`, `libsentry.so`). |
| Manifest components | `+0.50` | Android OS requires unobfuscated `provider`, `service`, `receiver`, and `meta-data` keys in `AndroidManifest.xml`. |
| Resilient DEX string literals | `+0.45`–`+0.55` | API endpoints (`https://api.stripe.com/v1`), protocol headers (`X-Sentry-Auth`), and log tags remain plain strings in DEX `string_ids`. Requires `>= 2` hits or `1` URL marker (`://`) to reject false positives. |
| Package prefixes (baseline) | `+0.35` | High precision when unobfuscated; stripped when `simulate_r8=True`. |

Confidence is capped at `0.99` with a `>= 0.45` detection threshold.

**Deterministic 128-Permutation MinHash (`engine/minhash.py`)**:
- Filters noisy DEX descriptors, short tokens (`< 6` chars), pure numbers, and generic stopwords.
- Computes 128 universal hash permutations `h_i(x) = (a_i * x + b_i) % (2^61 - 1)` seeded via `blake2b`.
- Stores the first 16 bands (`minhash_prefix BIGINT[]`) in PostgreSQL for fast structural cohort similarity across app versions.

---

## 4. Relational Schema Tradeoffs (`sql/001_schema.sql` & `sql/002_indexes.sql`)

### Why Normalized `sdk_detections` Beats a Single `JSONB` Column on `app_versions`
Storing all SDK detections as a `JSONB` array on `app_versions` would look simpler for single-app reads, but collapses on analytical queries:
1. **Cross-App Joins & Index Selectivity**: Answering *"which apps installed or churned off SDK X?"* or *"top-10 co-occurring SDKs"* requires a B-tree index keyed by `(sdk_id, app_version_id)`. A GIN index on JSONB cannot support `Index-Only Scan` with `INCLUDE (confidence, detection_mode)` and bloats rapidly.
2. **Write Amplification**: Adding or re-scoring one SDK detection in a normalized row touches one small tuple; updating a `JSONB` array rewrites the entire `app_versions` heap tuple and generates dead tuples across all columns.
3. **Partial Index Precision**: Normalized boolean columns (`matched_by_resilient`, `matched_by_package`) enable compact partial indexes (`WHERE matched_by_resilient = TRUE AND matched_by_package = FALSE`), indexing only obfuscated-only rows instead of the entire table.

### Targeted Index Design (`002_indexes.sql`)
- `idx_app_versions_app_ver_desc ON app_versions (app_id, version_code DESC) INCLUDE (id, version_name, scanned_at)`: Eliminates sort nodes in `DISTINCT ON (app_id)` and `LAG() OVER (PARTITION BY app_id ORDER BY version_code)`.
- `idx_sdk_detections_sdk_ver ON sdk_detections (sdk_id, app_version_id) INCLUDE (confidence, detection_mode, matched_by_resilient)`: Enables Index-Only Scans for SDK-centric lookups.
- `idx_app_versions_real_only ON app_versions (scanned_at DESC) WHERE source_type = 'real_apk'`: Keeps live UI queries over real APKs sub-millisecond regardless of synthetic/historical scale.
- `idx_sdk_detections_resilient_only ON sdk_detections (sdk_id, app_version_id) WHERE matched_by_resilient = TRUE AND matched_by_package = FALSE`: Isolates obfuscated-only cohort queries.

---

## 5. Petabyte-Scale Migration Path

To scale DexPrint from 150k versions (~150 MB) to billions of daily crawled APKs:
1. **Content-Addressed DEX Deduplication**: Key parsed DEX outputs by `dex_sha256` (`dex_blobs` table). Minor app updates frequently ship identical third-party multidex shards (`classes2.dex`); deduplicating skips redundant DEX parsing and MinHash computation.
2. **Hash-Partitioned `sdk_detections`**: Partition `sdk_detections` by `app_id` (64–256 hash partitions) so per-partition B-trees stay memory-resident in `shared_buffers` and `VACUUM` runs concurrently per shard.
3. **Staged Bulk Ingestion**: Stream crawler outputs into unindexed staging partitions via `COPY FROM STDIN`, build indexes once per batch, and `ATTACH PARTITION`—eliminating continuous random B-tree page splits.
4. **Columnar Cold Archive**: Offload historical `app_versions` > 180 days to Parquet on object storage (DuckDB/ClickHouse/Iceberg) while keeping the latest 5 versions per app hot in PostgreSQL.

---

## 6. Documented Failure Modes

1. **Packed / Encrypted DEX Stubs (Qihoo 360, Bangcle, SecNeo, Jiagu)**: Real bytecode is encrypted inside native `.so` / `assets/` payloads and decrypted via `JNI_OnLoad`. *Mitigation*: Emit stub/low-class warnings, still inspect `.so` packer signatures + manifest components, and route to dynamic unpacking queues.
2. **Runtime `DexClassLoader` / Play Feature Delivery**: Dynamically downloaded bytecode is absent from static `classes*.dex`. *Mitigation*: Surface `DexClassLoader` / `SplitCompat` call-site markers as partial-visibility warnings.
3. **High-Collision Generic DEX Strings**: Common protocol strings (`http/1.1`) appear across unrelated stacks. *Mitigation*: Stopword/length filtering, requiring `>= 2` resilient string hits or `>= 1` URL endpoint (`://`).
4. **B-Tree Write Amplification Under Continuous Crawls**: Unbatched row-by-row updates fragment indexes. *Mitigation*: `COPY` batching, `dex_sha256` deduplication, hash partitioning, and deferred partition index builds.
