-- DexPrint Core Normalized Schema (PostgreSQL 15+)
-- Deliberately omits secondary indexes (added separately in 002_indexes.sql for EXPLAIN ANALYZE benchmarks).

CREATE TABLE IF NOT EXISTS apps (
  id BIGSERIAL PRIMARY KEY,
  package_name TEXT UNIQUE NOT NULL,
  display_name TEXT NOT NULL,
  category TEXT NOT NULL,
  first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS app_versions (
  id BIGSERIAL PRIMARY KEY,
  app_id BIGINT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  version_code BIGINT NOT NULL,
  version_name TEXT NOT NULL,
  apk_sha256 CHAR(64) UNIQUE NOT NULL,
  apk_size_bytes BIGINT NOT NULL,
  bytes_read_bytes BIGINT NOT NULL,
  dex_count INT NOT NULL,
  class_count INT NOT NULL,
  string_count INT NOT NULL,
  obfuscation_ratio REAL NOT NULL,
  parse_ms REAL NOT NULL,
  peak_mem_mb REAL NOT NULL,
  minhash_prefix BIGINT[] NOT NULL,
  source_type TEXT NOT NULL CHECK (source_type IN ('real_apk', 'synthetic_bench')),
  scanned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (app_id, version_code)
);

CREATE TABLE IF NOT EXISTS sdks (
  id SMALLSERIAL PRIMARY KEY,
  slug TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  category TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sdk_detections (
  app_version_id BIGINT NOT NULL REFERENCES app_versions(id) ON DELETE CASCADE,
  sdk_id SMALLINT NOT NULL REFERENCES sdks(id) ON DELETE CASCADE,
  confidence REAL NOT NULL,
  detection_mode TEXT NOT NULL,
  matched_by_package BOOLEAN NOT NULL,
  matched_by_resilient BOOLEAN NOT NULL,
  evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
  PRIMARY KEY (app_version_id, sdk_id)
);

CREATE TABLE IF NOT EXISTS parse_warnings (
  id BIGSERIAL PRIMARY KEY,
  app_version_id BIGINT NOT NULL REFERENCES app_versions(id) ON DELETE CASCADE,
  file_entry TEXT NOT NULL,
  warning_code TEXT NOT NULL,
  message TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS benchmark_runs (
  id SERIAL PRIMARY KEY,
  query_key TEXT UNIQUE NOT NULL,
  query_title TEXT NOT NULL,
  sql_text TEXT NOT NULL,
  app_version_rows BIGINT NOT NULL,
  detection_rows BIGINT NOT NULL,
  before_ms REAL NOT NULL,
  after_ms REAL NOT NULL,
  speedup_factor REAL NOT NULL,
  before_buffers TEXT NOT NULL,
  after_buffers TEXT NOT NULL,
  plan_before TEXT NOT NULL,
  plan_after TEXT NOT NULL,
  ran_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
