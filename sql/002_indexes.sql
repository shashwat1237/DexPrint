-- DexPrint Targeted Composite, Covering (INCLUDE), and Partial Indexes
-- Applied after baseline unindexed EXPLAIN ANALYZE measurements.

CREATE INDEX IF NOT EXISTS idx_app_versions_app_ver_desc
  ON app_versions (app_id, version_code DESC)
  INCLUDE (id, version_name, scanned_at);

CREATE INDEX IF NOT EXISTS idx_sdk_detections_sdk_ver
  ON sdk_detections (sdk_id, app_version_id)
  INCLUDE (confidence, detection_mode, matched_by_resilient);

CREATE INDEX IF NOT EXISTS idx_app_versions_real_only
  ON app_versions (scanned_at DESC)
  WHERE source_type = 'real_apk';

CREATE INDEX IF NOT EXISTS idx_sdk_detections_resilient_only
  ON sdk_detections (sdk_id, confidence DESC, app_version_id)
  WHERE matched_by_resilient = TRUE AND matched_by_package = FALSE;
