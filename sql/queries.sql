-- DexPrint Documented Analytical PostgreSQL Queries

-- 1. sdk_churn_events: Temporal SDK installs & churns via LAG() window functions
-- Parameters: $1 = sdk_id (SMALLINT)
WITH version_sdk AS (
  SELECT
    av.app_id,
    av.version_code,
    av.version_name,
    CASE WHEN sd.app_version_id IS NOT NULL THEN 1 ELSE 0 END AS has_sdk
  FROM app_versions av
  LEFT JOIN sdk_detections sd
    ON sd.app_version_id = av.id
   AND sd.sdk_id = $1
  WHERE av.app_id IN (
    SELECT DISTINCT av2.app_id
    FROM sdk_detections sd2
    JOIN app_versions av2 ON av2.id = sd2.app_version_id
    WHERE sd2.sdk_id = $1
  )
),
lagged AS (
  SELECT
    app_id,
    version_code,
    version_name,
    has_sdk,
    LAG(has_sdk) OVER (PARTITION BY app_id ORDER BY version_code) AS prev_has_sdk,
    LAG(version_name) OVER (PARTITION BY app_id ORDER BY version_code) AS prev_version_name
  FROM version_sdk
)
SELECT
  a.package_name,
  a.display_name,
  l.prev_version_name,
  l.version_name,
  l.version_code,
  CASE
    WHEN l.prev_has_sdk = 0 AND l.has_sdk = 1 THEN 'INSTALLED'
    ELSE 'CHURNED'
  END AS event_type
FROM lagged l
JOIN apps a ON a.id = l.app_id
WHERE l.prev_has_sdk IS NOT NULL
  AND l.prev_has_sdk <> l.has_sdk
ORDER BY l.version_code DESC, a.id
LIMIT 100;


-- 2. obfuscated_sdk_adoption: Apps where SDK was caught ONLY via resilient signals
-- Parameters: $1 = sdk_id (SMALLINT)
SELECT
  a.package_name,
  a.display_name,
  av.version_code,
  av.version_name,
  av.obfuscation_ratio,
  sd.confidence,
  sd.detection_mode
FROM sdk_detections sd
JOIN app_versions av ON av.id = sd.app_version_id
JOIN apps a ON a.id = av.app_id
WHERE sd.sdk_id = $1
  AND sd.matched_by_resilient = TRUE
  AND sd.matched_by_package = FALSE
  AND sd.confidence >= 0.6
ORDER BY sd.confidence DESC, av.obfuscation_ratio DESC
LIMIT 50;


-- 3. sdk_cooccurrence: Top 10 co-occurring SDKs on the latest version of apps using target SDK
-- Parameters: $1 = sdk_id (SMALLINT)
WITH latest_versions AS (
  SELECT DISTINCT ON (av.app_id)
    av.id AS app_version_id,
    av.app_id
  FROM app_versions av
  ORDER BY av.app_id, av.version_code DESC
),
target_apps AS (
  SELECT lv.app_version_id
  FROM latest_versions lv
  JOIN sdk_detections sd
    ON sd.app_version_id = lv.app_version_id
   AND sd.sdk_id = $1
)
SELECT
  s.slug,
  s.name,
  s.category,
  COUNT(*) AS cooccurrence_count
FROM target_apps ta
JOIN sdk_detections sd2 ON sd2.app_version_id = ta.app_version_id
JOIN sdks s ON s.id = sd2.sdk_id
WHERE sd2.sdk_id <> $1
GROUP BY s.id, s.slug, s.name, s.category
ORDER BY cooccurrence_count DESC
LIMIT 10;


-- 4. sdk_market_share: Latest-version SDK market share across all scanned apps
WITH latest_versions AS (
  SELECT DISTINCT ON (av.app_id)
    av.id AS app_version_id,
    av.source_type
  FROM app_versions av
  ORDER BY av.app_id, av.version_code DESC
)
SELECT
  s.id,
  s.slug,
  s.name,
  s.category,
  COUNT(sd.app_version_id) AS latest_app_count,
  COUNT(sd.app_version_id) FILTER (
    WHERE sd.matched_by_resilient = TRUE AND sd.matched_by_package = FALSE
  ) AS resilient_only_count,
  ROUND(AVG(sd.confidence)::numeric, 3) AS avg_confidence
FROM sdks s
LEFT JOIN sdk_detections sd ON sd.sdk_id = s.id
LEFT JOIN latest_versions lv ON lv.app_version_id = sd.app_version_id
WHERE lv.app_version_id IS NOT NULL OR sd.app_version_id IS NULL
GROUP BY s.id, s.slug, s.name, s.category
ORDER BY latest_app_count DESC, s.name ASC;
