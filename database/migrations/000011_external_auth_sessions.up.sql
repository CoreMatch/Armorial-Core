ALTER TABLE oauth2_access_tokens
  ADD COLUMN site_session_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
  ADD COLUMN primary_authenticated_at DATETIME(6) NULL,
  ADD COLUMN external_auth_provider_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
  ADD COLUMN external_auth_generation BIGINT UNSIGNED NULL,
  ADD INDEX idx_external_auth_session_provider (external_auth_provider_id, external_auth_generation);

CREATE TABLE external_auth_revocations (
  provider_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  incident_ref VARCHAR(128) COLLATE utf8mb4_bin NOT NULL,
  generation BIGINT UNSIGNED NOT NULL,
  operator_id VARCHAR(100) COLLATE utf8mb4_unicode_ci NOT NULL,
  created_at DATETIME(6) NOT NULL,
  PRIMARY KEY (provider_id, incident_ref),
  FOREIGN KEY (provider_id) REFERENCES external_auth_providers(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
