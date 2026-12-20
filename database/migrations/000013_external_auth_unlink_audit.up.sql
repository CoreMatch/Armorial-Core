CREATE TABLE external_auth_link_removals (
  id BIGINT UNSIGNED PRIMARY KEY AUTO_INCREMENT,
  provider_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  user_id VARCHAR(32) COLLATE utf8mb4_unicode_ci NOT NULL,
  operator_id VARCHAR(100) COLLATE utf8mb4_unicode_ci NOT NULL,
  request_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  created_at DATETIME(6) NOT NULL,
  INDEX idx_external_auth_link_removal_provider (provider_id, user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
