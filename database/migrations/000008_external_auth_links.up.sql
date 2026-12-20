CREATE TABLE external_auth_links (
  provider_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  subject VARBINARY(255) NOT NULL,
  user_id VARCHAR(32) COLLATE utf8mb4_unicode_ci NOT NULL,
  created_at DATETIME(6) NOT NULL,
  PRIMARY KEY (provider_id, subject),
  UNIQUE KEY idx_external_auth_provider_account (provider_id, user_id),
  FOREIGN KEY (provider_id) REFERENCES external_auth_providers(id),
  FOREIGN KEY (user_id) REFERENCES users(uuid) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
