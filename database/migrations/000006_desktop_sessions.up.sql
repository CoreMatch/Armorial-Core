CREATE TABLE oauth2_desktop_families (
  id CHAR(64) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
  revoke_handle CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
  user_id VARCHAR(32) NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  lease_id CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
  lease_until DATETIME(6) NULL,
  INDEX (expires_at),
  FOREIGN KEY (user_id) REFERENCES users(uuid) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

ALTER TABLE oauth2_access_tokens
  ADD COLUMN desktop_family CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
  ADD COLUMN desktop_lease CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
  ADD INDEX idx_desktop_family (desktop_family);
