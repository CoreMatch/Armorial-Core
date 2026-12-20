ALTER TABLE external_auth_flows
  ADD COLUMN link_confirmation_digest BINARY(32) NULL,
  ADD COLUMN link_session_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
  ADD COLUMN link_user_id VARCHAR(32) COLLATE utf8mb4_unicode_ci NULL,
  ADD COLUMN link_confirmation_expires_at DATETIME(6) NULL;
