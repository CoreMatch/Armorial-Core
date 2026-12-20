CREATE TABLE external_auth_providers (
  id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
  client_id VARCHAR(100) COLLATE utf8mb4_unicode_ci NOT NULL,
  authorization_url VARCHAR(2048) COLLATE utf8mb4_bin NOT NULL,
  allow_login BOOLEAN NOT NULL,
  allow_register BOOLEAN NOT NULL,
  enabled BOOLEAN NOT NULL,
  flow_generation BIGINT UNSIGNED NOT NULL DEFAULT 1,
  session_generation BIGINT UNSIGNED NOT NULL DEFAULT 1,
  INDEX idx_external_auth_provider_client (client_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE external_auth_provider_metadata (
  provider_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
  labels JSON NOT NULL,
  icon VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  sort_order INT NOT NULL,
  offer_login BOOLEAN NOT NULL,
  offer_register BOOLEAN NOT NULL,
  lease_expires_at DATETIME(6) NOT NULL,
  FOREIGN KEY (provider_id) REFERENCES external_auth_providers(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE external_auth_flows (
  id VARCHAR(22) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
  provider_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  flow_generation BIGINT UNSIGNED NOT NULL,
  entrypoint ENUM('login', 'register') NOT NULL,
  state ENUM('started', 'asserted', 'registration_required', 'factor_required', 'completed', 'canceled', 'expired') NOT NULL,
  challenge_digest BINARY(32) NOT NULL,
  browser_proof_digest BINARY(32) NOT NULL,
  assertion_result ENUM('verified', 'canceled') NULL,
  receipt_digest BINARY(32) NULL,
  subject VARBINARY(255) NULL,
  expires_at DATETIME(6) NOT NULL,
  INDEX idx_external_auth_flow_expiry (expires_at),
  FOREIGN KEY (provider_id) REFERENCES external_auth_providers(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
