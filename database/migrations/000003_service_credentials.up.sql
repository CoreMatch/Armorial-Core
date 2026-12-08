CREATE TABLE oauth2_service_credentials (
    client_key INT UNSIGNED NOT NULL,
    credential_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    secret_digest CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    retired_at DATETIME NULL,
    PRIMARY KEY (client_key, credential_id),
    CONSTRAINT fk_service_credential_client FOREIGN KEY (client_key) REFERENCES oauth2_clients (id) ON DELETE CASCADE
) ENGINE=InnoDB;

ALTER TABLE oauth2_access_tokens
    ADD COLUMN credential_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
    ADD INDEX idx_oauth2_access_client_credential (client_id, credential_id);
