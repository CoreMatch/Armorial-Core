ALTER TABLE oauth2_access_tokens
    DROP INDEX idx_oauth2_access_client_credential,
    DROP COLUMN credential_id;

DROP TABLE oauth2_service_credentials;
