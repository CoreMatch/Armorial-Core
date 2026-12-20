DROP TABLE external_auth_revocations;

ALTER TABLE oauth2_access_tokens
  DROP COLUMN site_session_id,
  DROP COLUMN primary_authenticated_at,
  DROP COLUMN external_auth_provider_id,
  DROP COLUMN external_auth_generation;
