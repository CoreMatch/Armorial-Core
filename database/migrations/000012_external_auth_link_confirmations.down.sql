ALTER TABLE external_auth_flows
  DROP COLUMN link_confirmation_digest,
  DROP COLUMN link_session_id,
  DROP COLUMN link_user_id,
  DROP COLUMN link_confirmation_expires_at;
