ALTER TABLE external_auth_flows
  ADD COLUMN completion_digest BINARY(32) NULL;
