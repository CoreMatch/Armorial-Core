DELETE FROM oauth2_access_tokens WHERE client_id = 'samuel-desktop';
DELETE FROM oauth2_authorization_codes WHERE client_id = 'samuel-desktop';
DELETE FROM oauth2_clients WHERE client_id = 'samuel-desktop';
ALTER TABLE oauth2_access_tokens DROP COLUMN desktop_family, DROP COLUMN desktop_lease;
DROP TABLE oauth2_desktop_families;
