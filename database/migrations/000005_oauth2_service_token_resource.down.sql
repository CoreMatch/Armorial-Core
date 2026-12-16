DELETE FROM oauth2_access_tokens WHERE resource IS NOT NULL;
ALTER TABLE oauth2_access_tokens DROP COLUMN resource;
