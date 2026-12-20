CREATE TABLE core_account_identity_write_lock (
  id TINYINT UNSIGNED PRIMARY KEY
) ENGINE=InnoDB;

INSERT INTO core_account_identity_write_lock (id) VALUES (1);
