package controllers

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	_ "github.com/go-sql-driver/mysql"
	"github.com/golang-migrate/migrate/v4"
	mysqldriver "github.com/golang-migrate/migrate/v4/database/mysql"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/lnb/HRPAuth-Backend-Go/config"
	"github.com/lnb/HRPAuth-Backend-Go/database/migrations"
	"github.com/lnb/HRPAuth-Backend-Go/utils"

	"gopkg.in/yaml.v3"
)

type StartupController struct{}

const ConfigFileName = "config.yaml"

var migrationTableName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,63}$`)

func NewStartupController() *StartupController {
	return &StartupController{}
}

func (sc *StartupController) InitializeConfig() error {
	configPath := filepath.Join(config.ConfigFileDir, config.ConfigFileName)

	// Check if config file exists
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		log.Printf("Config file not found at %s, creating default config...", configPath)
		return sc.createDefaultConfig(configPath)
	}

	log.Printf("Config file found at %s", configPath)

	// Check config file version and migrate if necessary
	if err := sc.checkAndMigrateConfig(configPath); err != nil {
		return fmt.Errorf("failed to check/migrate config: %v", err)
	}

	return nil
}

func (sc *StartupController) buildDefaultConfig() map[string]interface{} {
	frontendURL := "https://auth.mcnb.dev/"
	return map[string]interface{}{
		"version": config.ConfigVersion,
		"site": map[string]interface{}{
			"name":           "Armorial",
			"implementation": "Armorial core service",
			"version":        "1.4.0",
		},
		"server": map[string]interface{}{
			"port":        ":2778",
			"cors_origin": "",
		},
		"callback": map[string]interface{}{
			"url": "https://ha.mcnb.dev/",
		},
		"frontend": map[string]interface{}{
			"url": frontendURL,
		},
		"database": map[string]interface{}{
			"host":                 "127.0.0.1",
			"port":                 0,
			"db_name":              "hrpa",
			"user":                 "hrpa",
			"password":             "hrpa",
			"charset":              "utf8mb4",
			"retry_interval_sec":   3,
			"max_retries":          5,
			"next_round_delay_min": 5,
		},
		"verification_code": map[string]interface{}{
			"code_ttl":    600,
			"storage_dir": "./cache/verification_codes",
		},
		"redis": map[string]interface{}{
			"host":     "127.0.0.1",
			"port":     6379,
			"password": "",
			"db":       0,
			"prefix":   "hrpauth_",
		},
		"smtp": map[string]interface{}{
			"host":       "127.0.0.1",
			"port":       25,
			"username":   "",
			"password":   "",
			"from_email": "no-reply@mcnb.dev",
			"from_name":  "Armorial",
		},
		"manage": map[string]interface{}{
			"token": sc.generateManageToken(),
		},
		"security": map[string]interface{}{
			"password_cost":           10,
			"rate_limit_max_attempts": 10,
			"rate_limit_window_sec":   600,
			"enable_captcha":          true,
			"captcha_ttl":             300,
		},
		"webauthn": map[string]interface{}{
			"rp_display_name": "Armorial",
			"rp_id":           "auth.mcnb.dev",
			"rp_origins": []string{
				strings.TrimRight(frontendURL, "/"),
				"https://ha.mcnb.dev",
			},
			"session_ttl_sec": 300,
		},
		"oauth2": map[string]interface{}{
			"issuer":                     "https://ha.mcnb.dev/",
			"authorization_code_ttl_sec": 300,
			"access_token_ttl_sec":       3600,
			"refresh_token_ttl_sec":      config.MaxOAuth2UserSessionSeconds,
			"super_client_id":            "hrpauth-internal-super",
			"super_client_secret":        sc.generateManageToken(),
			"super_client_extra_scopes":  []string{},
			"public_client_id":           "hrpauth-webui",
			"public_redirect_uris": []string{
				frontendURL + "oauth/callback",
			},
			"service_scope_allowlist":            map[string]interface{}{},
			"disable_legacy_client_registration": true,
		},
		"yggdrasil_api": map[string]interface{}{
			"base_url": "http://localhost:2770",
		},
		"sdk_packages": map[string]interface{}{
			"storage_dir":      "./data/sdk_packages",
			"max_package_size": 20971520,
			"max_packages":     128,
		},
	}
}

func (sc *StartupController) createDefaultConfig(path string) error {
	defaultConfig := sc.buildDefaultConfig()

	data, err := yaml.Marshal(defaultConfig)
	if err != nil {
		return fmt.Errorf("failed to marshal default config: %v", err)
	}

	if err := os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("failed to write config file: %v", err)
	}

	log.Printf("Default config file created at %s", path)
	log.Printf("Please edit the configuration file and restart the application")
	return nil
}

// checkAndMigrateConfig checks the config file's version and upgrades it step
// by step (chain migration, see config.MigrateConfig). A config containing
// removed credential seeds is migrated without copying those credentials
// to a backup file.
func (sc *StartupController) checkAndMigrateConfig(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read config file: %v", err)
	}

	var currentConfig map[string]interface{}
	if err := yaml.Unmarshal(data, &currentConfig); err != nil {
		return fmt.Errorf("failed to parse config file: %v", err)
	}

	currentVersion, _ := currentConfig["version"].(string)
	if currentVersion == config.ConfigVersion {
		log.Printf("Config file version %s is up-to-date", currentVersion)
		return nil
	}

	// A config file newer than the program supports must not be rewritten:
	// an older program cannot safely migrate a newer schema.
	if config.VersionMajor(currentVersion) > config.VersionMajor(config.ConfigVersion) {
		log.Printf("Warning: config file version %q is newer than supported version %q, continuing without migration",
			currentVersion, config.ConfigVersion)
		return nil
	}

	log.Printf("Config file version %q is older than %q, migrating...", currentVersion, config.ConfigVersion)

	oauth2, _ := currentConfig["oauth2"].(map[string]interface{})
	if _, hasCredentialSeeds := oauth2["service_clients"]; !hasCredentialSeeds {
		if err := config.BackupConfigFile(path, currentVersion); err != nil {
			return fmt.Errorf("failed to backup config file: %v", err)
		}
	}

	migrated, changed, err := config.MigrateConfig(currentConfig, sc.generateManageToken)
	if err != nil {
		return fmt.Errorf("failed to migrate config: %v", err)
	}
	if !changed {
		return nil
	}

	data, err = yaml.Marshal(migrated)
	if err != nil {
		return fmt.Errorf("failed to marshal migrated config: %v", err)
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), ".armorial-config-*.tmp")
	if err != nil {
		return fmt.Errorf("failed to open temporary config: %w", err)
	}
	defer os.Remove(tmp.Name())
	_, writeErr := tmp.Write(data)
	closeErr := tmp.Close()
	if writeErr != nil {
		return fmt.Errorf("failed to write migrated config: %w", writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("failed to close migrated config: %w", closeErr)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("failed to replace config file: %w", err)
	}

	log.Printf("Config file migrated to version %s at %s", config.ConfigVersion, path)
	return nil
}

// generateManageToken produces a random 32-byte (64 hex chars) Manage Token.
// It is generated once at config-file creation time and persisted to
// config.yaml under `manage.token`.
func (sc *StartupController) generateManageToken() string {
	return utils.GenerateRandomToken(32)
}

// EnsureMigrations runs all pending database migrations via golang-migrate.
// It is idempotent — if the database is already at the latest version,
// migrate.ErrNoChange is silently ignored.
func (sc *StartupController) EnsureMigrations() error {
	cfg := config.AppConfig.Database
	table := cfg.MigrationsTable
	if table == "" {
		table = "schema_migrations"
	}
	if !migrationTableName.MatchString(table) {
		return errors.New("database.migrations_table must be a valid MySQL table name")
	}
	// 用 Addr() 而非 Host：尊重 database.port（host/port 分离），与运行期
	// database/database.go 的 DSN 保持一致；否则非 3306 端口时迁移静默失败。
	dsn := fmt.Sprintf(
		"%s:%s@tcp(%s)/%s?charset=%s&parseTime=True&loc=Local&multiStatements=true",
		cfg.User, cfg.Password, cfg.Addr(), cfg.DBName, cfg.Charset,
	)

	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return fmt.Errorf("failed to open database for migration check: %v", err)
	}
	defer db.Close()

	if table == "schema_migrations" {
		if err := sc.ensureSchemaMigrationTable(db); err != nil {
			return err
		}
	}

	driver, err := mysqldriver.WithInstance(db, &mysqldriver.Config{
		MigrationsTable: table,
	})
	if err != nil {
		return fmt.Errorf("failed to create migration driver: %v", err)
	}

	src, err := iofs.New(migrations.FS, ".")
	if err != nil {
		return fmt.Errorf("failed to create migration source from embedded files: %v", err)
	}

	m, err := migrate.NewWithInstance("iofs", src, cfg.DBName, driver)
	if err != nil {
		return fmt.Errorf("failed to create migrator: %v", err)
	}
	defer func() {
		_, dbErr := m.Close()
		if dbErr != nil {
			log.Printf("warning: migration close error: %v", dbErr)
		}
	}()

	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		var dirtyErr migrate.ErrDirty
		if errors.As(err, &dirtyErr) {
			return fmt.Errorf("failed to run migrations: database is dirty at version %d; fix the migration state and force version before restarting", dirtyErr.Version)
		}
		return fmt.Errorf("failed to run migrations: %v", err)
	}

	version, dirty, _ := m.Version()
	log.Printf("Database migration completed at version %d (dirty: %t)", version, dirty)
	return nil
}

func (sc *StartupController) ensureSchemaMigrationTable(db *sql.DB) error {
	query := "CREATE TABLE IF NOT EXISTS `schema_migrations` (" +
		"`version` bigint NOT NULL," +
		"`dirty` boolean NOT NULL," +
		"PRIMARY KEY (`version`)" +
		")"
	if _, err := db.Exec(query); err != nil {
		return fmt.Errorf("failed to create schema_migrations table: %v", err)
	}
	return sc.normalizeSchemaMigrationsTable(db)
}

func (sc *StartupController) normalizeSchemaMigrationsTable(db *sql.DB) error {
	hasServiceColumn, err := sc.schemaMigrationsColumnExists(db, "service")
	if err != nil {
		return err
	}

	pkColumns, err := sc.schemaMigrationsPrimaryKeyColumns(db)
	if err != nil {
		return err
	}

	if hasServiceColumn {
		var rowCount int
		if err := db.QueryRow("SELECT COUNT(*) FROM `schema_migrations`").Scan(&rowCount); err != nil {
			return fmt.Errorf("failed to count schema_migrations rows: %v", err)
		}
		if rowCount > 1 {
			return fmt.Errorf("schema_migrations contains %d rows; cannot drop legacy service column automatically", rowCount)
		}

		if len(pkColumns) > 0 && (len(pkColumns) != 1 || pkColumns[0] != "version") {
			if _, err := db.Exec("ALTER TABLE `schema_migrations` DROP PRIMARY KEY"); err != nil {
				return fmt.Errorf("failed to drop legacy schema_migrations primary key: %v", err)
			}
			pkColumns = nil
		}

		if _, err := db.Exec("ALTER TABLE `schema_migrations` DROP COLUMN `service`"); err != nil {
			return fmt.Errorf("failed to drop legacy schema_migrations service column: %v", err)
		}
	}

	if len(pkColumns) == 1 && pkColumns[0] == "version" {
		return nil
	}
	if len(pkColumns) > 0 {
		if _, err := db.Exec("ALTER TABLE `schema_migrations` DROP PRIMARY KEY"); err != nil {
			return fmt.Errorf("failed to drop schema_migrations primary key: %v", err)
		}
	}
	if _, err := db.Exec("ALTER TABLE `schema_migrations` ADD PRIMARY KEY (`version`)"); err != nil {
		return fmt.Errorf("failed to add schema_migrations version primary key: %v", err)
	}

	return nil
}

func (sc *StartupController) schemaMigrationsColumnExists(db *sql.DB, column string) (bool, error) {
	const query = `
                SELECT COUNT(*)
                FROM information_schema.COLUMNS
                WHERE TABLE_SCHEMA = DATABASE()
                        AND TABLE_NAME = 'schema_migrations'
                        AND COLUMN_NAME = ?
        `

	var count int
	if err := db.QueryRow(query, column).Scan(&count); err != nil {
		return false, fmt.Errorf("failed to check schema_migrations %s column: %v", column, err)
	}
	return count > 0, nil
}

func (sc *StartupController) schemaMigrationsPrimaryKeyColumns(db *sql.DB) ([]string, error) {
	const query = `
                SELECT COLUMN_NAME
                FROM information_schema.KEY_COLUMN_USAGE
                WHERE TABLE_SCHEMA = DATABASE()
                        AND TABLE_NAME = 'schema_migrations'
                        AND CONSTRAINT_NAME = 'PRIMARY'
                ORDER BY ORDINAL_POSITION
        `

	rows, err := db.Query(query)
	if err != nil {
		return nil, fmt.Errorf("failed to check schema_migrations primary key: %v", err)
	}
	defer rows.Close()

	var pkColumns []string
	for rows.Next() {
		var column string
		if err := rows.Scan(&column); err != nil {
			return nil, fmt.Errorf("failed to read schema_migrations primary key: %v", err)
		}
		pkColumns = append(pkColumns, column)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate schema_migrations primary key: %v", err)
	}

	return pkColumns, nil
}
