package config

import (
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// ConfigMigration describes one version step: it transforms a config map from
// FromVersion into ToVersion. Migrations run strictly in the order they are
// registered and must be idempotent for the version they target.
type ConfigMigration struct {
	FromVersion string
	ToVersion   string
	Migrate     func(cfg map[string]interface{}, tokenGen func() string) error
}

// configMigrations holds the version chain, ordered from oldest to newest.
//
// History:
//   - "1.0": initial YAML config (memcache-based verification codes, no redis)
//   - "2":   redis added, memcache renamed to verification_code
//   - "3":   security fields (incl. captcha) moved from yggdrasil.security to
//     top-level security, manage.token introduced
//   - "4":   oauth2 section introduced for site-side OAuth2 authorization
//   - "5":   yggdrasil.security.max_texture_file_size added (default 512000)
//   - "6":   top-level storage section with orphan_file_expiry_days (default 7)
//   - "7":   oauth2.super_client_extra_scopes added for database scope delegation
//   - "8":   decouple yggdrasil: core_api and yggdrasil_api sections introduced
//   - "9":   top-level sdk_packages section introduced (compile-time SDK aggregation)
//   - "10":  remove static internal_key from core_api and yggdrasil_api
//   - "11":  add database connection retry settings
//   - "12":  add optional database.port (0 = keep legacy inline host port)
//   - "13":  add optional oauth2.service_clients (config-driven idempotent
//     service-client seeding; empty list keeps legacy behavior)
//   - "14":  add optional oauth2.service_scope_allowlist (per-service scope
//     allowlist for the self-service client registration endpoint; empty map
//     keeps legacy behavior)
//   - "15":  repair yggdrasil_api.base_url values still carrying the known-bad
//     v7->v8 default port 2779 (Yggdrasil-API listens on 2770); any other
//     value is left untouched
//   - "16":  remove OAuth service-client seeds now owned by the database
func configMigrations() []ConfigMigration {
	return []ConfigMigration{
		{FromVersion: "1.0", ToVersion: "2", Migrate: migrateV1ToV2},
		{FromVersion: "2", ToVersion: "3", Migrate: migrateV2ToV3},
		{FromVersion: "3", ToVersion: "4", Migrate: migrateV3ToV4},
		{FromVersion: "4", ToVersion: "5", Migrate: migrateV4ToV5},
		{FromVersion: "5", ToVersion: "6", Migrate: migrateV5ToV6},
		{FromVersion: "6", ToVersion: "7", Migrate: migrateV6ToV7},
		{FromVersion: "7", ToVersion: "8", Migrate: migrateV7ToV8},
		{FromVersion: "8", ToVersion: "9", Migrate: migrateV8ToV9},
		{FromVersion: "9", ToVersion: "10", Migrate: migrateV9ToV10},
		{FromVersion: "10", ToVersion: "11", Migrate: migrateV10ToV11},
		{FromVersion: "11", ToVersion: "12", Migrate: migrateV11ToV12},
		{FromVersion: "12", ToVersion: "13", Migrate: migrateV12ToV13},
		{FromVersion: "13", ToVersion: "14", Migrate: migrateV13ToV14},
		{FromVersion: "14", ToVersion: "15", Migrate: migrateV14ToV15},
		{FromVersion: "15", ToVersion: "16", Migrate: migrateV15ToV16},
	}
}

// MigrateConfig upgrades cfg step by step until it reaches ConfigVersion.
// It returns the migrated config and whether at least one migration ran.
//
// Behavior:
//   - version equal to ConfigVersion: no-op, changed=false
//   - version newer than ConfigVersion: warns and keeps the file untouched
//     (changed=false) — an older program must not rewrite a newer config
//   - version older than ConfigVersion: runs the chain; an error aborts with
//     the original config left untouched
func MigrateConfig(cfg map[string]interface{}, tokenGen func() string) (map[string]interface{}, bool, error) {
	if tokenGen == nil {
		tokenGen = func() string { return "" }
	}

	current, _ := cfg["version"].(string)
	if current == "" {
		return nil, false, fmt.Errorf("config file is missing the version field; add version: %q or restore a backup", ConfigVersion)
	}

	if current == ConfigVersion {
		return cfg, false, nil
	}

	if VersionMajor(current) > VersionMajor(ConfigVersion) {
		log.Printf("Warning: config file version %q is newer than supported version %q, continuing without migration",
			current, ConfigVersion)
		return cfg, false, nil
	}

	changed := false
	steps := 0
	for current != ConfigVersion {
		step, found := findMigration(current)
		if !found {
			return nil, changed, fmt.Errorf(
				"no migration path from config version %q to %q; restore a backup or upgrade the program", current, ConfigVersion)
		}
		if err := step.Migrate(cfg, tokenGen); err != nil {
			return nil, changed, fmt.Errorf("migration %s->%s failed: %w", step.FromVersion, step.ToVersion, err)
		}
		next, _ := cfg["version"].(string)
		if next == "" || next == current {
			return nil, changed, fmt.Errorf(
				"migration %s->%s did not advance the version field (got %q)", step.FromVersion, step.ToVersion, next)
		}
		current = next
		changed = true
		steps++
		if steps > len(configMigrations())+1 {
			return nil, changed, fmt.Errorf("config migration did not converge")
		}
	}

	return cfg, changed, nil
}

// findMigration returns the registered migration starting from version.
func findMigration(from string) (*ConfigMigration, bool) {
	for i := range configMigrations() {
		if configMigrations()[i].FromVersion == from {
			m := configMigrations()[i]
			return &m, true
		}
	}
	return nil, false
}

// VersionMajor extracts the leading integer of a version string, e.g. "1.0" -> 1,
// "3" -> 3. Unknown or non-numeric versions yield 0.
func VersionMajor(v string) int {
	v = strings.TrimSpace(v)
	i := 0
	for i < len(v) && v[i] >= '0' && v[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0
	}
	n, err := strconv.Atoi(v[:i])
	if err != nil {
		return 0
	}
	return n
}

// migrateV8ToV9 introduces the top-level sdk_packages section used by the
// compile-time SDK aggregation flow (HA-WebUI-SDKHandler).
func migrateV8ToV9(cfg map[string]interface{}, tokenGen func() string) error {
	sdk, _ := cfg["sdk_packages"].(map[string]interface{})
	if sdk == nil {
		sdk = map[string]interface{}{}
	}
	if _, exists := sdk["storage_dir"]; !exists {
		sdk["storage_dir"] = "./data/sdk_packages"
	}
	if _, exists := sdk["max_package_size"]; !exists {
		sdk["max_package_size"] = 20 << 20
	}
	if _, exists := sdk["max_packages"]; !exists {
		sdk["max_packages"] = 128
	}
	cfg["sdk_packages"] = sdk

	cfg["version"] = "9"
	return nil
}

func migrateV9ToV10(cfg map[string]interface{}, tokenGen func() string) error {
	// 1. Remove internal_key from core_api
	if core, ok := cfg["core_api"].(map[string]interface{}); ok {
		delete(core, "internal_key")
	}

	// 2. Remove internal_key from yggdrasil_api
	if ygg, ok := cfg["yggdrasil_api"].(map[string]interface{}); ok {
		delete(ygg, "internal_key")
	}

	cfg["version"] = "10"
	return nil
}

func migrateV10ToV11(cfg map[string]interface{}, tokenGen func() string) error {
	db, _ := cfg["database"].(map[string]interface{})
	if db == nil {
		db = map[string]interface{}{}
	}

	if _, exists := db["retry_interval_sec"]; !exists {
		db["retry_interval_sec"] = 3
	}
	if _, exists := db["max_retries"]; !exists {
		db["max_retries"] = 5
	}
	if _, exists := db["next_round_delay_min"]; !exists {
		db["next_round_delay_min"] = 5
	}

	cfg["database"] = db
	cfg["version"] = "11"
	return nil
}

// migrateV11ToV12 adds the optional database port field. The default 0 keeps
// the legacy behavior where any port is inlined into the host value
// ("ip:port"); DatabaseConfig.Addr prefers the standalone field when set.
func migrateV11ToV12(cfg map[string]interface{}, tokenGen func() string) error {
	db, _ := cfg["database"].(map[string]interface{})
	if db == nil {
		db = map[string]interface{}{}
	}
	if _, exists := db["port"]; !exists {
		db["port"] = 0
	}
	cfg["database"] = db
	cfg["version"] = "12"
	return nil
}

// migrateV12ToV13 adds the optional oauth2.service_clients list. The default
// empty list keeps legacy behavior exactly (no clients are seeded); the
// section is purely additive and never touches the database.
func migrateV12ToV13(cfg map[string]interface{}, tokenGen func() string) error {
	oauth2, _ := cfg["oauth2"].(map[string]interface{})
	if oauth2 == nil {
		oauth2 = map[string]interface{}{}
	}
	if _, exists := oauth2["service_clients"]; !exists {
		oauth2["service_clients"] = []interface{}{}
	}
	cfg["oauth2"] = oauth2
	cfg["version"] = "13"
	return nil
}

// migrateV13ToV14 adds the optional oauth2.service_scope_allowlist map used
// by the self-service client registration endpoint (POST /oauth/register)
// to bound the scopes each presence-registered service may request. The
// default empty map means no service can obtain any scope through
// self-registration; the section is purely additive and never touches the
// database.
func migrateV13ToV14(cfg map[string]interface{}, tokenGen func() string) error {
	oauth2, _ := cfg["oauth2"].(map[string]interface{})
	if oauth2 == nil {
		oauth2 = map[string]interface{}{}
	}
	if _, exists := oauth2["service_scope_allowlist"]; !exists {
		oauth2["service_scope_allowlist"] = map[string]interface{}{}
	}
	cfg["oauth2"] = oauth2
	cfg["version"] = "14"
	return nil
}

// migrateV14ToV15 repairs yggdrasil_api.base_url on instances that were
// migrated while the v7->v8 default still carried the wrong port: the
// historical default pointed at port 2779, but Yggdrasil-API listens on 2770
// (see controllers/startup_controller.go and the Yggdrasil-API startup
// controller). Only a value whose URL port is exactly 2779 is rewritten to
// 2770 — scheme, host and path are preserved. Every other explicit value
// (other ports, non-URL strings) is left untouched; a missing section or an
// empty value is not injected.
func migrateV14ToV15(cfg map[string]interface{}, tokenGen func() string) error {
	yggAPI, _ := cfg["yggdrasil_api"].(map[string]interface{})
	if yggAPI != nil {
		if raw, ok := yggAPI["base_url"].(string); ok && raw != "" {
			if parsed, err := url.Parse(raw); err == nil && parsed.Port() == "2779" {
				parsed.Host = net.JoinHostPort(parsed.Hostname(), "2770")
				yggAPI["base_url"] = parsed.String()
			}
		}
	}
	cfg["version"] = "15"
	return nil
}

func migrateV15ToV16(cfg map[string]interface{}, _ func() string) error {
	oauth2, _ := cfg["oauth2"].(map[string]interface{})
	delete(oauth2, "service_clients")
	cfg["version"] = "16"
	return nil
}

// BackupConfigFile copies path to path + ".bak." + version before migration.
// An existing backup for the same version is preserved (not overwritten).
func BackupConfigFile(path, version string) error {
	backupPath := fmt.Sprintf("%s.bak.%s", path, version)
	if _, err := os.Stat(backupPath); err == nil {
		log.Printf("Config backup %s already exists, keeping it", backupPath)
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read config file for backup: %w", err)
	}
	if err := os.WriteFile(backupPath, data, 0644); err != nil {
		return fmt.Errorf("failed to write config backup %s: %w", backupPath, err)
	}
	log.Printf("Config backed up to %s", backupPath)
	return nil
}

// migrateV1ToV2 migrates the initial config:
//   - memcache section renamed to verification_code (code_ttl / storage_dir kept)
//   - redis section added
func migrateV1ToV2(cfg map[string]interface{}, tokenGen func() string) error {
	if mem, ok := cfg["memcache"].(map[string]interface{}); ok {
		vc := map[string]interface{}{}
		if v, exists := mem["code_ttl"]; exists {
			vc["code_ttl"] = v
		}
		if v, exists := mem["storage_dir"]; exists {
			vc["storage_dir"] = v
		}
		cfg["verification_code"] = vc
		delete(cfg, "memcache")
	}
	if _, ok := cfg["verification_code"].(map[string]interface{}); !ok {
		cfg["verification_code"] = map[string]interface{}{
			"code_ttl":    600,
			"storage_dir": "./cache/verification_codes",
		}
	}
	if _, ok := cfg["redis"].(map[string]interface{}); !ok {
		cfg["redis"] = map[string]interface{}{
			"host":     "127.0.0.1",
			"port":     6379,
			"password": "",
			"db":       0,
			"prefix":   "hrpauth_",
		}
	}
	cfg["version"] = "2"
	return nil
}

// migrateV2ToV3 migrates the v2 config:
//   - password_cost / rate_limit_* / enable_captcha / captcha_ttl move from
//     yggdrasil.security to the top-level security section (v3 schema)
//   - manage.token introduced (generated when missing)
//   - redis.prefix defaulted to "hrpauth_"
func migrateV2ToV3(cfg map[string]interface{}, tokenGen func() string) error {
	ygg, _ := cfg["yggdrasil"].(map[string]interface{})
	var ySec map[string]interface{}
	if ygg != nil {
		ySec, _ = ygg["security"].(map[string]interface{})
	}

	topSec, _ := cfg["security"].(map[string]interface{})
	if topSec == nil {
		topSec = map[string]interface{}{}
	}

	// Fields that belong to the top-level Armorial security section in v3.
	movedFields := []string{
		"password_cost",
		"rate_limit_max_attempts",
		"rate_limit_window_sec",
		"enable_captcha",
		"captcha_ttl",
	}
	defaults := map[string]interface{}{
		"password_cost":           10,
		"rate_limit_max_attempts": 10,
		"rate_limit_window_sec":   600,
		"enable_captcha":          true,
		"captcha_ttl":             300,
	}
	for _, key := range movedFields {
		if _, exists := topSec[key]; exists {
			continue
		}
		if ySec != nil {
			if v, exists := ySec[key]; exists {
				topSec[key] = v
				delete(ySec, key)
				continue
			}
		}
		topSec[key] = defaults[key]
	}
	cfg["security"] = topSec

	manage, _ := cfg["manage"].(map[string]interface{})
	if manage == nil {
		manage = map[string]interface{}{}
	}
	if token, _ := manage["token"].(string); token == "" {
		manage["token"] = tokenGen()
	}
	cfg["manage"] = manage

	if redisCfg, ok := cfg["redis"].(map[string]interface{}); ok {
		if prefix, _ := redisCfg["prefix"].(string); prefix == "" {
			redisCfg["prefix"] = "hrpauth_"
		}
	}

	cfg["version"] = "3"
	return nil
}

// migrateV3ToV4 introduces the site-side oauth2 section.
// It creates:
//   - a built-in confidential "super client" for low-friction service-to-service use
//   - a built-in public client for WebUI authorization_code + PKCE
func migrateV3ToV4(cfg map[string]interface{}, tokenGen func() string) error {
	oauth2, _ := cfg["oauth2"].(map[string]interface{})
	if oauth2 == nil {
		oauth2 = map[string]interface{}{}
	}

	callback, _ := cfg["callback"].(map[string]interface{})
	frontend, _ := cfg["frontend"].(map[string]interface{})

	if issuer, _ := oauth2["issuer"].(string); issuer == "" {
		if url, _ := callback["url"].(string); url != "" {
			oauth2["issuer"] = url
		}
	}
	if ttl, ok := oauth2["authorization_code_ttl_sec"]; !ok || ttl == 0 {
		oauth2["authorization_code_ttl_sec"] = 300
	}
	if ttl, ok := oauth2["access_token_ttl_sec"]; !ok || ttl == 0 {
		oauth2["access_token_ttl_sec"] = 3600
	}
	if ttl, ok := oauth2["refresh_token_ttl_sec"]; !ok || ttl == 0 {
		oauth2["refresh_token_ttl_sec"] = MaxOAuth2UserSessionSeconds
	}
	if clientID, _ := oauth2["super_client_id"].(string); clientID == "" {
		oauth2["super_client_id"] = "hrpauth-internal-super"
	}
	if secret, _ := oauth2["super_client_secret"].(string); secret == "" {
		oauth2["super_client_secret"] = tokenGen()
	}
	if clientID, _ := oauth2["public_client_id"].(string); clientID == "" {
		oauth2["public_client_id"] = "hrpauth-webui"
	}
	if _, exists := oauth2["public_redirect_uris"]; !exists {
		redirects := []string{}
		if frontendURL, _ := frontend["url"].(string); frontendURL != "" {
			redirects = append(redirects, strings.TrimRight(frontendURL, "/")+"/oauth/callback")
		}
		oauth2["public_redirect_uris"] = redirects
	}

	cfg["oauth2"] = oauth2
	cfg["version"] = "4"
	return nil
}

// migrateV4ToV5 adds max_texture_file_size to yggdrasil.security.
func migrateV4ToV5(cfg map[string]interface{}, tokenGen func() string) error {
	ygg, _ := cfg["yggdrasil"].(map[string]interface{})
	if ygg == nil {
		ygg = map[string]interface{}{}
		cfg["yggdrasil"] = ygg
	}
	sec, _ := ygg["security"].(map[string]interface{})
	if sec == nil {
		sec = map[string]interface{}{}
	}
	if _, exists := sec["max_texture_file_size"]; !exists {
		sec["max_texture_file_size"] = 512000
	}
	ygg["security"] = sec
	cfg["version"] = "5"
	return nil
}

// migrateV5ToV6 adds the top-level storage section with orphan_file_expiry_days.
func migrateV5ToV6(cfg map[string]interface{}, tokenGen func() string) error {
	storage, _ := cfg["storage"].(map[string]interface{})
	if storage == nil {
		storage = map[string]interface{}{}
	}
	if _, exists := storage["orphan_file_expiry_days"]; !exists {
		storage["orphan_file_expiry_days"] = 7
	}
	cfg["storage"] = storage
	cfg["version"] = "6"
	return nil
}

// migrateV6ToV7 adds super_client_extra_scopes to the oauth2 section.
// This allows administrators to grant additional scopes (e.g. db.*) to the
// built-in super client without changing default behaviour.
func migrateV6ToV7(cfg map[string]interface{}, tokenGen func() string) error {
	oauth2, _ := cfg["oauth2"].(map[string]interface{})
	if oauth2 == nil {
		oauth2 = map[string]interface{}{}
	}
	if _, exists := oauth2["super_client_extra_scopes"]; !exists {
		oauth2["super_client_extra_scopes"] = []interface{}{}
	}
	cfg["oauth2"] = oauth2
	cfg["version"] = "7"
	return nil
}

// migrateV7ToV8 decouples Yggdrasil logic by introducing core_api and yggdrasil_api.
// It generates internal keys for service-to-service communication.
func migrateV7ToV8(cfg map[string]interface{}, tokenGen func() string) error {
	// 1. Initialize core_api section
	core, _ := cfg["core_api"].(map[string]interface{})
	if core == nil {
		core = map[string]interface{}{}
	}
	if key, _ := core["internal_key"].(string); key == "" {
		core["internal_key"] = tokenGen()
	}
	cfg["core_api"] = core

	// 2. Initialize yggdrasil_api section
	yggAPI, _ := cfg["yggdrasil_api"].(map[string]interface{})
	if yggAPI == nil {
		yggAPI = map[string]interface{}{}
	}
	if url, _ := yggAPI["base_url"].(string); url == "" {
		yggAPI["base_url"] = "http://localhost:2770" // Default for decoupled service (Yggdrasil-API listens on 2770)
	}
	if key, _ := yggAPI["internal_key"].(string); key == "" {
		yggAPI["internal_key"] = core["internal_key"].(string)
	}
	cfg["yggdrasil_api"] = yggAPI

	// 3. Cleanup deprecated sections
	delete(cfg, "yggdrasil")
	delete(cfg, "storage")
	delete(cfg, "keygen")

	cfg["version"] = "8"
	return nil
}
