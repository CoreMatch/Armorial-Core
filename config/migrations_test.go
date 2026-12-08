package config

import (
	"fmt"
	"testing"
)

func tokenGen() string { return "test-manage-token" }

func TestVersionMajor(t *testing.T) {
	cases := map[string]int{
		"1.0": 1,
		"2":   2,
		"3":   3,
		"4":   4,
		"10":  10,
		"":    0,
		"abc": 0,
	}
	for in, want := range cases {
		if got := VersionMajor(in); got != want {
			t.Errorf("VersionMajor(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestMigrateConfigUpToDate(t *testing.T) {
	cfg := map[string]interface{}{"version": ConfigVersion}
	out, changed, err := MigrateConfig(cfg, tokenGen)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if changed {
		t.Fatal("expected no migration for up-to-date config")
	}
	if out["version"] != cfg["version"] {
		t.Fatal("expected the same map back for up-to-date config")
	}
}

func TestMigrateConfigFutureVersion(t *testing.T) {
	// Compute a version newer than the current one so the test keeps working
	// whenever ConfigVersion is bumped.
	futureVersion := fmt.Sprintf("%d", VersionMajor(ConfigVersion)+1)
	cfg := map[string]interface{}{"version": futureVersion, "site": map[string]interface{}{"name": "future"}}
	out, changed, err := MigrateConfig(cfg, tokenGen)
	if err != nil {
		t.Fatalf("future version must warn and continue, got error: %v", err)
	}
	if changed {
		t.Fatal("expected no migration for a newer config")
	}
	if out["version"] != futureVersion {
		t.Fatalf("expected untouched version, got %v", out["version"])
	}
}

func TestMigrateConfigMissingVersion(t *testing.T) {
	cfg := map[string]interface{}{"site": map[string]interface{}{}}
	_, _, err := MigrateConfig(cfg, tokenGen)
	if err == nil {
		t.Fatal("expected error for config missing version field")
	}
}

func TestMigrateConfigUnknownOldVersion(t *testing.T) {
	cfg := map[string]interface{}{"version": "1.5"}
	_, _, err := MigrateConfig(cfg, tokenGen)
	if err == nil {
		t.Fatal("expected error when no migration path exists")
	}
}

func TestMigrateConfigV1Chain(t *testing.T) {
	cfg := map[string]interface{}{
		"version": "1.0",
		"memcache": map[string]interface{}{
			"host":        "127.0.0.1",
			"port":        11211,
			"prefix":      "hrpauth_",
			"code_ttl":    123,
			"storage_dir": "./cache/vcodes",
		},
		"yggdrasil": map[string]interface{}{
			"security": map[string]interface{}{
				"password_cost":           12,
				"rate_limit_max_attempts": 5,
				"enable_captcha":          false,
				"captcha_ttl":             99,
				"token_expiry_days":       7,
			},
		},
	}

	out, changed, err := MigrateConfig(cfg, tokenGen)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !changed {
		t.Fatal("expected chain migration to run")
	}
	if out["version"] != ConfigVersion {
		t.Fatalf("expected final version %q, got %v", ConfigVersion, out["version"])
	}

	// memcache renamed to verification_code
	if _, ok := out["memcache"]; ok {
		t.Fatal("memcache section should have been removed")
	}
	vc, ok := out["verification_code"].(map[string]interface{})
	if !ok {
		t.Fatal("verification_code section missing after v1->v2")
	}
	if vc["code_ttl"] != 123 {
		t.Errorf("expected code_ttl 123 preserved, got %v", vc["code_ttl"])
	}

	// redis added with default prefix
	redisCfg, ok := out["redis"].(map[string]interface{})
	if !ok {
		t.Fatal("redis section missing after v1->v2")
	}
	if redisCfg["prefix"] != "hrpauth_" {
		t.Errorf("expected redis prefix default, got %v", redisCfg["prefix"])
	}

	// security moved to top level, manage token generated
	sec, ok := out["security"].(map[string]interface{})
	if !ok {
		t.Fatal("top-level security section missing after v2->v3")
	}
	if sec["password_cost"] != 12 {
		t.Errorf("expected password_cost 12 preserved, got %v", sec["password_cost"])
	}
	if sec["enable_captcha"] != false {
		t.Errorf("expected enable_captcha false preserved, got %v", sec["enable_captcha"])
	}
	manage, ok := out["manage"].(map[string]interface{})
	if !ok || manage["token"] != "test-manage-token" {
		t.Fatalf("expected generated manage token, got %v", out["manage"])
	}
	oauth2, ok := out["oauth2"].(map[string]interface{})
	if !ok {
		t.Fatal("oauth2 section missing after v3->v4")
	}
	if oauth2["super_client_id"] != "hrpauth-internal-super" {
		t.Errorf("expected default super_client_id, got %v", oauth2["super_client_id"])
	}

	if _, ok := out["yggdrasil"]; ok {
		t.Fatal("yggdrasil section should have been removed by v7->v8")
	}
	if _, ok := out["storage"]; ok {
		t.Fatal("storage section should have been removed by v7->v8")
	}

	coreAPI, ok := out["core_api"].(map[string]interface{})
	if !ok {
		t.Fatal("core_api section missing after migration")
	}
	if coreAPI["internal_key"] != nil {
		t.Errorf("expected no core_api internal_key in version 10, got %v", coreAPI["internal_key"])
	}

	yggAPI, ok := out["yggdrasil_api"].(map[string]interface{})
	if !ok {
		t.Fatal("yggdrasil_api section missing after migration")
	}
	if yggAPI["base_url"] != "http://localhost:2770" {
		t.Errorf("expected default yggdrasil_api base_url, got %v", yggAPI["base_url"])
	}
	if yggAPI["internal_key"] != nil {
		t.Errorf("expected no yggdrasil_api internal_key in version 10, got %v", yggAPI["internal_key"])
	}
}

func TestMigrateConfigV2ToV3(t *testing.T) {
	cfg := map[string]interface{}{
		"version": "2",
		"yggdrasil": map[string]interface{}{
			"security": map[string]interface{}{
				"enable_captcha":    true,
				"captcha_ttl":       60,
				"token_expiry_days": 15,
			},
		},
		"redis": map[string]interface{}{
			"host": "1.2.3.4",
			"port": 6380,
		},
	}

	out := cfg
	err := migrateV2ToV3(out, tokenGen)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out["version"] != "3" {
		t.Fatalf("expected version 3 after direct migration, got %v", out["version"])
	}

	sec := out["security"].(map[string]interface{})
	if sec["enable_captcha"] != true || sec["captcha_ttl"] != 60 {
		t.Errorf("expected captcha fields moved to top-level security, got %v", sec)
	}

	ygg := out["yggdrasil"].(map[string]interface{})
	ySec := ygg["security"].(map[string]interface{})
	if _, ok := ySec["enable_captcha"]; ok {
		t.Error("enable_captcha should have been removed from yggdrasil.security")
	}

	redisCfg := out["redis"].(map[string]interface{})
	if redisCfg["prefix"] != "hrpauth_" {
		t.Errorf("expected redis prefix default, got %v", redisCfg["prefix"])
	}

	manage := out["manage"].(map[string]interface{})
	if manage["token"] != "test-manage-token" {
		t.Errorf("expected generated manage token, got %v", manage)
	}
}

func TestMigrateV2ToV3PreservesExistingTopLevelSecurity(t *testing.T) {
	cfg := map[string]interface{}{
		"version": "2",
		"security": map[string]interface{}{
			"password_cost":  14,
			"enable_captcha": false,
			"captcha_ttl":    42,
		},
		"yggdrasil": map[string]interface{}{
			"security": map[string]interface{}{
				"password_cost":     8, // must NOT override existing top-level value
				"enable_captcha":    true,
				"token_expiry_days": 30,
			},
		},
	}

	out := cfg
	err := migrateV2ToV3(out, tokenGen)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	sec := out["security"].(map[string]interface{})
	if sec["password_cost"] != 14 {
		t.Errorf("existing top-level password_cost must be preserved, got %v", sec["password_cost"])
	}
	if sec["enable_captcha"] != false {
		t.Errorf("existing top-level enable_captcha must be preserved, got %v", sec["enable_captcha"])
	}
}

func TestMigrateV4ToV5AddsMaxTextureFileSize(t *testing.T) {
	cfg := map[string]interface{}{
		"version": "4",
		"yggdrasil": map[string]interface{}{
			"security": map[string]interface{}{
				"token_expiry_days":      15,
				"session_expiry_seconds": 28800,
				"max_texture_width":      1024,
				"max_texture_height":     1024,
			},
		},
	}

	out := cfg
	err := migrateV4ToV5(out, tokenGen)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out["version"] != "5" {
		t.Fatalf("expected version 5 after direct migration, got %v", out["version"])
	}

	ygg := out["yggdrasil"].(map[string]interface{})
	ySec := ygg["security"].(map[string]interface{})
	if ySec["max_texture_file_size"] != 512000 {
		t.Errorf("expected max_texture_file_size 512000, got %v", ySec["max_texture_file_size"])
	}
	// existing fields preserved
	if ySec["max_texture_width"] != 1024 {
		t.Errorf("expected max_texture_width preserved, got %v", ySec["max_texture_width"])
	}
}

func TestMigrateV4ToV5PreservesExistingFileSize(t *testing.T) {
	cfg := map[string]interface{}{
		"version": "4",
		"yggdrasil": map[string]interface{}{
			"security": map[string]interface{}{
				"max_texture_file_size": 1048576,
			},
		},
	}

	out := cfg
	err := migrateV4ToV5(out, tokenGen)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	ySec := out["yggdrasil"].(map[string]interface{})["security"].(map[string]interface{})
	if ySec["max_texture_file_size"] != 1048576 {
		t.Errorf("existing max_texture_file_size must be preserved, got %v", ySec["max_texture_file_size"])
	}
}

func TestMigrateV5ToV6AddsOrphanFileExpiryDays(t *testing.T) {
	cfg := map[string]interface{}{
		"version": "5",
		"yggdrasil": map[string]interface{}{
			"security": map[string]interface{}{
				"max_texture_file_size": 512000,
			},
		},
	}

	out := cfg
	err := migrateV5ToV6(out, tokenGen)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out["version"] != "6" {
		t.Fatalf("expected version 6 after direct migration, got %v", out["version"])
	}

	storage, ok := out["storage"].(map[string]interface{})
	if !ok {
		t.Fatal("storage section missing after v5->v6")
	}
	if storage["orphan_file_expiry_days"] != 7 {
		t.Errorf("expected orphan_file_expiry_days 7, got %v", storage["orphan_file_expiry_days"])
	}
}

func TestMigrateV5ToV6PreservesExistingOrphanFileExpiryDays(t *testing.T) {
	cfg := map[string]interface{}{
		"version": "5",
		"storage": map[string]interface{}{
			"orphan_file_expiry_days": 14,
		},
	}

	out := cfg
	err := migrateV5ToV6(out, tokenGen)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	storage := out["storage"].(map[string]interface{})
	if storage["orphan_file_expiry_days"] != 14 {
		t.Errorf("existing orphan_file_expiry_days must be preserved, got %v", storage["orphan_file_expiry_days"])
	}
}

func TestMigrateV1ChainToV6(t *testing.T) {
	cfg := map[string]interface{}{
		"version": "1.0",
		"memcache": map[string]interface{}{
			"host":        "127.0.0.1",
			"port":        11211,
			"prefix":      "hrpauth_",
			"code_ttl":    123,
			"storage_dir": "./cache/vcodes",
		},
		"yggdrasil": map[string]interface{}{
			"security": map[string]interface{}{
				"password_cost":           12,
				"rate_limit_max_attempts": 5,
				"enable_captcha":          false,
				"captcha_ttl":             99,
				"token_expiry_days":       7,
			},
		},
	}

	out := cfg
	steps := []func(map[string]interface{}, func() string) error{
		migrateV1ToV2,
		migrateV2ToV3,
		migrateV3ToV4,
		migrateV4ToV5,
		migrateV5ToV6,
		migrateV6ToV7,
	}
	for _, step := range steps {
		if err := step(out, tokenGen); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if out["version"] != "7" {
		t.Fatalf("expected version 7 after direct chain, got %v", out["version"])
	}

	// v6: storage section with default orphan_file_expiry_days
	storage, ok := out["storage"].(map[string]interface{})
	if !ok {
		t.Fatal("storage section missing after v1->v6 chain")
	}
	if storage["orphan_file_expiry_days"] != 7 {
		t.Errorf("expected orphan_file_expiry_days 7, got %v", storage["orphan_file_expiry_days"])
	}

	// v7: super_client_extra_scopes added
	oauth2, ok := out["oauth2"].(map[string]interface{})
	if !ok {
		t.Fatal("oauth2 section missing after chain migration")
	}
	if _, exists := oauth2["super_client_extra_scopes"]; !exists {
		t.Error("super_client_extra_scopes should be present after v7 migration")
	}
}

func TestMigrateV6ToV7AddsSuperClientExtraScopes(t *testing.T) {
	cfg := map[string]interface{}{
		"version": "6",
		"oauth2": map[string]interface{}{
			"super_client_id":     "hrpauth-internal-super",
			"super_client_secret": "test-secret",
		},
	}

	out := cfg
	err := migrateV6ToV7(out, tokenGen)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out["version"] != "7" {
		t.Fatalf("expected version 7 after direct migration, got %v", out["version"])
	}

	oauth2, ok := out["oauth2"].(map[string]interface{})
	if !ok {
		t.Fatal("oauth2 section missing after v6->v7")
	}
	if _, exists := oauth2["super_client_extra_scopes"]; !exists {
		t.Error("super_client_extra_scopes should be present after v7 migration")
	}
}

func TestMigrateV6ToV7PreservesExistingExtraScopes(t *testing.T) {
	cfg := map[string]interface{}{
		"version": "6",
		"oauth2": map[string]interface{}{
			"super_client_extra_scopes": []interface{}{"db.line.read", "db.line.write"},
		},
	}

	out := cfg
	err := migrateV6ToV7(out, tokenGen)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	oauth2 := out["oauth2"].(map[string]interface{})
	scopes, ok := oauth2["super_client_extra_scopes"].([]interface{})
	if !ok {
		t.Fatal("super_client_extra_scopes should be a slice")
	}
	if len(scopes) != 2 {
		t.Errorf("expected 2 existing scopes preserved, got %d", len(scopes))
	}
}

func TestMigrateV7ToV8DecouplesYggdrasilConfig(t *testing.T) {
	cfg := map[string]interface{}{
		"version":  "7",
		"core_api": map[string]interface{}{},
		"storage": map[string]interface{}{
			"orphan_file_expiry_days": 7,
		},
		"yggdrasil": map[string]interface{}{
			"security": map[string]interface{}{
				"token_expiry_days": 15,
			},
		},
	}

	out := cfg
	if err := migrateV7ToV8(out, tokenGen); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if out["version"] != "8" {
		t.Fatalf("expected version 8 after direct migration, got %v", out["version"])
	}
	if _, ok := out["yggdrasil"]; ok {
		t.Fatal("yggdrasil section should be removed")
	}
	if _, ok := out["storage"]; ok {
		t.Fatal("storage section should be removed")
	}

	coreAPI := out["core_api"].(map[string]interface{})
	if coreAPI["internal_key"] != "test-manage-token" {
		t.Errorf("expected generated core_api internal_key, got %v", coreAPI["internal_key"])
	}

	yggAPI, ok := out["yggdrasil_api"].(map[string]interface{})
	if !ok {
		t.Fatal("yggdrasil_api section missing after migration")
	}
	if yggAPI["base_url"] != "http://localhost:2770" {
		t.Errorf("expected default yggdrasil_api base_url, got %v", yggAPI["base_url"])
	}
	if yggAPI["internal_key"] != "test-manage-token" {
		t.Errorf("expected yggdrasil_api internal_key copied from core_api, got %v", yggAPI["internal_key"])
	}
}

func TestMigrateV11ToV12AddsDatabasePort(t *testing.T) {
	cfg := map[string]interface{}{
		"version":  "11",
		"database": map[string]interface{}{"host": "db.example:3307"},
	}
	out, changed, err := MigrateConfig(cfg, tokenGen)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !changed {
		t.Fatal("expected the migration chain to run")
	}
	if out["version"] != ConfigVersion {
		t.Fatalf("expected final version %q, got %v", ConfigVersion, out["version"])
	}
	db := out["database"].(map[string]interface{})
	if db["port"] != 0 {
		t.Errorf("expected default port 0, got %v", db["port"])
	}
	if db["host"] != "db.example:3307" {
		t.Errorf("legacy inline host must stay untouched, got %v", db["host"])
	}
}

func TestMigrateV11ToV12KeepsExistingPort(t *testing.T) {
	cfg := map[string]interface{}{
		"version":  "11",
		"database": map[string]interface{}{"host": "db.example", "port": 3307},
	}
	out, _, err := MigrateConfig(cfg, tokenGen)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	db := out["database"].(map[string]interface{})
	if db["port"] != 3307 {
		t.Errorf("existing port must be preserved, got %v", db["port"])
	}
}

func TestMigrateV15ToV16RemovesOAuthServiceSeeds(t *testing.T) {
	cfg := map[string]interface{}{
		"version": "15",
		"oauth2": map[string]interface{}{
			"super_client_secret": "test-super",
			"service_clients":     []interface{}{map[string]interface{}{"client_id": "test", "client_secret": "old"}},
		},
	}
	out, changed, err := MigrateConfig(cfg, tokenGen)
	if err != nil || !changed || out["version"] != ConfigVersion {
		t.Fatalf("unexpected migration result: changed=%v, error=%v", changed, err)
	}
	oauth2 := out["oauth2"].(map[string]interface{})
	if _, exists := oauth2["service_clients"]; exists || oauth2["super_client_secret"] != "test-super" {
		t.Fatal("migration did not preserve only the built-in OAuth credential")
	}
}

func TestMigrateV13ToV14AddsEmptyScopeAllowlist(t *testing.T) {
	// 旧配置没有 oauth2.service_scope_allowlist 段：迁移只补空 map，不报错。
	cfg := map[string]interface{}{
		"version": "13",
		"oauth2": map[string]interface{}{
			"super_client_id":     "hrpauth-internal-super",
			"super_client_secret": "test-secret",
		},
	}
	out, changed, err := MigrateConfig(cfg, tokenGen)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !changed {
		t.Fatal("expected v13->v14 migration to run")
	}
	if out["version"] != ConfigVersion {
		t.Fatalf("expected final version %q, got %v", ConfigVersion, out["version"])
	}
	oauth2 := out["oauth2"].(map[string]interface{})
	allowlist, ok := oauth2["service_scope_allowlist"].(map[string]interface{})
	if !ok {
		t.Fatal("service_scope_allowlist should be present after v13->v14")
	}
	if len(allowlist) != 0 {
		t.Errorf("service_scope_allowlist must default to empty, got %v", allowlist)
	}
}

func TestMigrateV13ToV14KeepsExistingScopeAllowlist(t *testing.T) {
	existing := map[string]interface{}{
		"winnerproxy": []interface{}{"user.read.as-service"},
	}
	cfg := map[string]interface{}{
		"version": "13",
		"oauth2": map[string]interface{}{
			"service_scope_allowlist": existing,
		},
	}
	out, _, err := MigrateConfig(cfg, tokenGen)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	oauth2 := out["oauth2"].(map[string]interface{})
	allowlist, ok := oauth2["service_scope_allowlist"].(map[string]interface{})
	if !ok {
		t.Fatal("existing service_scope_allowlist must survive migration")
	}
	list, _ := allowlist["winnerproxy"].([]interface{})
	if len(list) != 1 {
		t.Fatalf("existing allowlist entries must be preserved, got %v", allowlist)
	}
}

func TestMigrateV14ToV15FixesKnownBadYggdrasilPort(t *testing.T) {
	// 存量实例在 v7->v8 迁移时拿到了误填 2779 端口的默认 base_url：
	// v14->v15 必须把端口改成真实监听的 2770，scheme/host/path 保留。
	cfg := map[string]interface{}{
		"version": "14",
		"yggdrasil_api": map[string]interface{}{
			"base_url": "http://localhost:2779",
		},
	}
	out, changed, err := MigrateConfig(cfg, tokenGen)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !changed {
		t.Fatal("expected v14->v15 migration to run")
	}
	if out["version"] != ConfigVersion {
		t.Fatalf("expected final version %q, got %v", ConfigVersion, out["version"])
	}
	yggAPI := out["yggdrasil_api"].(map[string]interface{})
	if yggAPI["base_url"] != "http://localhost:2770" {
		t.Errorf("base_url = %v, want http://localhost:2770", yggAPI["base_url"])
	}
}

func TestMigrateV14ToV15PreservesSchemeHostPath(t *testing.T) {
	cfg := map[string]interface{}{
		"version": "14",
		"yggdrasil_api": map[string]interface{}{
			"base_url": "https://ygg.internal.example:2779/yggdrasil",
		},
	}
	out := cfg
	if err := migrateV14ToV15(out, tokenGen); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out["version"] != "15" {
		t.Fatalf("expected version 15 after direct migration, got %v", out["version"])
	}
	yggAPI := out["yggdrasil_api"].(map[string]interface{})
	if yggAPI["base_url"] != "https://ygg.internal.example:2770/yggdrasil" {
		t.Errorf("base_url = %v, want scheme/host/path preserved with port 2770", yggAPI["base_url"])
	}
}

func TestMigrateV14ToV15KeepsOtherValuesUntouched(t *testing.T) {
	cases := map[string]string{
		// 已经是正确端口的值不改。
		"correct port": "http://localhost:2770",
		// 其它显式端口（含 27790 这类前缀形似的）一律不改。
		"other port":  "http://hrpauth-yggdrasil-api:2771",
		"port prefix": "http://localhost:27790",
		// 无端口的 URL 不改。
		"no port": "http://yggdrasil.internal",
		// 非 URL 字符串原样保留。
		"not a url": "not-a-url",
	}
	for name, value := range cases {
		cfg := map[string]interface{}{
			"version": "14",
			"yggdrasil_api": map[string]interface{}{
				"base_url": value,
			},
		}
		out := cfg
		if err := migrateV14ToV15(out, tokenGen); err != nil {
			t.Fatalf("%s: unexpected error: %v", name, err)
		}
		yggAPI := out["yggdrasil_api"].(map[string]interface{})
		if yggAPI["base_url"] != value {
			t.Errorf("%s: base_url changed from %q to %v", name, value, yggAPI["base_url"])
		}
	}
}

func TestMigrateV14ToV15DoesNotInjectMissingValues(t *testing.T) {
	// 缺 yggdrasil_api 段或 base_url 为空：只推进版本，不注入任何值
	// （默认值是 v7->v8 的职责）。
	cfg := map[string]interface{}{"version": "14"}
	out := cfg
	if err := migrateV14ToV15(out, tokenGen); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, exists := out["yggdrasil_api"]; exists {
		t.Error("missing yggdrasil_api section must not be injected")
	}

	empty := map[string]interface{}{
		"version":       "14",
		"yggdrasil_api": map[string]interface{}{"base_url": ""},
	}
	if err := migrateV14ToV15(empty, tokenGen); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	yggAPI := empty["yggdrasil_api"].(map[string]interface{})
	if yggAPI["base_url"] != "" {
		t.Errorf("empty base_url must stay empty, got %v", yggAPI["base_url"])
	}
}
