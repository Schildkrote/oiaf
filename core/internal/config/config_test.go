// Copyright 2026 OIAF Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebAuthnDefaults(t *testing.T) {
	cfg := Default()
	if cfg.WebAuthn.RPID != "localhost" {
		t.Fatalf("expected default rp id localhost, got %q", cfg.WebAuthn.RPID)
	}
	if !cfg.WebAuthnEnabled() {
		t.Fatal("expected webauthn enabled by default (localhost dev settings)")
	}
	origins := cfg.WebAuthnOrigins()
	if len(origins) != 1 || origins[0] != "http://localhost:8080" {
		t.Fatalf("unexpected default origins: %v", origins)
	}
}

func TestWebAuthnOriginsParsing(t *testing.T) {
	cfg := Default()
	cfg.WebAuthn.RPOrigins = " https://a.example.com , https://b.example.com ,, "
	origins := cfg.WebAuthnOrigins()
	if len(origins) != 2 {
		t.Fatalf("expected 2 origins, got %d: %v", len(origins), origins)
	}
	if origins[0] != "https://a.example.com" || origins[1] != "https://b.example.com" {
		t.Fatalf("unexpected origins: %v", origins)
	}
}

func TestWebAuthnDisabledWithoutRPID(t *testing.T) {
	cfg := Default()
	cfg.WebAuthn.RPID = ""
	if cfg.WebAuthnEnabled() {
		t.Fatal("expected webauthn disabled without rp id")
	}
	cfg = Default()
	cfg.WebAuthn.RPOrigins = ""
	if cfg.WebAuthnEnabled() {
		t.Fatal("expected webauthn disabled without origins")
	}
}

func TestWebAuthnEnvOverrides(t *testing.T) {
	t.Setenv("OIAF_WEBAUTHN_RP_ID", "sso.example.com")
	t.Setenv("OIAF_WEBAUTHN_RP_ORIGINS", "https://sso.example.com,https://admin.example.com")
	t.Setenv("OIAF_WEBAUTHN_RP_DISPLAY_NAME", "Example SSO")

	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.WebAuthn.RPID != "sso.example.com" {
		t.Fatalf("expected env rp id, got %q", cfg.WebAuthn.RPID)
	}
	if cfg.WebAuthn.RPDisplayName != "Example SSO" {
		t.Fatalf("expected env display name, got %q", cfg.WebAuthn.RPDisplayName)
	}
	origins := cfg.WebAuthnOrigins()
	if len(origins) != 2 || origins[0] != "https://sso.example.com" || origins[1] != "https://admin.example.com" {
		t.Fatalf("unexpected origins: %v", origins)
	}
}

func TestWebAuthnRequireUserVerificationDefaultsFalse(t *testing.T) {
	cfg := Default()
	if cfg.WebAuthn.RequireUserVerification {
		t.Fatal("require_user_verification must default to false (WebAuthn 'preferred')")
	}
}

func TestWebAuthnRequireUserVerificationYAML(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := "webauthn:\n" +
		"  rp_id: sso.example.com\n" +
		"  rp_origins: https://sso.example.com\n" +
		"  require_user_verification: true\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.WebAuthn.RequireUserVerification {
		t.Fatal("expected require_user_verification=true from YAML")
	}
}

func TestWebAuthnRequireUserVerificationEnvOverride(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  bool
	}{
		{"true", true},
		{"1", true},
		{"TRUE", true},
		{"  true  ", true}, // surrounding whitespace tolerated
		{"false", false},
		{"0", false},
	} {
		t.Run("value="+tc.value, func(t *testing.T) {
			t.Setenv("OIAF_WEBAUTHN_REQUIRE_USER_VERIFICATION", tc.value)
			cfg, err := Load("")
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.value, err)
			}
			if cfg.WebAuthn.RequireUserVerification != tc.want {
				t.Fatalf("value %q: got %v, want %v", tc.value, cfg.WebAuthn.RequireUserVerification, tc.want)
			}
		})
	}
}

// A typo in a security-relevant switch must fail startup rather than silently
// leaving user verification unenforced while the operator believes it is on.
func TestWebAuthnRequireUserVerificationEnvRejectsGarbage(t *testing.T) {
	for _, value := range []string{"yes", "enable", "ture", "2", "maybe"} {
		t.Run("value="+value, func(t *testing.T) {
			t.Setenv("OIAF_WEBAUTHN_REQUIRE_USER_VERIFICATION", value)
			cfg, err := Load("")
			if err == nil {
				t.Fatalf("expected an error for %q, got cfg=%+v", value, cfg.WebAuthn)
			}
			if cfg != nil {
				t.Fatalf("expected nil config on parse failure, got %+v", cfg)
			}
			if !strings.Contains(err.Error(), "OIAF_WEBAUTHN_REQUIRE_USER_VERIFICATION") {
				t.Fatalf("error should name the offending variable, got: %v", err)
			}
		})
	}
}

func TestStorageDefaults(t *testing.T) {
	cfg := Default()
	if cfg.Storage.Driver != "memory" {
		t.Fatalf("default driver = %q, want memory", cfg.Storage.Driver)
	}
	if cfg.Storage.Path != "" {
		t.Fatalf("default path = %q, want empty", cfg.Storage.Path)
	}
}

func TestStorageYAML(t *testing.T) {
	t.Setenv("OIAF_DATABASE_URL", "")
	t.Setenv("OIAF_STORAGE_DRIVER", "")
	// t.Setenv shows Go's behavior with explicitly empty variable; unset them
	// for this test by restoring absence via os.Unsetenv after t.Setenv records
	// the original value.
	unsetEnv(t, "OIAF_DATABASE_URL")
	unsetEnv(t, "OIAF_STORAGE_DRIVER")
	unsetEnv(t, "OIAF_STORAGE_PATH")

	path := filepath.Join(t.TempDir(), "config.yaml")
	body := "storage:\n" +
		"  driver: file\n" +
		"  path: /var/lib/oiaf/state.json\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Storage.Driver != "file" {
		t.Fatalf("driver = %q, want file", cfg.Storage.Driver)
	}
	if cfg.Storage.Path != "/var/lib/oiaf/state.json" {
		t.Fatalf("path = %q, want /var/lib/oiaf/state.json", cfg.Storage.Path)
	}

	// File driver with surrounding whitespace and mixed case is normalized.
	path2 := filepath.Join(t.TempDir(), "config2.yaml")
	body2 := "storage:\n" +
		"  driver: \"  FILE  \"\n" +
		"  path: \"  /tmp/oiaf.json  \"\n"
	if err := os.WriteFile(path2, []byte(body2), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(path2)
	if err != nil {
		t.Fatalf("Load normalized: %v", err)
	}
	if cfg.Storage.Driver != "file" || cfg.Storage.Path != "/tmp/oiaf.json" {
		t.Fatalf("normalized storage = %+v", cfg.Storage)
	}

	// YAML file driver without a path is rejected.
	path3 := filepath.Join(t.TempDir(), "config3.yaml")
	if err := os.WriteFile(path3, []byte("storage:\n  driver: file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path3); err == nil {
		t.Fatal("Load accepted file driver without a path")
	}
}

func TestStorageEnvOverrides(t *testing.T) {
	clearStorageEnv(t)
	t.Setenv("OIAF_STORAGE_DRIVER", "file")
	t.Setenv("OIAF_STORAGE_PATH", "/tmp/from-env/oiaf.json")

	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Storage.Driver != "file" || cfg.Storage.Path != "/tmp/from-env/oiaf.json" {
		t.Fatalf("env storage = %+v", cfg.Storage)
	}

	// Whitespace in env values is trimmed.
	clearStorageEnv(t)
	t.Setenv("OIAF_STORAGE_DRIVER", "  file  ")
	t.Setenv("OIAF_STORAGE_PATH", "  /tmp/trimmed.json  ")
	cfg, err = Load("")
	if err != nil {
		t.Fatalf("Load trimmed: %v", err)
	}
	if cfg.Storage.Driver != "file" || cfg.Storage.Path != "/tmp/trimmed.json" {
		t.Fatalf("trimmed env storage = %+v", cfg.Storage)
	}
}

func TestStorageEnvOverridesYAML(t *testing.T) {
	clearStorageEnv(t)
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := "storage:\n  driver: file\n  path: /yaml/state.json\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("OIAF_STORAGE_DRIVER", "memory")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load with memory override: %v", err)
	}
	if cfg.Storage.Driver != "memory" {
		t.Fatalf("driver = %q, want memory from env", cfg.Storage.Driver)
	}

	t.Setenv("OIAF_STORAGE_DRIVER", "file")
	t.Setenv("OIAF_STORAGE_PATH", "/env/state.json")
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load with file override: %v", err)
	}
	if cfg.Storage.Driver != "file" || cfg.Storage.Path != "/env/state.json" {
		t.Fatalf("env did not override YAML: %+v", cfg.Storage)
	}
}

func TestStorageDatabaseURLBehavior(t *testing.T) {
	// Empty OIAF_DATABASE_URL (for example the compose default) must not
	// force an unsupported postgres driver.
	clearStorageEnv(t)
	t.Setenv("OIAF_DATABASE_URL", "")
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load with empty database URL: %v", err)
	}
	if cfg.Storage.Driver != "memory" {
		t.Fatalf("driver = %q, want memory", cfg.Storage.Driver)
	}

	// Whitespace-only database URL is treated as empty.
	clearStorageEnv(t)
	t.Setenv("OIAF_DATABASE_URL", "   ")
	if cfg, err := Load(""); err != nil || cfg.Storage.Driver != "memory" {
		t.Fatalf("Load with whitespace database URL = (%+v, %v)", cfg, err)
	}

	// A non-empty database URL selects postgres, which is rejected because it
	// is not supported by this build.
	clearStorageEnv(t)
	t.Setenv("OIAF_DATABASE_URL", "postgres://user:pass@localhost/oiaf")
	if cfg, err := Load(""); err == nil {
		t.Fatalf("Load accepted unsupported postgres database URL: %+v", cfg.Storage)
	} else if !strings.Contains(err.Error(), "postgres") {
		t.Fatalf("error should mention postgres, got: %v", err)
	}
}

func TestStorageValidationErrors(t *testing.T) {
	cases := []struct {
		name    string
		driver  string
		path    string
		wantSub string
	}{
		{name: "file-without-path", driver: "file", path: "", wantSub: "requires storage.path"},
		{name: "file-blank-path", driver: "file", path: "   ", wantSub: "requires storage.path"},
		{name: "unknown-driver", driver: "sqlite", path: "", wantSub: "unknown storage.driver"},
		{name: "empty-driver", driver: "", path: "", wantSub: "must be one of memory, file"},
		{name: "postgres-driver", driver: "postgres", path: "", wantSub: "not supported"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			cfg.Storage.Driver = tc.driver
			cfg.Storage.Path = tc.path
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("Validate accepted driver=%q path=%q", tc.driver, tc.path)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error %q does not contain %q", err, tc.wantSub)
			}
		})
	}

	// Env override setting an unsupported driver fails startup.
	clearStorageEnv(t)
	t.Setenv("OIAF_STORAGE_DRIVER", "sqlite")
	if _, err := Load(""); err == nil {
		t.Fatal("Load accepted unknown OIAF_STORAGE_DRIVER")
	}

	// Explicitly empty OIAF_STORAGE_DRIVER is rejected rather than silently
	// falling back.
	clearStorageEnv(t)
	t.Setenv("OIAF_STORAGE_DRIVER", "")
	if _, err := Load(""); err == nil {
		t.Fatal("Load accepted empty OIAF_STORAGE_DRIVER")
	}

	// Env file driver without path fails startup.
	clearStorageEnv(t)
	t.Setenv("OIAF_STORAGE_DRIVER", "file")
	if _, err := Load(""); err == nil {
		t.Fatal("Load accepted file driver without path")
	}
}

// clearStorageEnv unsets the storage environment variables after registering
// t.Setenv cleanups so tests remain isolated without depending on the host
// environment.
func clearStorageEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{"OIAF_DATABASE_URL", "OIAF_STORAGE_DRIVER", "OIAF_STORAGE_PATH"} {
		t.Setenv(key, "")
		unsetEnv(t, key)
	}
}

func unsetEnv(t *testing.T, key string) {
	t.Helper()
	if err := os.Unsetenv(key); err != nil {
		t.Fatalf("unset %s: %v", key, err)
	}
}
