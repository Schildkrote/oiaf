// Copyright 2026 OIAF Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Schildkrote/oiaf/core/internal/auth"
	"github.com/Schildkrote/oiaf/core/internal/config"
	"github.com/Schildkrote/oiaf/core/internal/storage"
	"github.com/Schildkrote/oiaf/core/internal/types"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func withTokenDir(t *testing.T, dir string) {
	t.Helper()
	old := tokenDir
	tokenDir = dir
	t.Cleanup(func() { tokenDir = old })
}

// unsetUntilCleanup unregisters an environment variable and restores its
// original value when the test finishes.
func unsetUntilCleanup(t *testing.T, key string) {
	t.Helper()
	t.Setenv(key, "")
	if err := os.Unsetenv(key); err != nil {
		t.Fatalf("unset %s: %v", key, err)
	}
}

func TestOpenStore(t *testing.T) {
	if _, err := openStore(nil); err == nil {
		t.Fatal("openStore accepted nil config")
	}

	store, err := openStore(&config.Config{Storage: config.StorageConfig{Driver: "memory"}})
	if err != nil {
		t.Fatalf("openStore memory: %v", err)
	}
	if _, ok := store.(*storage.MemoryStore); !ok {
		t.Fatalf("memory driver returned %T", store)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	// Empty and mixed-case/whitespace drivers resolve like config.Validate.
	for _, driver := range []string{"", "  ", " MEMORY "} {
		store, err := openStore(&config.Config{Storage: config.StorageConfig{Driver: driver}})
		if err != nil {
			t.Fatalf("openStore driver %q: %v", driver, err)
		}
		if _, ok := store.(*storage.MemoryStore); !ok {
			t.Fatalf("driver %q returned %T, want memory", driver, store)
		}
		_ = store.Close()
	}

	path := filepath.Join(t.TempDir(), "nested", "store.json")
	store, err = openStore(&config.Config{Storage: config.StorageConfig{Driver: " FILE ", Path: "  " + path + "  "}})
	if err != nil {
		t.Fatalf("openStore file: %v", err)
	}
	if _, ok := store.(*storage.FileStore); !ok {
		t.Fatalf("file driver returned %T", store)
	}
	ctx := context.Background()
	if err := store.Identities(ctx).Create(ctx, &types.Identity{
		ID: "id-1", Username: "alice", Type: types.IdentityTypePerson,
	}); err != nil {
		t.Fatalf("create identity in file store: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("openStore file did not create snapshot: %v", err)
	}

	if _, err := openStore(&config.Config{Storage: config.StorageConfig{Driver: "file"}}); err == nil {
		t.Fatal("openStore accepted file driver without path")
	}
	if _, err := openStore(&config.Config{Storage: config.StorageConfig{Driver: "file", Path: "  "}}); err == nil {
		t.Fatal("openStore accepted file driver with blank path")
	}
	if _, err := openStore(&config.Config{Storage: config.StorageConfig{Driver: "sqlite"}}); err == nil {
		t.Fatal("openStore accepted unknown driver")
	} else if !strings.Contains(err.Error(), "sqlite") {
		t.Fatalf("unknown driver error = %v", err)
	}
}

func TestEnsureTokenGeneratesAndReuses(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "nested", "tokens")
	withTokenDir(t, dir)
	unsetUntilCleanup(t, "OIAF_TEST_TOKEN")

	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	logger := discardLogger()
	if err := ensureToken("", "OIAF_TEST_TOKEN", "admin-token", logger); err != nil {
		t.Fatalf("ensureToken generate: %v", err)
	}
	first := os.Getenv("OIAF_TEST_TOKEN")
	if len(first) != 64 {
		t.Fatalf("generated token length = %d, want 64", len(first))
	}
	if _, err := hex.DecodeString(first); err != nil {
		t.Fatalf("generated token is not hex: %v", err)
	}
	filePath := filepath.Join(dir, "admin-token")
	content, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatalf("read token file: %v", err)
	}
	if string(content) != first {
		t.Fatalf("token file = %q, env = %q", content, first)
	}
	info, err := os.Stat(filePath)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("token file mode = %04o, want 0600", got)
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := dirInfo.Mode().Perm(); got != 0o700 {
		t.Fatalf("token dir mode = %04o, want 0700", got)
	}

	// Simulate restart: env unset, same token dir. The exact existing token
	// must be reused and the file must not be rewritten.
	if err := os.Unsetenv("OIAF_TEST_TOKEN"); err != nil {
		t.Fatal(err)
	}
	if err := ensureToken("", "OIAF_TEST_TOKEN", "admin-token", logger); err != nil {
		t.Fatalf("ensureToken reuse: %v", err)
	}
	if second := os.Getenv("OIAF_TEST_TOKEN"); second != first {
		t.Fatalf("reused token = %q, want %q", second, first)
	}
	content2, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(content2) != first {
		t.Fatalf("token file changed on reuse: %q", content2)
	}
	info2, err := os.Stat(filePath)
	if err != nil {
		t.Fatal(err)
	}
	if !info2.ModTime().Equal(info.ModTime()) {
		t.Fatalf("token file was rewritten on reuse: %v -> %v", info.ModTime(), info2.ModTime())
	}
}

func TestEnsureTokenReusesExistingFileWithWhitespace(t *testing.T) {
	dir := t.TempDir()
	withTokenDir(t, dir)
	unsetUntilCleanup(t, "OIAF_TEST_TOKEN")

	const token = "existing-token-value"
	if err := os.WriteFile(filepath.Join(dir, "adapter-token"), []byte("  "+token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureToken("", "OIAF_TEST_TOKEN", "adapter-token", discardLogger()); err != nil {
		t.Fatalf("ensureToken existing: %v", err)
	}
	if got := os.Getenv("OIAF_TEST_TOKEN"); got != token {
		t.Fatalf("env token = %q, want %q", got, token)
	}
	content, err := os.ReadFile(filepath.Join(dir, "adapter-token"))
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "  "+token+"\n" {
		t.Fatalf("existing token file was modified: %q", content)
	}
}

func TestEnsureTokenCurrentValueSkipsFile(t *testing.T) {
	// No token directory exists; a configured token must not trigger file I/O.
	withTokenDir(t, filepath.Join(t.TempDir(), "does-not-exist"))
	unsetUntilCleanup(t, "OIAF_TEST_TOKEN")

	if err := ensureToken("configured-token", "OIAF_TEST_TOKEN", "admin-token", discardLogger()); err != nil {
		t.Fatalf("ensureToken with current value: %v", err)
	}
	if got := os.Getenv("OIAF_TEST_TOKEN"); got != "" {
		t.Fatalf("env changed to %q, want unchanged empty", got)
	}
	if _, err := os.Stat(tokenDir); !os.IsNotExist(err) {
		t.Fatalf("token dir was created despite current value: %v", err)
	}
}

func TestEnsureTokenRejectsCorruptExistingFiles(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{name: "empty", content: ""},
		{name: "whitespace-only", content: " \n\t\r\n"},
		{name: "internal-space", content: "abc def"},
		{name: "internal-newline", content: "abc\ndef"},
		{name: "internal-tab", content: "abc\tdef"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			withTokenDir(t, dir)
			unsetUntilCleanup(t, "OIAF_TEST_TOKEN")
			path := filepath.Join(dir, "token")
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := ensureToken("", "OIAF_TEST_TOKEN", "token", discardLogger()); err == nil {
				t.Fatalf("ensureToken accepted corrupt token file %q", tc.content)
			}
			if got := os.Getenv("OIAF_TEST_TOKEN"); got != "" {
				t.Fatalf("env set to %q after corrupt token file", got)
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != tc.content {
				t.Fatalf("corrupt token file was overwritten: %q", after)
			}
		})
	}
}

func TestEnsureTokenReadError(t *testing.T) {
	dir := t.TempDir()
	withTokenDir(t, dir)
	unsetUntilCleanup(t, "OIAF_TEST_TOKEN")
	// A directory where the token file is expected makes ReadFile fail with a
	// non-IsNotExist error.
	if err := os.Mkdir(filepath.Join(dir, "token"), 0o700); err != nil {
		t.Fatal(err)
	}
	err := ensureToken("", "OIAF_TEST_TOKEN", "token", discardLogger())
	if err == nil {
		t.Fatal("ensureToken accepted a directory as token file")
	}
	if !strings.Contains(err.Error(), "read token file") {
		t.Fatalf("read error = %v", err)
	}
}

func TestEnsureRegisteredIdempotent(t *testing.T) {
	ctx := context.Background()
	store := storage.NewMemoryStore()
	defer store.Close()
	authSvc := auth.New(store)

	const token = "admin-plaintext-token"
	if err := ensureRegistered(ctx, authSvc, token, "admin", types.RoleAdmin); err != nil {
		t.Fatalf("first ensureRegistered: %v", err)
	}
	if err := ensureRegistered(ctx, authSvc, token, "admin", types.RoleAdmin); err != nil {
		t.Fatalf("second ensureRegistered: %v", err)
	}
	tokens, err := store.AuthTokens(ctx).List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(tokens) != 1 {
		t.Fatalf("token count = %d, want 1", len(tokens))
	}
	if tokens[0].Role != types.RoleAdmin || tokens[0].Name != "admin" {
		t.Fatalf("registered token = %+v", tokens[0])
	}
	got, err := authSvc.Validate(ctx, token)
	if err != nil {
		t.Fatalf("Validate token: %v", err)
	}
	if got.ID != tokens[0].ID || got.Role != types.RoleAdmin {
		t.Fatalf("validated token = %+v", got)
	}
	if _, err := authSvc.Validate(ctx, "not-the-token"); err == nil {
		t.Fatal("invalid token validated")
	}

	// A different adapter token gets its own record.
	if err := ensureRegistered(ctx, authSvc, "adapter-plaintext-token", "adapter", types.RoleAdapter); err != nil {
		t.Fatalf("adapter ensureRegistered: %v", err)
	}
	tokens, err = store.AuthTokens(ctx).List(ctx)
	if err != nil || len(tokens) != 2 {
		t.Fatalf("token count = (%d, %v), want 2", len(tokens), err)
	}
}

func TestEnsureRegisteredSurvivesFileStoreRestart(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "oiaf.json")
	store, err := storage.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	authSvc := auth.New(store)
	const token = "persistent-admin-token"
	if err := ensureRegistered(ctx, authSvc, token, "admin", types.RoleAdmin); err != nil {
		t.Fatalf("register initial: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = storage.NewFileStore(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer store.Close()
	authSvc = auth.New(store)
	if err := ensureRegistered(ctx, authSvc, token, "admin", types.RoleAdmin); err != nil {
		t.Fatalf("ensureRegistered after restart: %v", err)
	}
	tokens, err := store.AuthTokens(ctx).List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(tokens) != 1 {
		t.Fatalf("token count after restart = %d, want 1", len(tokens))
	}
	if _, err := authSvc.Validate(ctx, token); err != nil {
		t.Fatalf("Validate after restart: %v", err)
	}
}

type failingAuthTokens struct {
	storage.AuthTokenStore
	err error
}

func (f failingAuthTokens) List(ctx context.Context) ([]*types.AuthToken, error) {
	return nil, f.err
}

func (f failingAuthTokens) Create(ctx context.Context, token *types.AuthToken) error {
	return f.err
}

type failingStore struct {
	storage.Store
	err error
}

func (f failingStore) AuthTokens(ctx context.Context) storage.AuthTokenStore {
	return failingAuthTokens{AuthTokenStore: f.Store.AuthTokens(ctx), err: f.err}
}

func TestEnsureRegisteredPropagatesStorageError(t *testing.T) {
	ctx := context.Background()
	sentinel := errors.New("storage unavailable")
	store := failingStore{Store: storage.NewMemoryStore(), err: sentinel}
	authSvc := auth.New(store)

	err := ensureRegistered(ctx, authSvc, "some-token", "admin", types.RoleAdmin)
	if !errors.Is(err, sentinel) {
		t.Fatalf("ensureRegistered error = %v, want wrapped sentinel", err)
	}
}
