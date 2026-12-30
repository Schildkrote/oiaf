// Copyright 2026 OIAF Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Schildkrote/oiaf/core/internal/audit"
	"github.com/Schildkrote/oiaf/core/internal/auth"
	"github.com/Schildkrote/oiaf/core/internal/bus"
	"github.com/Schildkrote/oiaf/core/internal/challenge"
	"github.com/Schildkrote/oiaf/core/internal/config"
	"github.com/Schildkrote/oiaf/core/internal/discovery"
	"github.com/Schildkrote/oiaf/core/internal/inventory"
	"github.com/Schildkrote/oiaf/core/internal/logging"
	"github.com/Schildkrote/oiaf/core/internal/mfa"
	"github.com/Schildkrote/oiaf/core/internal/policy"
	"github.com/Schildkrote/oiaf/core/internal/risk"
	"github.com/Schildkrote/oiaf/core/internal/server"
	"github.com/Schildkrote/oiaf/core/internal/storage"
	"github.com/Schildkrote/oiaf/core/internal/types"
)

func main() {
	configPath := flag.String("config", "", "path to YAML config file")
	webhooks := flag.String("webhooks", "", "comma-separated integration-event subscriber URLs (OSP spine)")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		slog.Error("failed to load config", "error", err)
		os.Exit(1)
	}

	logger := logging.Setup(cfg.Server.LogLevel, cfg.Server.LogFormat)

	store, err := openStore(cfg)
	if err != nil {
		logger.Error("failed to open storage", "driver", cfg.Storage.Driver, "path", cfg.Storage.Path, "error", err)
		os.Exit(1)
	}
	defer store.Close()

	if err := ensureToken(cfg.AdminToken(), "OIAF_ADMIN_TOKEN", "admin-token", logger); err != nil {
		logger.Error("failed to ensure admin token", "error", err)
		os.Exit(1)
	}
	if err := ensureToken(cfg.AdapterToken(), "OIAF_ADAPTER_TOKEN", "adapter-token", logger); err != nil {
		logger.Error("failed to ensure adapter token", "error", err)
		os.Exit(1)
	}

	authSvc := auth.New(store)
	auditSvc := audit.New(store)
	policyEngine := policy.NewBuiltinEngine(store)
	riskEngine := risk.NewRuleEngine(risk.Thresholds{
		Low:      cfg.Risk.Thresholds.Low,
		Elevated: cfg.Risk.Thresholds.Elevated,
		High:     cfg.Risk.Thresholds.High,
		VeryHigh: cfg.Risk.Thresholds.VeryHigh,
	})
	totpSvc := mfa.NewTOTPService(store)
	pushSvc := mfa.NewPushService(store, cfg.Security.PushTimestampSkewSeconds)

	// The WebAuthn factor is optional: without an RP ID + origins in config it
	// stays disabled (nil) and its endpoints return 503.
	var webauthnSvc *mfa.WebAuthnService
	if cfg.WebAuthnEnabled() {
		svc, err := mfa.NewWebAuthnService(store, mfa.WebAuthnSettings{
			RPID:                    cfg.WebAuthn.RPID,
			RPDisplayName:           cfg.WebAuthn.RPDisplayName,
			RPOrigins:               cfg.WebAuthnOrigins(),
			RequireUserVerification: cfg.WebAuthn.RequireUserVerification,
		})
		if err != nil {
			logger.Error("invalid webauthn configuration; factor disabled", "error", err)
		} else {
			webauthnSvc = svc
			logger.Info("webauthn factor enabled", "rp_id", cfg.WebAuthn.RPID, "origins", cfg.WebAuthnOrigins(), "require_user_verification", cfg.WebAuthn.RequireUserVerification)
		}
	} else {
		logger.Warn("webauthn factor disabled: set webauthn.rp_id and webauthn.rp_origins (or OIAF_WEBAUTHN_RP_ID/OIAF_WEBAUTHN_RP_ORIGINS) to enable")
	}

	challengeSvc := challenge.New(store, totpSvc, pushSvc, webauthnSvc, auditSvc, cfg.Security.ChallengeTTLSeconds, cfg.Security.TOTPMaxAttempts)

	discoveryEngine := discovery.NewEngine(store, discovery.DefaultWeights())

	var inventoryScanner *inventory.Scanner
	if cfg.AD.LDAPURL != "" {
		inventoryScanner = inventory.NewScanner(inventory.Config{
			LDAPURL:            cfg.AD.LDAPURL,
			BindDN:             cfg.AD.BindDN,
			BindPassword:       cfg.AD.BindPassword,
			BaseDN:             cfg.AD.BaseDN,
			InsecureSkipVerify: cfg.AD.InsecureSkipVerify,
		}, store)
	}

	ctx := context.Background()
	if err := ensureRegistered(ctx, authSvc, cfg.AdminToken(), "admin", types.RoleAdmin); err != nil {
		logger.Error("failed to ensure admin token registration", "error", err)
		os.Exit(1)
	}
	if err := ensureRegistered(ctx, authSvc, cfg.AdapterToken(), "adapter", types.RoleAdapter); err != nil {
		logger.Error("failed to ensure adapter token registration", "error", err)
		os.Exit(1)
	}

	srv := server.New(cfg, store, logger, authSvc, auditSvc, policyEngine, riskEngine, challengeSvc, totpSvc, pushSvc, webauthnSvc, discoveryEngine, inventoryScanner, newBus(cfg, *webhooks, logger))

	runCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Start()
	}()

	select {
	case err := <-errCh:
		if err != nil {
			logger.Error("server error", "error", err)
			os.Exit(1)
		}
	case <-runCtx.Done():
		logger.Info("shutting down server")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "error", err)
			os.Exit(1)
		}
	}
}

// openStore selects the storage backend from configuration. Memory remains the
// default so tests and ephemeral runs do not create on-disk state.
func openStore(cfg *config.Config) (storage.Store, error) {
	if cfg == nil {
		return nil, fmt.Errorf("storage configuration is nil")
	}
	driver := strings.ToLower(strings.TrimSpace(cfg.Storage.Driver))
	switch driver {
	case "", "memory":
		return storage.NewMemoryStore(), nil
	case "file":
		path := strings.TrimSpace(cfg.Storage.Path)
		if path == "" {
			return nil, fmt.Errorf("storage.driver=file requires storage.path")
		}
		return storage.NewFileStore(path)
	default:
		return nil, fmt.Errorf("unknown storage.driver %q; supported drivers are memory and file", cfg.Storage.Driver)
	}
}

// ensureRegistered makes sure the plaintext token is registered exactly once.
// A token that already authenticates is left alone; only an "invalid token"
// result triggers registration, so storage failures are reported instead of
// being disguised as a missing token.
func ensureRegistered(ctx context.Context, authSvc *auth.Authenticator, plainToken, name string, role types.Role) error {
	if _, err := authSvc.Validate(ctx, plainToken); err == nil {
		return nil
	} else if err.Error() != "invalid token" {
		return err
	}
	_, err := authSvc.RegisterToken(ctx, plainToken, name, role)
	return err
}

// tokenDir is a package variable so tests can redirect generated token files
// into a temporary directory.
var tokenDir = ".oiaf"

func ensureToken(current, envKey, fileName string, logger *slog.Logger) error {
	if current != "" {
		return nil
	}

	path := filepath.Join(tokenDir, fileName)
	existing, err := os.ReadFile(path)
	switch {
	case err == nil:
		token := strings.TrimSpace(string(existing))
		if token == "" || strings.ContainsAny(token, " \t\r\n") {
			return fmt.Errorf("token file %q is corrupt or empty", path)
		}
		if err := os.Setenv(envKey, token); err != nil {
			return err
		}
		logger.Info("reusing existing token file; set the environment variable to override",
			"env", envKey, "path", path)
		return nil
	case !os.IsNotExist(err):
		return fmt.Errorf("read token file %q: %w", path, err)
	}

	token, err := generateToken()
	if err != nil {
		return err
	}

	if err := os.MkdirAll(tokenDir, 0o700); err != nil {
		return fmt.Errorf("create token directory %q: %w", tokenDir, err)
	}
	if err := os.Chmod(tokenDir, 0o700); err != nil {
		return fmt.Errorf("secure token directory %q: %w", tokenDir, err)
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create token file %q: %w", path, err)
	}
	_, writeErr := f.WriteString(token)
	if writeErr == nil {
		writeErr = f.Sync()
	}
	closeErr := f.Close()
	if writeErr == nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		_ = os.Remove(path)
		return fmt.Errorf("write token file %q: %w", path, writeErr)
	}

	if err := os.Setenv(envKey, token); err != nil {
		_ = os.Remove(path)
		return err
	}

	logger.Warn("generated a new token and saved it to disk; set the environment variable to override",
		"env", envKey, "path", path)
	return nil
}

func generateToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// newBus builds the integration-event emitter. The -webhooks flag wins over
// the server.webhooks config; empty in both => nil (no emission, offline).
func newBus(cfg *config.Config, flagValue string, logger *slog.Logger) *bus.Emitter {
	urls := flagValue
	if urls == "" {
		urls = cfg.Server.Webhooks
	}
	if urls == "" {
		return nil
	}
	parts := strings.Split(urls, ",")
	trimmed := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			trimmed = append(trimmed, p)
		}
	}
	if len(trimmed) == 0 {
		return nil
	}
	logger.Info("integration event emission enabled", "subscribers", trimmed)
	return bus.New("oiaf", trimmed)
}
