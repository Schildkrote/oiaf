// Copyright 2026 OIAF Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package challenge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/Schildkrote/oiaf/core/internal/audit"
	"github.com/Schildkrote/oiaf/core/internal/mfa"
	"github.com/Schildkrote/oiaf/core/internal/storage"
	"github.com/Schildkrote/oiaf/core/internal/types"
	"github.com/Schildkrote/oiaf/core/internal/webauthntest"
)

// newWebAuthnTestService wires a challenge orchestrator with an enabled
// WebAuthn factor over a memory store.
func newWebAuthnTestService(t *testing.T) (*Service, *mfa.WebAuthnService, storage.Store) {
	t.Helper()
	store := storage.NewMemoryStore()
	auditSvc := audit.New(store)
	totpSvc := mfa.NewTOTPService(store)
	pushSvc := mfa.NewPushService(store, 60)
	webauthnSvc := newTestWebAuthnService(t, store)
	svc := New(store, totpSvc, pushSvc, webauthnSvc, auditSvc, 300, 5)
	return svc, webauthnSvc, store
}

func newTestWebAuthnService(t *testing.T, store storage.Store) *mfa.WebAuthnService {
	t.Helper()
	webauthnSvc, err := mfa.NewWebAuthnService(store, mfa.WebAuthnSettings{
		RPID:          webauthntest.RPID,
		RPDisplayName: "OIAF Test",
		RPOrigins:     []string{webauthntest.Origin},
	})
	if err != nil {
		t.Fatal(err)
	}
	return webauthnSvc
}

// enrollWebAuthn registers an active WebAuthn credential for an identity and
// returns the software authenticator holding its private key.
func enrollWebAuthn(t *testing.T, ctx context.Context, webauthnSvc *mfa.WebAuthnService, identityID string) *webauthntest.Authenticator {
	t.Helper()
	auth := webauthntest.NewAuthenticator()

	factor, creation, err := webauthnSvc.BeginRegistration(ctx, identityID)
	if err != nil {
		t.Fatal(err)
	}
	payload := auth.CreationResponse(creation.Response.Challenge.String(), webauthntest.Origin, webauthntest.RPID)
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(payload))
	if _, err := webauthnSvc.FinishRegistration(ctx, identityID, factor.ID, req); err != nil {
		t.Fatal(err)
	}
	return auth
}

func TestWebAuthnChallengeEndToEnd(t *testing.T) {
	ctx := context.Background()
	svc, webauthnSvc, store := newWebAuthnTestService(t)

	auth := enrollWebAuthn(t, ctx, webauthnSvc, "id-1")

	// A policy selects the webauthn method; the orchestrator creates a
	// challenge for it.
	ch, err := svc.Create(ctx, "id-1", "req-1", []types.MFAMethod{types.MFAMethodWebAuthn})
	if err != nil {
		t.Fatal(err)
	}
	if ch.Status != types.ChallengeStatusPending {
		t.Fatalf("expected pending, got %s", ch.Status)
	}

	// Begin the assertion ceremony; the session must ride on the challenge.
	optionsJSON, err := svc.BeginWebAuthn(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	var creation protocol.CredentialAssertion
	if err := json.Unmarshal(optionsJSON, &creation); err != nil {
		t.Fatal(err)
	}
	if creation.Response.RelyingPartyID != webauthntest.RPID {
		t.Fatalf("unexpected rp id %q", creation.Response.RelyingPartyID)
	}

	stored, err := store.Challenges(ctx).Get(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.WebAuthnSession == "" {
		t.Fatal("expected ceremony session stored on challenge")
	}

	// Finish with a real signed assertion for the ceremony challenge.
	assertion := auth.AssertionResponse(creation.Response.Challenge.String(), webauthntest.Origin, webauthntest.RPID, []byte("id-1"))
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(assertion))
	resolved, err := svc.FinishWebAuthn(ctx, ch.ID, req)
	if err != nil {
		t.Fatal(err)
	}
	if resolved.Status != types.ChallengeStatusApproved {
		t.Fatalf("expected approved, got %s", resolved.Status)
	}
	if resolved.ResolvedAt == nil {
		t.Fatal("expected resolved_at to be set")
	}

	// The ceremony session is cleared (single use).
	after, err := store.Challenges(ctx).Get(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.WebAuthnSession != "" {
		t.Fatal("expected ceremony session cleared after resolution")
	}
}

func TestWebAuthnChallengeFinishWithoutBegin(t *testing.T) {
	ctx := context.Background()
	svc, webauthnSvc, _ := newWebAuthnTestService(t)
	enrollWebAuthn(t, ctx, webauthnSvc, "id-1")

	ch, err := svc.Create(ctx, "id-1", "req-1", []types.MFAMethod{types.MFAMethodWebAuthn})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader([]byte(`{}`)))
	if _, err := svc.FinishWebAuthn(ctx, ch.ID, req); err == nil {
		t.Fatal("expected error finishing without begin")
	}
}

func TestWebAuthnChallengeRejectsOtherMethodPolicy(t *testing.T) {
	ctx := context.Background()
	svc, webauthnSvc, _ := newWebAuthnTestService(t)
	enrollWebAuthn(t, ctx, webauthnSvc, "id-1")

	// A TOTP-only challenge must not accept the webauthn path.
	ch, err := svc.Create(ctx, "id-1", "req-1", []types.MFAMethod{types.MFAMethodTOTP})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.BeginWebAuthn(ctx, ch.ID); err == nil {
		t.Fatal("expected error for challenge that does not allow webauthn")
	}
}

func TestWebAuthnChallengeBadSignatureFails(t *testing.T) {
	ctx := context.Background()
	svc, webauthnSvc, store := newWebAuthnTestService(t)
	enrollWebAuthn(t, ctx, webauthnSvc, "id-1")

	ch, err := svc.Create(ctx, "id-1", "req-1", []types.MFAMethod{types.MFAMethodWebAuthn})
	if err != nil {
		t.Fatal(err)
	}
	optionsJSON, err := svc.BeginWebAuthn(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	var creation protocol.CredentialAssertion
	if err := json.Unmarshal(optionsJSON, &creation); err != nil {
		t.Fatal(err)
	}

	// An impostor authenticator signs with the right challenge but an
	// unregistered credential; the ceremony must fail and consume an attempt.
	impostor := webauthntest.NewAuthenticator()
	assertion := impostor.AssertionResponse(creation.Response.Challenge.String(), webauthntest.Origin, webauthntest.RPID, []byte("id-1"))
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(assertion))
	if _, err := svc.FinishWebAuthn(ctx, ch.ID, req); err == nil {
		t.Fatal("expected error for impostor assertion")
	}

	stored, err := store.Challenges(ctx).Get(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Attempts != 1 {
		t.Fatalf("expected 1 attempt consumed, got %d", stored.Attempts)
	}
	if stored.Status != types.ChallengeStatusPending {
		t.Fatalf("expected still pending, got %s", stored.Status)
	}
}

func TestWebAuthnChallengeNilServiceFailsCleanly(t *testing.T) {
	ctx := context.Background()
	store := storage.NewMemoryStore()
	// Orchestrator without a WebAuthn service (factor disabled in config).
	svc := New(store, mfa.NewTOTPService(store), mfa.NewPushService(store, 60), nil, audit.New(store), 300, 5)

	ch, err := svc.Create(ctx, "id-1", "req-1", []types.MFAMethod{types.MFAMethodWebAuthn})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.BeginWebAuthn(ctx, ch.ID); err == nil {
		t.Fatal("expected error when webauthn factor not configured")
	}
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader([]byte(`{}`)))
	if _, err := svc.FinishWebAuthn(ctx, ch.ID, req); err == nil {
		t.Fatal("expected error when webauthn factor not configured")
	}
}

func TestWebAuthnChallengeExpired(t *testing.T) {
	ctx := context.Background()
	svc, webauthnSvc, store := newWebAuthnTestService(t)
	enrollWebAuthn(t, ctx, webauthnSvc, "id-1")

	ch, err := svc.Create(ctx, "id-1", "req-1", []types.MFAMethod{types.MFAMethodWebAuthn})
	if err != nil {
		t.Fatal(err)
	}
	// Force the challenge into the past.
	ch.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	if err := store.Challenges(ctx).Update(ctx, ch); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.BeginWebAuthn(ctx, ch.ID); err == nil {
		t.Fatal("expected error for expired challenge")
	}
}

type verifyResult struct {
	ch  *types.Challenge
	err error
}

// runConcurrently releases all workers at the same time so concurrent callers
// contend for the same challenge state.
func runConcurrently(count int, fn func(i int)) {
	var wg sync.WaitGroup
	start := make(chan struct{})
	ready := make(chan struct{}, count)
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ready <- struct{}{}
			<-start
			fn(i)
		}(i)
	}
	for i := 0; i < count; i++ {
		<-ready
	}
	close(start)
	wg.Wait()
}

func enrollAndActivateTOTP(t *testing.T, ctx context.Context, totpSvc *mfa.TOTPService, identityID string) string {
	t.Helper()
	factor, secret, _, err := totpSvc.Enroll(ctx, identityID, "OIAF")
	if err != nil {
		t.Fatal(err)
	}
	code, err := mfa.GenerateCode(secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := totpSvc.Activate(ctx, identityID, factor.ID, code); err != nil {
		t.Fatal(err)
	}
	return secret
}

func invalidTOTPCode(validCode string) string {
	if validCode != "000000" {
		return "000000"
	}
	return "111111"
}

func TestVerifyTOTPConcurrentSingleUse(t *testing.T) {
	ctx := context.Background()
	store := storage.NewMemoryStore()
	auditSvc := audit.New(store)
	totpSvc := mfa.NewTOTPService(store)
	svc := New(store, totpSvc, mfa.NewPushService(store, 60), nil, auditSvc, 300, 5)
	secret := enrollAndActivateTOTP(t, ctx, totpSvc, "id-1")

	ch, err := svc.Create(ctx, "id-1", "req-1", []types.MFAMethod{types.MFAMethodTOTP})
	if err != nil {
		t.Fatal(err)
	}
	code, err := mfa.GenerateCode(secret)
	if err != nil {
		t.Fatal(err)
	}

	const workers = 12
	results := make([]verifyResult, workers)
	runConcurrently(workers, func(i int) {
		resolved, err := svc.VerifyTOTP(ctx, ch.ID, code)
		results[i] = verifyResult{ch: resolved, err: err}
	})

	successes := 0
	for i, res := range results {
		if res.err == nil {
			successes++
			if res.ch == nil || res.ch.Status != types.ChallengeStatusApproved || res.ch.ResolvedAt == nil {
				t.Fatalf("worker %d: unexpected success result: %+v", i, res.ch)
			}
			continue
		}
		if res.ch != nil {
			t.Fatalf("worker %d: expected nil challenge on error, got %+v", i, res.ch)
		}
		if res.err.Error() != "challenge already resolved" {
			t.Fatalf("worker %d: expected challenge already resolved, got %v", i, res.err)
		}
	}
	if successes != 1 {
		t.Fatalf("expected exactly 1 success, got %d", successes)
	}

	stored, err := store.Challenges(ctx).Get(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != types.ChallengeStatusApproved {
		t.Fatalf("expected approved, got %s", stored.Status)
	}
	if stored.Attempts != 1 {
		t.Fatalf("expected 1 attempt, got %d", stored.Attempts)
	}
	if stored.ResolvedAt == nil {
		t.Fatal("expected resolved_at to be set")
	}

	verified, err := auditSvc.List(ctx, storage.AuditFilter{Type: "challenge.verified"})
	if err != nil {
		t.Fatal(err)
	}
	if len(verified) != 1 {
		t.Fatalf("expected 1 challenge.verified event, got %d", len(verified))
	}
	if ok, _, err := auditSvc.Verify(ctx); err != nil || !ok {
		t.Fatalf("expected valid audit chain, ok=%v err=%v", ok, err)
	}

	// Replaying the approved challenge must not consume another attempt or emit
	// another audit event.
	replayCh, err := svc.VerifyTOTP(ctx, ch.ID, code)
	if err == nil || err.Error() != "challenge already resolved" {
		t.Fatalf("expected replay rejection, got ch=%+v err=%v", replayCh, err)
	}
	if replayCh != nil {
		t.Fatalf("expected nil challenge on replay, got %+v", replayCh)
	}
	after, err := store.Challenges(ctx).Get(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != types.ChallengeStatusApproved || after.Attempts != 1 {
		t.Fatalf("expected approved with 1 attempt after replay, got %s/%d", after.Status, after.Attempts)
	}
	if after.ResolvedAt == nil || !after.ResolvedAt.Equal(*stored.ResolvedAt) {
		t.Fatalf("expected replay to preserve resolved_at, before=%v after=%v", stored.ResolvedAt, after.ResolvedAt)
	}
	verifiedAfter, err := auditSvc.List(ctx, storage.AuditFilter{Type: "challenge.verified"})
	if err != nil {
		t.Fatal(err)
	}
	if len(verifiedAfter) != 1 {
		t.Fatalf("expected replay to leave 1 challenge.verified event, got %d", len(verifiedAfter))
	}
}

func TestVerifyTOTPMaxAttemptsConcurrent(t *testing.T) {
	ctx := context.Background()
	store := storage.NewMemoryStore()
	auditSvc := audit.New(store)
	totpSvc := mfa.NewTOTPService(store)
	const maxAttempts = 3
	svc := New(store, totpSvc, mfa.NewPushService(store, 60), nil, auditSvc, 300, maxAttempts)
	secret := enrollAndActivateTOTP(t, ctx, totpSvc, "id-1")

	ch, err := svc.Create(ctx, "id-1", "req-1", []types.MFAMethod{types.MFAMethodTOTP})
	if err != nil {
		t.Fatal(err)
	}
	good, err := mfa.GenerateCode(secret)
	if err != nil {
		t.Fatal(err)
	}
	bad := invalidTOTPCode(good)

	const workers = 10
	results := make([]verifyResult, workers)
	runConcurrently(workers, func(i int) {
		resolved, err := svc.VerifyTOTP(ctx, ch.ID, bad)
		results[i] = verifyResult{ch: resolved, err: err}
	})

	invalid := 0
	resolved := 0
	for i, res := range results {
		if res.ch != nil {
			t.Fatalf("worker %d: expected nil challenge, got %+v", i, res.ch)
		}
		if res.err == nil {
			t.Fatalf("worker %d: expected error for invalid code", i)
		}
		switch res.err.Error() {
		case "invalid code":
			invalid++
		case "challenge already resolved":
			resolved++
		default:
			t.Fatalf("worker %d: unexpected error %v", i, res.err)
		}
	}
	if invalid != maxAttempts || resolved != workers-maxAttempts {
		t.Fatalf("expected %d invalid and %d already-resolved errors, got %d/%d", maxAttempts, workers-maxAttempts, invalid, resolved)
	}

	stored, err := store.Challenges(ctx).Get(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != types.ChallengeStatusFailed {
		t.Fatalf("expected failed, got %s", stored.Status)
	}
	if stored.Attempts != maxAttempts {
		t.Fatalf("expected %d attempts, got %d", maxAttempts, stored.Attempts)
	}
	if stored.ResolvedAt != nil {
		t.Fatalf("expected failed unapproved challenge to have no resolved_at, got %v", stored.ResolvedAt)
	}

	failed, err := auditSvc.List(ctx, storage.AuditFilter{Type: "challenge.failed"})
	if err != nil {
		t.Fatal(err)
	}
	if len(failed) != maxAttempts {
		t.Fatalf("expected %d challenge.failed events, got %d", maxAttempts, len(failed))
	}
	verified, err := auditSvc.List(ctx, storage.AuditFilter{Type: "challenge.verified"})
	if err != nil {
		t.Fatal(err)
	}
	if len(verified) != 0 {
		t.Fatalf("expected no challenge.verified events, got %d", len(verified))
	}

	// A valid code after the attempt budget is exhausted must still be rejected
	// without adding an attempt.
	lateCh, err := svc.VerifyTOTP(ctx, ch.ID, good)
	if err == nil || err.Error() != "challenge already resolved" {
		t.Fatalf("expected terminal rejection, got ch=%+v err=%v", lateCh, err)
	}
	if lateCh != nil {
		t.Fatalf("expected nil challenge on terminal rejection, got %+v", lateCh)
	}
	after, err := store.Challenges(ctx).Get(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != types.ChallengeStatusFailed || after.Attempts != maxAttempts || after.ResolvedAt != nil {
		t.Fatalf("expected terminal state preserved, got status=%s attempts=%d resolved=%v", after.Status, after.Attempts, after.ResolvedAt)
	}
}

func TestVerifyPushConcurrentSingleUse(t *testing.T) {
	ctx := context.Background()
	store := storage.NewMemoryStore()
	auditSvc := audit.New(store)
	pushSvc := mfa.NewPushService(store, 60)
	svc := New(store, mfa.NewTOTPService(store), pushSvc, nil, auditSvc, 300, 5)

	device, secret, err := pushSvc.RegisterDevice(ctx, "id-1", "phone")
	if err != nil {
		t.Fatal(err)
	}
	ch, err := svc.Create(ctx, "id-1", "req-1", []types.MFAMethod{types.MFAMethodPush})
	if err != nil {
		t.Fatal(err)
	}
	timestamp := time.Now().UTC()
	signature := mfa.ComputePushSignature(secret, ch.ID, ch.PushNumber, timestamp)

	const workers = 12
	results := make([]verifyResult, workers)
	runConcurrently(workers, func(i int) {
		resolved, err := svc.VerifyPush(ctx, ch.ID, device.ID, ch.PushNumber, signature, timestamp)
		results[i] = verifyResult{ch: resolved, err: err}
	})

	successes := 0
	for i, res := range results {
		if res.err == nil {
			successes++
			if res.ch == nil || res.ch.Status != types.ChallengeStatusApproved || res.ch.ResolvedAt == nil {
				t.Fatalf("worker %d: unexpected success result: %+v", i, res.ch)
			}
			continue
		}
		if res.ch != nil {
			t.Fatalf("worker %d: expected nil challenge on error, got %+v", i, res.ch)
		}
		if res.err.Error() != "challenge already resolved" {
			t.Fatalf("worker %d: expected challenge already resolved, got %v", i, res.err)
		}
	}
	if successes != 1 {
		t.Fatalf("expected exactly 1 success, got %d", successes)
	}

	stored, err := store.Challenges(ctx).Get(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != types.ChallengeStatusApproved || stored.Attempts != 1 || stored.ResolvedAt == nil {
		t.Fatalf("expected approved with 1 attempt and resolved_at, got status=%s attempts=%d resolved=%v", stored.Status, stored.Attempts, stored.ResolvedAt)
	}
	verified, err := auditSvc.List(ctx, storage.AuditFilter{Type: "challenge.verified"})
	if err != nil {
		t.Fatal(err)
	}
	if len(verified) != 1 {
		t.Fatalf("expected 1 challenge.verified event, got %d", len(verified))
	}
	if ok, _, err := auditSvc.Verify(ctx); err != nil || !ok {
		t.Fatalf("expected valid audit chain, ok=%v err=%v", ok, err)
	}

	// Sequential replay of the same signed approval must also fail.
	replayCh, err := svc.VerifyPush(ctx, ch.ID, device.ID, ch.PushNumber, signature, timestamp)
	if err == nil || err.Error() != "challenge already resolved" {
		t.Fatalf("expected replay rejection, got ch=%+v err=%v", replayCh, err)
	}
	after, err := store.Challenges(ctx).Get(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != types.ChallengeStatusApproved || after.Attempts != 1 {
		t.Fatalf("expected approved with 1 attempt after replay, got %s/%d", after.Status, after.Attempts)
	}
	verifiedAfter, err := auditSvc.List(ctx, storage.AuditFilter{Type: "challenge.verified"})
	if err != nil {
		t.Fatal(err)
	}
	if len(verifiedAfter) != 1 {
		t.Fatalf("expected replay to leave 1 challenge.verified event, got %d", len(verifiedAfter))
	}
}

func TestFinishWebAuthnConcurrentSingleUse(t *testing.T) {
	ctx := context.Background()
	svc, webauthnSvc, store := newWebAuthnTestService(t)
	auditSvc := audit.New(store)
	auth := enrollWebAuthn(t, ctx, webauthnSvc, "id-1")

	ch, err := svc.Create(ctx, "id-1", "req-1", []types.MFAMethod{types.MFAMethodWebAuthn})
	if err != nil {
		t.Fatal(err)
	}
	optionsJSON, err := svc.BeginWebAuthn(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	var creation protocol.CredentialAssertion
	if err := json.Unmarshal(optionsJSON, &creation); err != nil {
		t.Fatal(err)
	}
	// Build the signed assertion once before launching workers: the test
	// authenticator increments its sign counter while signing.
	assertion := auth.AssertionResponse(creation.Response.Challenge.String(), webauthntest.Origin, webauthntest.RPID, []byte("id-1"))

	const workers = 12
	results := make([]verifyResult, workers)
	runConcurrently(workers, func(i int) {
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(assertion))
		resolved, err := svc.FinishWebAuthn(ctx, ch.ID, req)
		results[i] = verifyResult{ch: resolved, err: err}
	})

	successes := 0
	for i, res := range results {
		if res.err == nil {
			successes++
			if res.ch == nil || res.ch.Status != types.ChallengeStatusApproved || res.ch.ResolvedAt == nil {
				t.Fatalf("worker %d: unexpected success result: %+v", i, res.ch)
			}
			continue
		}
		if res.ch != nil {
			t.Fatalf("worker %d: expected nil challenge on error, got %+v", i, res.ch)
		}
		if res.err.Error() != "challenge already resolved" {
			t.Fatalf("worker %d: expected challenge already resolved, got %v", i, res.err)
		}
	}
	if successes != 1 {
		t.Fatalf("expected exactly 1 success, got %d", successes)
	}

	stored, err := store.Challenges(ctx).Get(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != types.ChallengeStatusApproved {
		t.Fatalf("expected approved, got %s", stored.Status)
	}
	if stored.Attempts != 1 {
		t.Fatalf("expected 1 attempt, got %d", stored.Attempts)
	}
	if stored.ResolvedAt == nil {
		t.Fatal("expected resolved_at to be set")
	}
	if stored.WebAuthnSession != "" {
		t.Fatal("expected ceremony session cleared after resolution")
	}
	verified, err := auditSvc.List(ctx, storage.AuditFilter{Type: "challenge.verified"})
	if err != nil {
		t.Fatal(err)
	}
	if len(verified) != 1 {
		t.Fatalf("expected 1 challenge.verified event, got %d", len(verified))
	}
	if ok, _, err := auditSvc.Verify(ctx); err != nil || !ok {
		t.Fatalf("expected valid audit chain, ok=%v err=%v", ok, err)
	}

	// Replaying the signed assertion after approval must fail and leave the
	// challenge state and audit trail untouched.
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(assertion))
	replayCh, err := svc.FinishWebAuthn(ctx, ch.ID, req)
	if err == nil || err.Error() != "challenge already resolved" {
		t.Fatalf("expected replay rejection, got ch=%+v err=%v", replayCh, err)
	}
	after, err := store.Challenges(ctx).Get(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != types.ChallengeStatusApproved || after.Attempts != 1 || after.WebAuthnSession != "" {
		t.Fatalf("expected approved with 1 attempt and cleared session after replay, got %s/%d/%q", after.Status, after.Attempts, after.WebAuthnSession)
	}
	verifiedAfter, err := auditSvc.List(ctx, storage.AuditFilter{Type: "challenge.verified"})
	if err != nil {
		t.Fatal(err)
	}
	if len(verifiedAfter) != 1 {
		t.Fatalf("expected replay to leave 1 challenge.verified event, got %d", len(verifiedAfter))
	}
}

// updateFailChallengeStore injects Update failures while delegating reads and
// creates to the underlying memory challenge store.
type updateFailChallengeStore struct {
	storage.ChallengeStore
	err error
}

func (s *updateFailChallengeStore) Update(context.Context, *types.Challenge) error {
	return s.err
}

type updateFailStore struct {
	storage.Store
	updateErr error
}

func (s *updateFailStore) Challenges(ctx context.Context) storage.ChallengeStore {
	return &updateFailChallengeStore{
		ChallengeStore: s.Store.Challenges(ctx),
		err:            s.updateErr,
	}
}

func newFailUpdateSetup(t *testing.T, updateErr error) (*storage.MemoryStore, storage.Store, *audit.Service) {
	t.Helper()
	base := storage.NewMemoryStore()
	wrapped := &updateFailStore{Store: base, updateErr: updateErr}
	return base, wrapped, audit.New(base)
}

func assertNoTerminalChallengeAudit(t *testing.T, ctx context.Context, auditSvc *audit.Service) {
	t.Helper()
	created, err := auditSvc.List(ctx, storage.AuditFilter{Type: "challenge.created"})
	if err != nil {
		t.Fatal(err)
	}
	if len(created) != 1 {
		t.Fatalf("expected 1 challenge.created event, got %d", len(created))
	}
	for _, eventType := range []string{"challenge.verified", "challenge.failed"} {
		events, err := auditSvc.List(ctx, storage.AuditFilter{Type: eventType})
		if err != nil {
			t.Fatal(err)
		}
		if len(events) != 0 {
			t.Fatalf("expected no %s audit event after failed update, got %d", eventType, len(events))
		}
	}
}

func assertChallengeNotApproved(t *testing.T, base *storage.MemoryStore, ctx context.Context, id string) *types.Challenge {
	t.Helper()
	stored, err := base.Challenges(ctx).Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != types.ChallengeStatusPending {
		t.Fatalf("expected challenge to remain pending, got %s", stored.Status)
	}
	if stored.ResolvedAt != nil {
		t.Fatalf("expected unresolved challenge to have no resolved_at, got %v", stored.ResolvedAt)
	}
	return stored
}

func newFailingTOTPService(t *testing.T, ctx context.Context, updateErr error) (*Service, *storage.MemoryStore, *audit.Service, string) {
	t.Helper()
	base, wrapped, auditSvc := newFailUpdateSetup(t, updateErr)
	totpSvc := mfa.NewTOTPService(wrapped)
	svc := New(wrapped, totpSvc, mfa.NewPushService(wrapped, 60), nil, auditSvc, 300, 5)
	secret := enrollAndActivateTOTP(t, ctx, totpSvc, "id-1")
	return svc, base, auditSvc, secret
}

func newFailingWebAuthnSetup(t *testing.T, ctx context.Context, updateErr error) (*Service, *storage.MemoryStore, *audit.Service, *mfa.WebAuthnService, *webauthntest.Authenticator) {
	t.Helper()
	base, wrapped, auditSvc := newFailUpdateSetup(t, updateErr)
	webauthnSvc := newTestWebAuthnService(t, base)
	svc := New(wrapped, mfa.NewTOTPService(wrapped), mfa.NewPushService(wrapped, 60), webauthnSvc, auditSvc, 300, 5)
	auth := enrollWebAuthn(t, ctx, webauthnSvc, "id-1")
	return svc, base, auditSvc, webauthnSvc, auth
}

func TestUpdateFailurePropagatesWithoutResolving(t *testing.T) {
	ctx := context.Background()
	errUpdate := errors.New("injected challenge update failure")

	t.Run("TOTP valid", func(t *testing.T) {
		svc, base, auditSvc, secret := newFailingTOTPService(t, ctx, errUpdate)
		ch, err := svc.Create(ctx, "id-1", "req-1", []types.MFAMethod{types.MFAMethodTOTP})
		if err != nil {
			t.Fatal(err)
		}
		code, err := mfa.GenerateCode(secret)
		if err != nil {
			t.Fatal(err)
		}
		resolved, err := svc.VerifyTOTP(ctx, ch.ID, code)
		if !errors.Is(err, errUpdate) {
			t.Fatalf("expected update failure, got %v", err)
		}
		if resolved != nil {
			t.Fatalf("expected nil challenge on update failure, got %+v", resolved)
		}
		stored := assertChallengeNotApproved(t, base, ctx, ch.ID)
		if stored.Attempts != 0 {
			t.Fatalf("expected unpersisted attempt count 0, got %d", stored.Attempts)
		}
		assertNoTerminalChallengeAudit(t, ctx, auditSvc)
	})

	t.Run("TOTP invalid", func(t *testing.T) {
		svc, base, auditSvc, secret := newFailingTOTPService(t, ctx, errUpdate)
		ch, err := svc.Create(ctx, "id-1", "req-1", []types.MFAMethod{types.MFAMethodTOTP})
		if err != nil {
			t.Fatal(err)
		}
		good, err := mfa.GenerateCode(secret)
		if err != nil {
			t.Fatal(err)
		}
		resolved, err := svc.VerifyTOTP(ctx, ch.ID, invalidTOTPCode(good))
		if !errors.Is(err, errUpdate) {
			t.Fatalf("expected update failure, got %v", err)
		}
		if resolved != nil {
			t.Fatalf("expected nil challenge on update failure, got %+v", resolved)
		}
		stored := assertChallengeNotApproved(t, base, ctx, ch.ID)
		if stored.Attempts != 0 {
			t.Fatalf("expected unpersisted attempt count 0, got %d", stored.Attempts)
		}
		assertNoTerminalChallengeAudit(t, ctx, auditSvc)
	})

	t.Run("Push number mismatch", func(t *testing.T) {
		base, wrapped, auditSvc := newFailUpdateSetup(t, errUpdate)
		pushSvc := mfa.NewPushService(wrapped, 60)
		svc := New(wrapped, mfa.NewTOTPService(wrapped), pushSvc, nil, auditSvc, 300, 5)
		device, _, err := pushSvc.RegisterDevice(ctx, "id-1", "phone")
		if err != nil {
			t.Fatal(err)
		}
		ch, err := svc.Create(ctx, "id-1", "req-1", []types.MFAMethod{types.MFAMethodPush})
		if err != nil {
			t.Fatal(err)
		}
		wrongNumber := (ch.PushNumber + 1) % 100
		resolved, err := svc.VerifyPush(ctx, ch.ID, device.ID, wrongNumber, "signature", time.Now().UTC())
		if !errors.Is(err, errUpdate) {
			t.Fatalf("expected update failure, got %v", err)
		}
		if resolved != nil {
			t.Fatalf("expected nil challenge on update failure, got %+v", resolved)
		}
		stored := assertChallengeNotApproved(t, base, ctx, ch.ID)
		if stored.Attempts != 0 {
			t.Fatalf("expected unpersisted attempt count 0, got %d", stored.Attempts)
		}
		assertNoTerminalChallengeAudit(t, ctx, auditSvc)
	})

	t.Run("Push approval failure", func(t *testing.T) {
		base, wrapped, auditSvc := newFailUpdateSetup(t, errUpdate)
		pushSvc := mfa.NewPushService(wrapped, 60)
		svc := New(wrapped, mfa.NewTOTPService(wrapped), pushSvc, nil, auditSvc, 300, 5)
		device, _, err := pushSvc.RegisterDevice(ctx, "id-1", "phone")
		if err != nil {
			t.Fatal(err)
		}
		ch, err := svc.Create(ctx, "id-1", "req-1", []types.MFAMethod{types.MFAMethodPush})
		if err != nil {
			t.Fatal(err)
		}
		resolved, err := svc.VerifyPush(ctx, ch.ID, device.ID, ch.PushNumber, "invalid-signature", time.Now().UTC())
		if !errors.Is(err, errUpdate) {
			t.Fatalf("expected update failure, got %v", err)
		}
		if resolved != nil {
			t.Fatalf("expected nil challenge on update failure, got %+v", resolved)
		}
		stored := assertChallengeNotApproved(t, base, ctx, ch.ID)
		if stored.Attempts != 0 {
			t.Fatalf("expected unpersisted attempt count 0, got %d", stored.Attempts)
		}
		assertNoTerminalChallengeAudit(t, ctx, auditSvc)
	})

	t.Run("Push success", func(t *testing.T) {
		base, wrapped, auditSvc := newFailUpdateSetup(t, errUpdate)
		pushSvc := mfa.NewPushService(wrapped, 60)
		svc := New(wrapped, mfa.NewTOTPService(wrapped), pushSvc, nil, auditSvc, 300, 5)
		device, secret, err := pushSvc.RegisterDevice(ctx, "id-1", "phone")
		if err != nil {
			t.Fatal(err)
		}
		ch, err := svc.Create(ctx, "id-1", "req-1", []types.MFAMethod{types.MFAMethodPush})
		if err != nil {
			t.Fatal(err)
		}
		timestamp := time.Now().UTC()
		signature := mfa.ComputePushSignature(secret, ch.ID, ch.PushNumber, timestamp)
		resolved, err := svc.VerifyPush(ctx, ch.ID, device.ID, ch.PushNumber, signature, timestamp)
		if !errors.Is(err, errUpdate) {
			t.Fatalf("expected update failure, got %v", err)
		}
		if resolved != nil {
			t.Fatalf("expected nil challenge on update failure, got %+v", resolved)
		}
		stored := assertChallengeNotApproved(t, base, ctx, ch.ID)
		if stored.Attempts != 0 {
			t.Fatalf("expected unpersisted attempt count 0, got %d", stored.Attempts)
		}
		assertNoTerminalChallengeAudit(t, ctx, auditSvc)
	})

	t.Run("WebAuthn begin session update", func(t *testing.T) {
		svc, base, auditSvc, _, _ := newFailingWebAuthnSetup(t, ctx, errUpdate)
		ch, err := svc.Create(ctx, "id-1", "req-1", []types.MFAMethod{types.MFAMethodWebAuthn})
		if err != nil {
			t.Fatal(err)
		}
		options, err := svc.BeginWebAuthn(ctx, ch.ID)
		if !errors.Is(err, errUpdate) {
			t.Fatalf("expected update failure, got %v", err)
		}
		if options != nil {
			t.Fatalf("expected nil options on update failure, got %s", options)
		}
		stored := assertChallengeNotApproved(t, base, ctx, ch.ID)
		if stored.Attempts != 0 {
			t.Fatalf("expected attempt count 0, got %d", stored.Attempts)
		}
		if stored.WebAuthnSession != "" {
			t.Fatal("expected unpersisted ceremony session to be empty")
		}
		assertNoTerminalChallengeAudit(t, ctx, auditSvc)
	})

	t.Run("WebAuthn begin expired", func(t *testing.T) {
		svc, base, auditSvc, _, _ := newFailingWebAuthnSetup(t, ctx, errUpdate)
		ch, err := svc.Create(ctx, "id-1", "req-1", []types.MFAMethod{types.MFAMethodWebAuthn})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := base.Challenges(ctx).Get(ctx, ch.ID)
		if err != nil {
			t.Fatal(err)
		}
		raw.ExpiresAt = time.Now().UTC().Add(-time.Minute)
		if err := base.Challenges(ctx).Update(ctx, raw); err != nil {
			t.Fatal(err)
		}
		options, err := svc.BeginWebAuthn(ctx, ch.ID)
		if !errors.Is(err, errUpdate) {
			t.Fatalf("expected update failure, got %v", err)
		}
		if options != nil {
			t.Fatalf("expected nil options on update failure, got %s", options)
		}
		assertChallengeNotApproved(t, base, ctx, ch.ID)
		assertNoTerminalChallengeAudit(t, ctx, auditSvc)
	})

	t.Run("WebAuthn finish success", func(t *testing.T) {
		base, wrapped, auditSvc := newFailUpdateSetup(t, errUpdate)
		webauthnSvc := newTestWebAuthnService(t, base)
		workingSvc := New(base, mfa.NewTOTPService(base), mfa.NewPushService(base, 60), webauthnSvc, auditSvc, 300, 5)
		failingSvc := New(wrapped, mfa.NewTOTPService(wrapped), mfa.NewPushService(wrapped, 60), webauthnSvc, auditSvc, 300, 5)
		auth := enrollWebAuthn(t, ctx, webauthnSvc, "id-1")

		ch, err := workingSvc.Create(ctx, "id-1", "req-1", []types.MFAMethod{types.MFAMethodWebAuthn})
		if err != nil {
			t.Fatal(err)
		}
		optionsJSON, err := workingSvc.BeginWebAuthn(ctx, ch.ID)
		if err != nil {
			t.Fatal(err)
		}
		var creation protocol.CredentialAssertion
		if err := json.Unmarshal(optionsJSON, &creation); err != nil {
			t.Fatal(err)
		}
		assertion := auth.AssertionResponse(creation.Response.Challenge.String(), webauthntest.Origin, webauthntest.RPID, []byte("id-1"))
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(assertion))
		resolved, err := failingSvc.FinishWebAuthn(ctx, ch.ID, req)
		if !errors.Is(err, errUpdate) {
			t.Fatalf("expected update failure, got %v", err)
		}
		if resolved != nil {
			t.Fatalf("expected nil challenge on update failure, got %+v", resolved)
		}
		stored := assertChallengeNotApproved(t, base, ctx, ch.ID)
		if stored.Attempts != 0 {
			t.Fatalf("expected unpersisted attempt count 0, got %d", stored.Attempts)
		}
		if stored.WebAuthnSession == "" {
			t.Fatal("expected persisted ceremony session to remain after failed update")
		}
		assertNoTerminalChallengeAudit(t, ctx, auditSvc)
	})

	t.Run("WebAuthn finish invalid", func(t *testing.T) {
		base, wrapped, auditSvc := newFailUpdateSetup(t, errUpdate)
		webauthnSvc := newTestWebAuthnService(t, base)
		workingSvc := New(base, mfa.NewTOTPService(base), mfa.NewPushService(base, 60), webauthnSvc, auditSvc, 300, 5)
		failingSvc := New(wrapped, mfa.NewTOTPService(wrapped), mfa.NewPushService(wrapped, 60), webauthnSvc, auditSvc, 300, 5)
		enrollWebAuthn(t, ctx, webauthnSvc, "id-1")

		ch, err := workingSvc.Create(ctx, "id-1", "req-1", []types.MFAMethod{types.MFAMethodWebAuthn})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := workingSvc.BeginWebAuthn(ctx, ch.ID); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader([]byte(`{}`)))
		resolved, err := failingSvc.FinishWebAuthn(ctx, ch.ID, req)
		if !errors.Is(err, errUpdate) {
			t.Fatalf("expected update failure, got %v", err)
		}
		if resolved != nil {
			t.Fatalf("expected nil challenge on update failure, got %+v", resolved)
		}
		stored := assertChallengeNotApproved(t, base, ctx, ch.ID)
		if stored.Attempts != 0 {
			t.Fatalf("expected unpersisted attempt count 0, got %d", stored.Attempts)
		}
		if stored.WebAuthnSession == "" {
			t.Fatal("expected persisted ceremony session to remain after failed update")
		}
		assertNoTerminalChallengeAudit(t, ctx, auditSvc)
	})

	t.Run("preVerify expired update", func(t *testing.T) {
		base, wrapped, auditSvc := newFailUpdateSetup(t, errUpdate)
		svc := New(wrapped, mfa.NewTOTPService(wrapped), mfa.NewPushService(wrapped, 60), nil, auditSvc, 300, 5)
		ch, err := svc.Create(ctx, "id-1", "req-1", []types.MFAMethod{types.MFAMethodTOTP})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := base.Challenges(ctx).Get(ctx, ch.ID)
		if err != nil {
			t.Fatal(err)
		}
		raw.ExpiresAt = time.Now().UTC().Add(-time.Minute)
		if err := base.Challenges(ctx).Update(ctx, raw); err != nil {
			t.Fatal(err)
		}
		resolved, err := svc.VerifyTOTP(ctx, ch.ID, "000000")
		if !errors.Is(err, errUpdate) {
			t.Fatalf("expected update failure, got %v", err)
		}
		if resolved != nil {
			t.Fatalf("expected nil challenge on update failure, got %+v", resolved)
		}
		stored := assertChallengeNotApproved(t, base, ctx, ch.ID)
		if stored.Attempts != 0 {
			t.Fatalf("expected attempt count 0, got %d", stored.Attempts)
		}
		assertNoTerminalChallengeAudit(t, ctx, auditSvc)
	})

	t.Run("preVerify too many attempts update", func(t *testing.T) {
		base, wrapped, auditSvc := newFailUpdateSetup(t, errUpdate)
		svc := New(wrapped, mfa.NewTOTPService(wrapped), mfa.NewPushService(wrapped, 60), nil, auditSvc, 300, 5)
		ch, err := svc.Create(ctx, "id-1", "req-1", []types.MFAMethod{types.MFAMethodTOTP})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := base.Challenges(ctx).Get(ctx, ch.ID)
		if err != nil {
			t.Fatal(err)
		}
		raw.Attempts = raw.MaxAttempts
		if err := base.Challenges(ctx).Update(ctx, raw); err != nil {
			t.Fatal(err)
		}
		resolved, err := svc.VerifyTOTP(ctx, ch.ID, "000000")
		if !errors.Is(err, errUpdate) {
			t.Fatalf("expected update failure, got %v", err)
		}
		if resolved != nil {
			t.Fatalf("expected nil challenge on update failure, got %+v", resolved)
		}
		stored := assertChallengeNotApproved(t, base, ctx, ch.ID)
		if stored.Attempts != stored.MaxAttempts {
			t.Fatalf("expected attempt count %d, got %d", stored.MaxAttempts, stored.Attempts)
		}
		assertNoTerminalChallengeAudit(t, ctx, auditSvc)
	})
}

func TestMemoryChallengeStoreCopiesAreIsolated(t *testing.T) {
	ctx := context.Background()
	store := storage.NewMemoryStore()
	challenges := store.Challenges(ctx)

	createdAt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	expiresAt := createdAt.Add(5 * time.Minute)
	methods := []types.MFAMethod{types.MFAMethodTOTP, types.MFAMethodPush}
	original := &types.Challenge{
		ID:          "ch-1",
		IdentityID:  "id-1",
		RequestID:   "req-1",
		Methods:     methods,
		Status:      types.ChallengeStatusPending,
		MaxAttempts: 5,
		ExpiresAt:   expiresAt,
		CreatedAt:   createdAt,
	}
	if err := challenges.Create(ctx, original); err != nil {
		t.Fatal(err)
	}

	// Mutating the caller's object (and its methods slice) after Create must
	// not affect the stored snapshot.
	methods[0] = types.MFAMethodWebAuthn
	createdResolved := time.Now().UTC()
	original.Status = types.ChallengeStatusApproved
	original.Attempts = 99
	original.ResolvedAt = &createdResolved

	stored, err := challenges.Get(ctx, "ch-1")
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != types.ChallengeStatusPending || stored.Attempts != 0 || stored.ResolvedAt != nil {
		t.Fatalf("Create did not isolate stored state: status=%s attempts=%d resolved=%v", stored.Status, stored.Attempts, stored.ResolvedAt)
	}
	if len(stored.Methods) != 2 || stored.Methods[0] != types.MFAMethodTOTP || stored.Methods[1] != types.MFAMethodPush {
		t.Fatalf("Create did not isolate stored methods: %v", stored.Methods)
	}
	if stored.ID != "ch-1" || stored.IdentityID != "id-1" || stored.RequestID != "req-1" || stored.MaxAttempts != 5 || !stored.ExpiresAt.Equal(expiresAt) || !stored.CreatedAt.Equal(createdAt) {
		t.Fatalf("Create did not preserve challenge fields: %+v", stored)
	}

	// Mutating a Get result must not affect the stored snapshot.
	stored.Status = types.ChallengeStatusFailed
	stored.Attempts = 7
	stored.Methods[0] = types.MFAMethodWebAuthn
	getResolved := time.Now().UTC().Add(time.Hour)
	stored.ResolvedAt = &getResolved

	again, err := challenges.Get(ctx, "ch-1")
	if err != nil {
		t.Fatal(err)
	}
	if again.Status != types.ChallengeStatusPending || again.Attempts != 0 || again.ResolvedAt != nil {
		t.Fatalf("Get did not isolate stored state: status=%s attempts=%d resolved=%v", again.Status, again.Attempts, again.ResolvedAt)
	}
	if again.Methods[0] != types.MFAMethodTOTP {
		t.Fatalf("Get did not isolate stored methods: %v", again.Methods)
	}

	// Mutating the caller's object (including the pointed-to ResolvedAt) after
	// Update must not affect the stored snapshot.
	updateResolved := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	expectedResolved := updateResolved
	toUpdate := *again
	toUpdate.Methods = []types.MFAMethod{types.MFAMethodPush}
	toUpdate.Status = types.ChallengeStatusApproved
	toUpdate.Attempts = 2
	toUpdate.ResolvedAt = &updateResolved
	if err := challenges.Update(ctx, &toUpdate); err != nil {
		t.Fatal(err)
	}
	toUpdate.Methods[0] = types.MFAMethodTOTP
	toUpdate.Status = types.ChallengeStatusDenied
	toUpdate.Attempts = 42
	updateResolved = updateResolved.Add(24 * time.Hour)

	updated, err := challenges.Get(ctx, "ch-1")
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status != types.ChallengeStatusApproved || updated.Attempts != 2 {
		t.Fatalf("Update did not isolate stored state: status=%s attempts=%d", updated.Status, updated.Attempts)
	}
	if len(updated.Methods) != 1 || updated.Methods[0] != types.MFAMethodPush {
		t.Fatalf("Update did not isolate stored methods: %v", updated.Methods)
	}
	if updated.ResolvedAt == nil || !updated.ResolvedAt.Equal(expectedResolved) {
		t.Fatalf("Update did not isolate stored resolved_at: got %v want %v", updated.ResolvedAt, expectedResolved)
	}

	// Mutating a List result must not affect the stored snapshot.
	list, err := challenges.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("expected 1 listed challenge, got %d", len(list))
	}
	list[0].Status = types.ChallengeStatusFailed
	list[0].Attempts = 88
	list[0].Methods[0] = types.MFAMethodTOTP
	*list[0].ResolvedAt = time.Now().UTC()

	afterList, err := challenges.Get(ctx, "ch-1")
	if err != nil {
		t.Fatal(err)
	}
	if afterList.Status != types.ChallengeStatusApproved || afterList.Attempts != 2 {
		t.Fatalf("List did not isolate stored state: status=%s attempts=%d", afterList.Status, afterList.Attempts)
	}
	if len(afterList.Methods) != 1 || afterList.Methods[0] != types.MFAMethodPush {
		t.Fatalf("List did not isolate stored methods: %v", afterList.Methods)
	}
	if afterList.ResolvedAt == nil || !afterList.ResolvedAt.Equal(expectedResolved) {
		t.Fatalf("List did not isolate stored resolved_at: got %v want %v", afterList.ResolvedAt, expectedResolved)
	}
}
