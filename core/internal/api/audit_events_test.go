// Copyright 2026 OIAF Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Schildkrote/oiaf/core/internal/storage"
	"github.com/Schildkrote/oiaf/core/internal/types"
	sdk "github.com/Schildkrote/oiaf/tools/adapter-sdk"
)

func listAuditEvents(t *testing.T, fixture *rbacFixture) []*types.AuditEvent {
	t.Helper()
	events, err := fixture.auditSvc.List(context.Background(), storage.AuditFilter{})
	if err != nil {
		t.Fatalf("list audit events: %v", err)
	}
	return events
}

func TestAdapterSDKReportEventPersistsChainedServerDerivedEvent(t *testing.T) {
	fixture := newRBACFixtureWithRealAuth(t)
	ctx := context.Background()

	adminToken, _, err := fixture.authSvc.CreateToken(ctx, "admin-contract", types.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	adapterCred := createAdapter(t, fixture, adminToken, "sdk-contract-adapter", "radius")

	srv := httptest.NewServer(fixture.mux)
	defer srv.Close()

	payload := `{
		"id": "spoofed-id",
		"timestamp": "2000-01-01T00:00:00Z",
		"type": "adapter.test_event",
		"actor": {"type": "admin", "id": "spoofed-admin"},
		"target": {"type": "resource", "id": "res-1"},
		"decision": "allow",
		"risk_score": 42,
		"reasons": ["sdk-contract"],
		"metadata": {"source": "sdk"},
		"previous_hash": "spoofed-previous",
		"hash": "spoofed-hash"
	}`

	client := sdk.New(srv.URL, adapterCred.Token)
	if err := client.ReportEvent(ctx, json.RawMessage(payload)); err != nil {
		t.Fatalf("ReportEvent first event: %v", err)
	}

	events := listAuditEvents(t, fixture)
	if len(events) != 1 {
		t.Fatalf("expected 1 persisted audit event, got %d", len(events))
	}
	first := events[0]
	if first.ID == "" || first.ID == "spoofed-id" {
		t.Errorf("event id = %q, expected server-derived id", first.ID)
	}
	if first.Timestamp.IsZero() || first.Timestamp.Year() == 2000 {
		t.Errorf("event timestamp = %v, expected server-derived current timestamp", first.Timestamp)
	}
	if first.PreviousHash != "" {
		t.Errorf("first event previous_hash = %q, want empty chain root", first.PreviousHash)
	}
	if first.Hash == "" || first.Hash == "spoofed-hash" {
		t.Errorf("event hash = %q, expected server-derived chain hash", first.Hash)
	}
	if first.Type != "adapter.test_event" {
		t.Errorf("event type = %q, want adapter.test_event", first.Type)
	}
	if first.Actor.Type != types.ActorAdapter || first.Actor.ID != adapterCred.Adapter.ID {
		t.Errorf("event actor = %+v, want adapter %q", first.Actor, adapterCred.Adapter.ID)
	}
	if first.Target.Type != types.TargetResource || first.Target.ID != "res-1" {
		t.Errorf("event target = %+v, want resource res-1", first.Target)
	}
	if first.Decision != types.DecisionAllow {
		t.Errorf("event decision = %q, want allow", first.Decision)
	}
	if first.RiskScore != 42 {
		t.Errorf("event risk_score = %d, want 42", first.RiskScore)
	}
	if len(first.Reasons) != 1 || first.Reasons[0] != "sdk-contract" {
		t.Errorf("event reasons = %v, want [sdk-contract]", first.Reasons)
	}
	if first.Metadata["source"] != "sdk" {
		t.Errorf("event metadata = %v, want source=sdk", first.Metadata)
	}

	valid, count, err := fixture.auditSvc.Verify(ctx)
	if err != nil {
		t.Fatalf("verify audit chain: %v", err)
	}
	if !valid || count != 1 {
		t.Fatalf("verify after first event = (valid=%v, count=%d), want (true, 1)", valid, count)
	}

	secondPayload := `{"type":"adapter.second_event","target":{"type":"identity","id":"id-2"},"decision":"deny"}`
	if err := client.ReportEvent(ctx, json.RawMessage(secondPayload)); err != nil {
		t.Fatalf("ReportEvent second event: %v", err)
	}

	events = listAuditEvents(t, fixture)
	if len(events) != 2 {
		t.Fatalf("expected 2 persisted audit events, got %d", len(events))
	}
	second := events[1]
	if second.ID == first.ID {
		t.Errorf("second event reused id %q", second.ID)
	}
	if second.PreviousHash != first.Hash {
		t.Errorf("second event previous_hash = %q, want first hash %q", second.PreviousHash, first.Hash)
	}
	if second.Hash == "" || second.Hash == first.Hash {
		t.Errorf("second event hash = %q, want distinct chain hash", second.Hash)
	}
	if second.Decision != types.DecisionDeny {
		t.Errorf("second event decision = %q, want deny", second.Decision)
	}

	valid, count, err = fixture.auditSvc.Verify(ctx)
	if err != nil {
		t.Fatalf("verify audit chain: %v", err)
	}
	if !valid || count != 2 {
		t.Fatalf("verify after second event = (valid=%v, count=%d), want (true, 2)", valid, count)
	}

	// The API listing exposes the audit chain but never auth token material.
	w := serveRealAuth(t, fixture.mux, http.MethodGet, "/v1/audit/events", adminToken, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("list audit events: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	listed := w.Body.String()
	for _, tok := range listAuthTokens(t, fixture, ctx) {
		if tok.TokenHash == "" {
			t.Fatal("stored token missing token hash")
		}
		if strings.Contains(listed, tok.TokenHash) {
			t.Error("audit events listing exposed an auth token hash")
		}
	}
	if strings.Contains(listed, adapterCred.Token) {
		t.Error("audit events listing exposed an adapter token plaintext")
	}
	for _, event := range events {
		raw, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), adapterCred.Token) {
			t.Error("persisted audit event exposed an adapter token plaintext")
		}
		for _, tok := range listAuthTokens(t, fixture, ctx) {
			if strings.Contains(string(raw), tok.TokenHash) {
				t.Error("persisted audit event exposed an auth token hash")
			}
		}
	}
}

func TestReportAuditEventRBACAndActorDerivation(t *testing.T) {
	fixture := newRBACFixtureWithRealAuth(t)
	ctx := context.Background()

	adminToken, _, err := fixture.authSvc.CreateToken(ctx, "admin-contract", types.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	auditorToken, _, err := fixture.authSvc.CreateToken(ctx, "auditor-contract", types.RoleAuditor)
	if err != nil {
		t.Fatal(err)
	}
	serviceToken, _, err := fixture.authSvc.CreateToken(ctx, "service-contract", types.RoleService)
	if err != nil {
		t.Fatal(err)
	}
	unknownRoleToken, _, err := fixture.authSvc.CreateToken(ctx, "unknown-contract", types.Role("unknown"))
	if err != nil {
		t.Fatal(err)
	}
	adapterCred := createAdapter(t, fixture, adminToken, "rbac-adapter", "radius")

	validBody := `{"type":"adapter.rbac_check","target":{"type":"resource","id":"res-1"},"actor":{"type":"admin","id":"spoofed-admin"}}`

	baseline := len(listAuditEvents(t, fixture))
	denied := []struct {
		name  string
		token string
		want  int
	}{
		{"missing", "", http.StatusUnauthorized},
		{"invalid", "definitely-not-a-token", http.StatusUnauthorized},
		{"auditor", auditorToken, http.StatusForbidden},
		{"service", serviceToken, http.StatusForbidden},
		{"unknown-role", unknownRoleToken, http.StatusForbidden},
	}
	for _, tc := range denied {
		t.Run(tc.name, func(t *testing.T) {
			w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/audit/events", tc.token, strings.NewReader(validBody))
			if w.Code != tc.want {
				t.Fatalf("expected %d, got %d: %s", tc.want, w.Code, w.Body.String())
			}
			if got := len(listAuditEvents(t, fixture)); got != baseline {
				t.Fatalf("denied request persisted audit events: count %d -> %d", baseline, got)
			}
		})
	}

	// A mux with no auth middleware still fails closed with 401.
	fixtureNil := newRBACFixture(t, nil)
	w := serveRealAuth(t, fixtureNil.mux, http.MethodPost, "/v1/audit/events", "", strings.NewReader(validBody))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("nil middleware POST audit event: expected 401, got %d: %s", w.Code, w.Body.String())
	}

	t.Run("admin", func(t *testing.T) {
		w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/audit/events", adminToken, strings.NewReader(validBody))
		if w.Code < 200 || w.Code >= 300 {
			t.Fatalf("admin POST audit event: expected 2xx, got %d: %s", w.Code, w.Body.String())
		}
		events := listAuditEvents(t, fixture)
		if len(events) != baseline+1 {
			t.Fatalf("expected %d events, got %d", baseline+1, len(events))
		}
		event := events[len(events)-1]
		if event.Actor.Type != types.ActorAdmin || event.Actor.ID != "admin-contract" {
			t.Errorf("event actor = %+v, want admin admin-contract", event.Actor)
		}
	})

	t.Run("admin-empty-name-falls-back-to-token-id", func(t *testing.T) {
		emptyNameToken, created, err := fixture.authSvc.CreateToken(ctx, "", types.RoleAdmin)
		if err != nil {
			t.Fatal(err)
		}
		before := len(listAuditEvents(t, fixture))
		w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/audit/events", emptyNameToken, strings.NewReader(validBody))
		if w.Code < 200 || w.Code >= 300 {
			t.Fatalf("empty-name admin POST audit event: expected 2xx, got %d: %s", w.Code, w.Body.String())
		}
		events := listAuditEvents(t, fixture)
		if len(events) != before+1 {
			t.Fatalf("expected %d events, got %d", before+1, len(events))
		}
		event := events[len(events)-1]
		if event.Actor.Type != types.ActorAdmin || event.Actor.ID != created.ID {
			t.Errorf("event actor = %+v, want admin %q", event.Actor, created.ID)
		}
	})

	t.Run("adapter", func(t *testing.T) {
		before := len(listAuditEvents(t, fixture))
		w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/audit/events", adapterCred.Token, strings.NewReader(validBody))
		if w.Code < 200 || w.Code >= 300 {
			t.Fatalf("adapter POST audit event: expected 2xx, got %d: %s", w.Code, w.Body.String())
		}
		events := listAuditEvents(t, fixture)
		if len(events) != before+1 {
			t.Fatalf("expected %d events, got %d", before+1, len(events))
		}
		event := events[len(events)-1]
		if event.Actor.Type != types.ActorAdapter || event.Actor.ID != adapterCred.Adapter.ID {
			t.Errorf("event actor = %+v, want adapter %q", event.Actor, adapterCred.Adapter.ID)
		}
	})

	// Read-only audit routes keep their admin/auditor-only policy.
	for _, path := range []string{"/v1/audit/events", "/v1/audit/verify"} {
		for name, token := range map[string]string{"admin": adminToken, "auditor": auditorToken} {
			w := serveRealAuth(t, fixture.mux, http.MethodGet, path, token, nil)
			if w.Code != http.StatusOK {
				t.Errorf("GET %s with %s: expected 200, got %d", path, name, w.Code)
			}
		}
		for name, token := range map[string]string{"missing": "", "invalid": "bad-token"} {
			w := serveRealAuth(t, fixture.mux, http.MethodGet, path, token, nil)
			if w.Code != http.StatusUnauthorized {
				t.Errorf("GET %s with %s token: expected 401, got %d", path, name, w.Code)
			}
		}
		w := serveRealAuth(t, fixture.mux, http.MethodGet, path, adapterCred.Token, nil)
		if w.Code != http.StatusForbidden {
			t.Errorf("GET %s with adapter token: expected 403, got %d", path, w.Code)
		}
	}
}

func TestReportAuditEventValidationAndLimits(t *testing.T) {
	fixture := newRBACFixtureWithRealAuth(t)
	ctx := context.Background()

	adminToken, _, err := fixture.authSvc.CreateToken(ctx, "admin-validation", types.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	baseline := len(listAuditEvents(t, fixture))

	oversized := `{"type":"audit.pad","target":{"type":"resource","id":"res-1"},"metadata":{"pad":"` +
		strings.Repeat("a", maxAuditEventBodyBytes) + `"}}`

	invalid := []struct {
		name string
		body string
		want int
	}{
		{"empty-body", "", http.StatusBadRequest},
		{"malformed-json", `{"type":`, http.StatusBadRequest},
		{"trailing-json-value", `{"type":"t","target":{"type":"resource","id":"r"}} {"extra":true}`, http.StatusBadRequest},
		{"trailing-garbage", `{"type":"t","target":{"type":"resource","id":"r"}} garbage`, http.StatusBadRequest},
		{"non-object-body", `[]`, http.StatusBadRequest},
		{"missing-type", `{"target":{"type":"resource","id":"res-1"}}`, http.StatusBadRequest},
		{"whitespace-type", `{"type":"   ","target":{"type":"resource","id":"res-1"}}`, http.StatusBadRequest},
		{"wrong-type-field", `{"type":123,"target":{"type":"resource","id":"res-1"}}`, http.StatusBadRequest},
		{"missing-target", `{"type":"audit.event"}`, http.StatusBadRequest},
		{"missing-target-type", `{"type":"audit.event","target":{"id":"res-1"}}`, http.StatusBadRequest},
		{"missing-target-id", `{"type":"audit.event","target":{"type":"resource"}}`, http.StatusBadRequest},
		{"whitespace-target-id", `{"type":"audit.event","target":{"type":"resource","id":"  "}}`, http.StatusBadRequest},
		{"invalid-target-type", `{"type":"audit.event","target":{"type":"user","id":"res-1"}}`, http.StatusBadRequest},
		{"wrong-target-shape", `{"type":"audit.event","target":"resource"}`, http.StatusBadRequest},
		{"invalid-decision", `{"type":"audit.event","target":{"type":"resource","id":"res-1"},"decision":"maybe"}`, http.StatusBadRequest},
		{"risk-negative", `{"type":"audit.event","target":{"type":"resource","id":"res-1"},"risk_score":-1}`, http.StatusBadRequest},
		{"risk-too-high", `{"type":"audit.event","target":{"type":"resource","id":"res-1"},"risk_score":101}`, http.StatusBadRequest},
		{"risk-string", `{"type":"audit.event","target":{"type":"resource","id":"res-1"},"risk_score":"42"}`, http.StatusBadRequest},
		{"risk-float", `{"type":"audit.event","target":{"type":"resource","id":"res-1"},"risk_score":42.5}`, http.StatusBadRequest},
		{"reasons-not-array", `{"type":"audit.event","target":{"type":"resource","id":"res-1"},"reasons":"why"}`, http.StatusBadRequest},
		{"reasons-non-string", `{"type":"audit.event","target":{"type":"resource","id":"res-1"},"reasons":[1]}`, http.StatusBadRequest},
		{"metadata-array", `{"type":"audit.event","target":{"type":"resource","id":"res-1"},"metadata":[]}`, http.StatusBadRequest},
		{"metadata-string", `{"type":"audit.event","target":{"type":"resource","id":"res-1"},"metadata":"x"}`, http.StatusBadRequest},
		{"oversized-body", oversized, http.StatusRequestEntityTooLarge},
	}

	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/audit/events", adminToken, strings.NewReader(tc.body))
			if w.Code != tc.want {
				t.Fatalf("expected %d, got %d: %s", tc.want, w.Code, w.Body.String())
			}
			if got := len(listAuditEvents(t, fixture)); got != baseline {
				t.Fatalf("invalid request persisted audit events: count %d -> %d", baseline, got)
			}
		})
	}

	// Minimal valid payload: optional fields omitted.
	w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/audit/events", adminToken,
		strings.NewReader(`{"type":"audit.minimal","target":{"type":"policy","id":"pol-1"}}`))
	if w.Code < 200 || w.Code >= 300 {
		t.Fatalf("minimal payload: expected 2xx, got %d: %s", w.Code, w.Body.String())
	}
	events := listAuditEvents(t, fixture)
	if len(events) != baseline+1 {
		t.Fatalf("expected %d events, got %d", baseline+1, len(events))
	}
	minimal := events[len(events)-1]
	if minimal.Type != "audit.minimal" || minimal.Decision != "" || minimal.RiskScore != 0 || len(minimal.Reasons) != 0 || len(minimal.Metadata) != 0 {
		t.Errorf("unexpected minimal event: %+v", minimal)
	}
	if minimal.Timestamp.IsZero() || minimal.Timestamp.After(time.Now().UTC().Add(time.Minute)) {
		t.Errorf("unexpected minimal event timestamp: %v", minimal.Timestamp)
	}
}
