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

	"github.com/Schildkrote/oiaf/core/internal/types"
)

func newPolicyContractFixture(t *testing.T, stored ...*types.Policy) *rbacFixture {
	t.Helper()
	fixture := newRBACFixture(t, syntheticRoleMiddleware)
	ctx := context.Background()
	for _, p := range stored {
		if err := fixture.store.Policies(ctx).Create(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	return fixture
}

func storedPolicy(id string, effect types.Decision, cond map[string]interface{}) *types.Policy {
	conditions, err := json.Marshal(cond)
	if err != nil {
		panic(err)
	}
	return &types.Policy{
		ID:         id,
		Enabled:    true,
		Priority:   100,
		Effect:     effect,
		Conditions: conditions,
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
	}
}

func inlinePolicy(id, effect string, enabled bool, cond interface{}) map[string]interface{} {
	return map[string]interface{}{
		"id":         id,
		"enabled":    enabled,
		"priority":   1,
		"effect":     effect,
		"conditions": cond,
	}
}

func policyTestRequest(sensitivity string) map[string]interface{} {
	return map[string]interface{}{
		"identity": map[string]interface{}{"username": "alice", "type": "person", "groups": []string{"Admins"}},
		"resource": map[string]interface{}{"type": "ssh", "name": "prod-server", "sensitivity": sensitivity},
		"protocol": map[string]interface{}{"name": "ssh"},
	}
}

func policyTestBody(policy interface{}, request interface{}) map[string]interface{} {
	return map[string]interface{}{"policy": policy, "request": request}
}

func servePolicyTest(t *testing.T, fixture *rbacFixture, body interface{}, role string) *httptest.ResponseRecorder {
	t.Helper()
	var payload []byte
	switch v := body.(type) {
	case string:
		payload = []byte(v)
	default:
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/policies/test", strings.NewReader(string(payload)))
	req.Header.Set("Content-Type", "application/json")
	if role != "" {
		req.Header.Set("X-Test-Role", role)
	}
	w := httptest.NewRecorder()
	fixture.mux.ServeHTTP(w, req)
	return w
}

func decodePolicyDecision(t *testing.T, w *httptest.ResponseRecorder) types.PolicyDecision {
	t.Helper()
	var decision types.PolicyDecision
	if err := json.Unmarshal(w.Body.Bytes(), &decision); err != nil {
		t.Fatalf("decode decision: %v (body=%s)", err, w.Body.String())
	}
	return decision
}

func TestPolicyTestEndpointUsesInlinePolicyNotStoredPolicies(t *testing.T) {
	matchSSH := map[string]interface{}{"path": "resource.type", "op": "eq", "value": "ssh"}

	t.Run("stored deny is ignored when inline allows", func(t *testing.T) {
		fixture := newPolicyContractFixture(t, storedPolicy("stored-deny", types.DecisionDeny, matchSSH))
		w := servePolicyTest(t, fixture, policyTestBody(
			inlinePolicy("inline-allow", "allow", true, matchSSH),
			policyTestRequest("high"),
		), string(types.RoleAdmin))
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
		}
		decision := decodePolicyDecision(t, w)
		if decision.Effect != types.DecisionAllow {
			t.Fatalf("expected inline allow, got %s", decision.Effect)
		}
		if decision.PolicyID != "inline-allow" {
			t.Fatalf("expected inline-allow policy id, got %q", decision.PolicyID)
		}
	})

	t.Run("stored allow is ignored when inline denies", func(t *testing.T) {
		fixture := newPolicyContractFixture(t, storedPolicy("stored-allow", types.DecisionAllow, matchSSH))
		w := servePolicyTest(t, fixture, policyTestBody(
			inlinePolicy("inline-deny", "deny", true, matchSSH),
			policyTestRequest("low"),
		), string(types.RoleAdmin))
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
		}
		decision := decodePolicyDecision(t, w)
		if decision.Effect != types.DecisionDeny {
			t.Fatalf("expected inline deny, got %s", decision.Effect)
		}
		if decision.PolicyID != "inline-deny" {
			t.Fatalf("expected inline-deny policy id, got %q", decision.PolicyID)
		}
	})
}

func TestPolicyTestEndpointConditionFlipAndDisabledBehavior(t *testing.T) {
	highOnly := map[string]interface{}{"path": "resource.sensitivity", "op": "eq", "value": "high"}
	storedAllowSSH := storedPolicy("stored-allow", types.DecisionAllow, map[string]interface{}{
		"path": "resource.type", "op": "eq", "value": "ssh",
	})

	t.Run("condition true matches inline deny", func(t *testing.T) {
		fixture := newPolicyContractFixture(t, storedAllowSSH)
		w := servePolicyTest(t, fixture, policyTestBody(
			inlinePolicy("inline-high-deny", "deny", true, highOnly),
			policyTestRequest("high"),
		), string(types.RoleAdmin))
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
		}
		decision := decodePolicyDecision(t, w)
		if decision.Effect != types.DecisionDeny || decision.PolicyID != "inline-high-deny" {
			t.Fatalf("expected inline deny match, got %+v", decision)
		}
	})

	t.Run("condition false falls back to sensitivity default", func(t *testing.T) {
		fixture := newPolicyContractFixture(t, storedPolicy("stored-deny", types.DecisionDeny, map[string]interface{}{
			"path": "resource.type", "op": "eq", "value": "ssh",
		}))
		w := servePolicyTest(t, fixture, policyTestBody(
			inlinePolicy("inline-high-deny", "deny", true, highOnly),
			policyTestRequest("low"),
		), string(types.RoleAdmin))
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
		}
		decision := decodePolicyDecision(t, w)
		if decision.Effect != types.DecisionAllow {
			t.Fatalf("expected low sensitivity default allow, got %s", decision.Effect)
		}
		if decision.PolicyID != "" {
			t.Fatalf("expected default decision without policy id, got %q", decision.PolicyID)
		}
		if len(decision.Reasons) != 1 || decision.Reasons[0] != "default allow for low sensitivity resource" {
			t.Fatalf("unexpected default reasons: %v", decision.Reasons)
		}
	})

	t.Run("disabled inline policy does not match or consult stored policies", func(t *testing.T) {
		fixture := newPolicyContractFixture(t, storedAllowSSH)
		w := servePolicyTest(t, fixture, policyTestBody(
			inlinePolicy("inline-disabled", "allow", false, map[string]interface{}{
				"path": "resource.type", "op": "eq", "value": "ssh",
			}),
			policyTestRequest("high"),
		), string(types.RoleAdmin))
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
		}
		decision := decodePolicyDecision(t, w)
		if decision.Effect != types.DecisionDeny {
			t.Fatalf("expected high sensitivity default deny, got %s", decision.Effect)
		}
		if decision.PolicyID != "" {
			t.Fatalf("disabled policy must not match, got policy id %q", decision.PolicyID)
		}
		if len(decision.Reasons) != 1 || decision.Reasons[0] != "default deny for high/critical sensitivity resource" {
			t.Fatalf("unexpected default reasons: %v", decision.Reasons)
		}
	})
}

func TestPolicyTestEndpointDoesNotPersistInlinePolicy(t *testing.T) {
	fixture := newPolicyContractFixture(t, storedPolicy("stored-1", types.DecisionAllow, map[string]interface{}{
		"path": "resource.type", "op": "eq", "value": "rdp",
	}))
	ctx := context.Background()
	before, err := fixture.store.Policies(ctx).List(ctx)
	if err != nil {
		t.Fatal(err)
	}

	w := servePolicyTest(t, fixture, policyTestBody(
		inlinePolicy("inline-ephemeral", "deny", true, map[string]interface{}{
			"path": "resource.type", "op": "eq", "value": "ssh",
		}),
		policyTestRequest("high"),
	), string(types.RoleAdmin))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	after, err := fixture.store.Policies(ctx).List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("policy count changed from %d to %d", len(before), len(after))
	}
	if _, err := fixture.store.Policies(ctx).Get(ctx, "inline-ephemeral"); err == nil {
		t.Fatalf("inline policy was persisted")
	}
}

func TestPolicyTestEndpointResponseShapeForChallenge(t *testing.T) {
	policy := inlinePolicy("inline-challenge", "challenge", true, map[string]interface{}{
		"path": "identity.groups", "op": "contains", "value": "Admins",
	})
	policy["challenge"] = map[string]interface{}{"methods": []string{"totp", "push"}}

	fixture := newPolicyContractFixture(t)
	w := servePolicyTest(t, fixture, policyTestBody(policy, policyTestRequest("high")), string(types.RoleAdmin))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var raw map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := raw["effect"]; !ok {
		t.Fatalf("response missing effect: %s", w.Body.String())
	}
	if _, ok := raw["policy_id"]; !ok {
		t.Fatalf("response missing policy_id: %s", w.Body.String())
	}
	if _, ok := raw["reasons"]; !ok {
		t.Fatalf("response missing reasons: %s", w.Body.String())
	}
	challenge, ok := raw["challenge"].(map[string]interface{})
	if !ok {
		t.Fatalf("response missing challenge: %s", w.Body.String())
	}
	methods, ok := challenge["methods"].([]interface{})
	if !ok || len(methods) != 2 || methods[0] != "totp" || methods[1] != "push" {
		t.Fatalf("unexpected challenge methods: %v", challenge["methods"])
	}
}

func TestPolicyTestEndpointValidatesInput(t *testing.T) {
	matchSSH := map[string]interface{}{"path": "resource.type", "op": "eq", "value": "ssh"}
	validPolicy := func() map[string]interface{} {
		return inlinePolicy("inline-allow", "allow", true, matchSSH)
	}
	validRequest := func() map[string]interface{} {
		return policyTestRequest("medium")
	}

	tests := []struct {
		name string
		body interface{}
	}{
		{name: "malformed json", body: `{"policy":`},
		{name: "empty body", body: ``},
		{name: "missing policy", body: map[string]interface{}{"request": validRequest()}},
		{name: "null policy", body: map[string]interface{}{"policy": nil, "request": validRequest()}},
		{name: "missing request", body: map[string]interface{}{"policy": validPolicy()}},
		{name: "null request", body: map[string]interface{}{"policy": validPolicy(), "request": nil}},
		{name: "missing effect", body: func() interface{} {
			p := validPolicy()
			delete(p, "effect")
			return policyTestBody(p, validRequest())
		}()},
		{name: "unknown effect", body: policyTestBody(inlinePolicy("inline-allow", "block", true, matchSSH), validRequest())},
		{name: "missing conditions", body: func() interface{} {
			p := validPolicy()
			delete(p, "conditions")
			return policyTestBody(p, validRequest())
		}()},
		{name: "null conditions", body: policyTestBody(func() map[string]interface{} {
			p := validPolicy()
			p["conditions"] = nil
			return p
		}(), validRequest())},
		{name: "malformed conditions", body: policyTestBody(func() map[string]interface{} {
			p := validPolicy()
			p["conditions"] = "not-an-object"
			return p
		}(), validRequest())},
		{name: "empty conditions object", body: policyTestBody(func() map[string]interface{} {
			p := validPolicy()
			p["conditions"] = map[string]interface{}{}
			return p
		}(), validRequest())},
		{name: "unknown condition operator", body: policyTestBody(inlinePolicy("inline-allow", "allow", true,
			map[string]interface{}{"path": "resource.type", "op": "bogus", "value": "ssh"},
		), validRequest())},
		{name: "condition leaf missing value", body: policyTestBody(inlinePolicy("inline-allow", "allow", true,
			map[string]interface{}{"path": "resource.type", "op": "eq"},
		), validRequest())},
		{name: "invalid challenge method", body: policyTestBody(func() map[string]interface{} {
			p := inlinePolicy("inline-challenge", "challenge", true, matchSSH)
			p["challenge"] = map[string]interface{}{"methods": []string{"pigeon"}}
			return p
		}(), validRequest())},
		{name: "missing username", body: policyTestBody(validPolicy(), func() map[string]interface{} {
			r := validRequest()
			r["identity"] = map[string]interface{}{"type": "person"}
			return r
		}())},
		{name: "missing resource", body: policyTestBody(validPolicy(), func() map[string]interface{} {
			r := validRequest()
			delete(r, "resource")
			return r
		}())},
		{name: "invalid sensitivity", body: policyTestBody(validPolicy(), func() map[string]interface{} {
			r := validRequest()
			r["resource"] = map[string]interface{}{"type": "ssh", "name": "prod", "sensitivity": "extreme"}
			return r
		}())},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newPolicyContractFixture(t)
			w := servePolicyTest(t, fixture, tc.body, string(types.RoleAdmin))
			if w.Code != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
			}
			var response map[string]interface{}
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
				t.Fatalf("decode error response: %v", err)
			}
			if msg, _ := response["error"].(string); msg == "" {
				t.Fatalf("expected error message, got %s", w.Body.String())
			}
			policies, err := fixture.store.Policies(context.Background()).List(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(policies) != 0 {
				t.Fatalf("validation failure persisted policies: %d", len(policies))
			}
		})
	}
}

func TestPolicyTestEndpointAuthorization(t *testing.T) {
	body := policyTestBody(
		inlinePolicy("inline-allow", "allow", true, map[string]interface{}{
			"path": "resource.type", "op": "eq", "value": "ssh",
		}),
		policyTestRequest("medium"),
	)

	tests := []struct {
		name       string
		role       string
		wantStatus int
	}{
		{name: "unauthenticated", role: "", wantStatus: http.StatusUnauthorized},
		{name: "auditor forbidden", role: string(types.RoleAuditor), wantStatus: http.StatusForbidden},
		{name: "adapter forbidden", role: string(types.RoleAdapter), wantStatus: http.StatusForbidden},
		{name: "admin allowed", role: string(types.RoleAdmin), wantStatus: http.StatusOK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newPolicyContractFixture(t)
			w := servePolicyTest(t, fixture, body, tc.role)
			if w.Code != tc.wantStatus {
				t.Fatalf("expected %d, got %d: %s", tc.wantStatus, w.Code, w.Body.String())
			}
		})
	}
}
