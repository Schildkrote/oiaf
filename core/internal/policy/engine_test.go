// Copyright 2026 OIAF Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package policy

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Schildkrote/oiaf/core/internal/storage"
	"github.com/Schildkrote/oiaf/core/internal/types"
)

func mustConditions(t *testing.T, v interface{}) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func newTestStore(t *testing.T, policies ...*types.Policy) *storage.MemoryStore {
	t.Helper()
	store := storage.NewMemoryStore()
	ctx := context.Background()
	for _, p := range policies {
		if err := store.Policies(ctx).Create(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	return store
}

func TestBuiltinEngine_ChallengeForSSHAdmins(t *testing.T) {
	cond := map[string]interface{}{
		"all": []interface{}{
			map[string]interface{}{"path": "resource.type", "op": "eq", "value": "ssh"},
			map[string]interface{}{"path": "identity.groups", "op": "contains", "value": "Admins"},
		},
	}
	p := &types.Policy{
		ID:         "p1",
		Enabled:    true,
		Priority:   10,
		Effect:     types.DecisionChallenge,
		Conditions: mustConditions(t, cond),
		Challenge:  &types.ChallengeSpec{Methods: []types.MFAMethod{types.MFAMethodTOTP}},
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
	}
	store := newTestStore(t, p)
	engine := NewBuiltinEngine(store)

	req := types.AccessRequest{
		Identity: types.AccessIdentity{Username: "alice", Groups: []string{"Admins"}, Type: "person"},
		Resource: types.AccessResource{Type: "ssh", Name: "prod-server", Sensitivity: "high"},
	}
	dec, err := engine.Evaluate(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Effect != types.DecisionChallenge {
		t.Fatalf("expected challenge, got %s", dec.Effect)
	}
}

func TestBuiltinEngine_DenyServiceAccountInteractive(t *testing.T) {
	cond := map[string]interface{}{
		"all": []interface{}{
			map[string]interface{}{"path": "identity.type", "op": "eq", "value": "service_account"},
			map[string]interface{}{"path": "context.interactive", "op": "eq", "value": true},
		},
	}
	p := &types.Policy{
		ID:         "p1",
		Enabled:    true,
		Priority:   100,
		Effect:     types.DecisionDeny,
		Conditions: mustConditions(t, cond),
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
	}
	store := newTestStore(t, p)
	engine := NewBuiltinEngine(store)

	req := types.AccessRequest{
		Identity: types.AccessIdentity{Username: "svc-deploy", Type: "service_account"},
		Resource: types.AccessResource{Type: "api", Name: "internal-api", Sensitivity: "medium"},
		Context:  types.AccessContext{Interactive: true},
	}
	dec, err := engine.Evaluate(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Effect != types.DecisionDeny {
		t.Fatalf("expected deny, got %s", dec.Effect)
	}
}

func TestBuiltinEngine_DefaultDenyHighSensitivity(t *testing.T) {
	store := newTestStore(t)
	engine := NewBuiltinEngine(store)

	req := types.AccessRequest{
		Identity: types.AccessIdentity{Username: "bob", Type: "person"},
		Resource: types.AccessResource{Type: "db", Name: "secrets-db", Sensitivity: "high"},
	}
	dec, err := engine.Evaluate(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Effect != types.DecisionDeny {
		t.Fatalf("expected deny, got %s", dec.Effect)
	}
}

func TestBuiltinEngine_ConditionOperators(t *testing.T) {
	tests := []struct {
		name     string
		cond     map[string]interface{}
		req      types.AccessRequest
		expected bool
	}{
		{
			name:     "eq true",
			cond:     map[string]interface{}{"path": "resource.type", "op": "eq", "value": "ssh"},
			req:      types.AccessRequest{Resource: types.AccessResource{Type: "ssh"}},
			expected: true,
		},
		{
			name:     "eq false",
			cond:     map[string]interface{}{"path": "resource.type", "op": "eq", "value": "rdp"},
			req:      types.AccessRequest{Resource: types.AccessResource{Type: "ssh"}},
			expected: false,
		},
		{
			name:     "neq true",
			cond:     map[string]interface{}{"path": "resource.type", "op": "neq", "value": "rdp"},
			req:      types.AccessRequest{Resource: types.AccessResource{Type: "ssh"}},
			expected: true,
		},
		{
			name:     "neq false",
			cond:     map[string]interface{}{"path": "resource.type", "op": "neq", "value": "ssh"},
			req:      types.AccessRequest{Resource: types.AccessResource{Type: "ssh"}},
			expected: false,
		},
		{
			name:     "contains true",
			cond:     map[string]interface{}{"path": "identity.groups", "op": "contains", "value": "Admins"},
			req:      types.AccessRequest{Identity: types.AccessIdentity{Groups: []string{"Admins", "Users"}}},
			expected: true,
		},
		{
			name:     "contains false",
			cond:     map[string]interface{}{"path": "identity.groups", "op": "contains", "value": "SuperAdmins"},
			req:      types.AccessRequest{Identity: types.AccessIdentity{Groups: []string{"Admins", "Users"}}},
			expected: false,
		},
		{
			name:     "not_contains true",
			cond:     map[string]interface{}{"path": "identity.groups", "op": "not_contains", "value": "SuperAdmins"},
			req:      types.AccessRequest{Identity: types.AccessIdentity{Groups: []string{"Admins"}}},
			expected: true,
		},
		{
			name:     "not_contains false",
			cond:     map[string]interface{}{"path": "identity.groups", "op": "not_contains", "value": "Admins"},
			req:      types.AccessRequest{Identity: types.AccessIdentity{Groups: []string{"Admins"}}},
			expected: false,
		},
		{
			name:     "in true",
			cond:     map[string]interface{}{"path": "resource.sensitivity", "op": "in", "value": []interface{}{"high", "critical"}},
			req:      types.AccessRequest{Resource: types.AccessResource{Sensitivity: "high"}},
			expected: true,
		},
		{
			name:     "in false",
			cond:     map[string]interface{}{"path": "resource.sensitivity", "op": "in", "value": []interface{}{"high", "critical"}},
			req:      types.AccessRequest{Resource: types.AccessResource{Sensitivity: "low"}},
			expected: false,
		},
		{
			name:     "not_in true",
			cond:     map[string]interface{}{"path": "resource.sensitivity", "op": "not_in", "value": []interface{}{"high", "critical"}},
			req:      types.AccessRequest{Resource: types.AccessResource{Sensitivity: "low"}},
			expected: true,
		},
		{
			name:     "not_in false",
			cond:     map[string]interface{}{"path": "resource.sensitivity", "op": "not_in", "value": []interface{}{"high", "critical"}},
			req:      types.AccessRequest{Resource: types.AccessResource{Sensitivity: "high"}},
			expected: false,
		},
		{
			name:     "exists true",
			cond:     map[string]interface{}{"path": "source.ip", "op": "exists"},
			req:      types.AccessRequest{Source: types.AccessSource{IP: "10.0.0.1"}},
			expected: true,
		},
		{
			name:     "exists false",
			cond:     map[string]interface{}{"path": "source.ip", "op": "exists"},
			req:      types.AccessRequest{Source: types.AccessSource{}},
			expected: false,
		},
		{
			name:     "not_exists true",
			cond:     map[string]interface{}{"path": "source.ip", "op": "not_exists"},
			req:      types.AccessRequest{Source: types.AccessSource{}},
			expected: true,
		},
		{
			name:     "not_exists false",
			cond:     map[string]interface{}{"path": "source.ip", "op": "not_exists"},
			req:      types.AccessRequest{Source: types.AccessSource{IP: "10.0.0.1"}},
			expected: false,
		},
		{
			name:     "gt true",
			cond:     map[string]interface{}{"path": "risk_score", "op": "gt", "value": 50},
			req:      types.AccessRequest{},
			expected: false,
		},
		{
			name:     "lt true",
			cond:     map[string]interface{}{"path": "context.interactive", "op": "eq", "value": false},
			req:      types.AccessRequest{Context: types.AccessContext{Interactive: false}},
			expected: true,
		},
		{
			name:     "regex true",
			cond:     map[string]interface{}{"path": "identity.username", "op": "regex", "value": "^svc-.*"},
			req:      types.AccessRequest{Identity: types.AccessIdentity{Username: "svc-deploy"}},
			expected: true,
		},
		{
			name:     "regex false",
			cond:     map[string]interface{}{"path": "identity.username", "op": "regex", "value": "^svc-.*"},
			req:      types.AccessRequest{Identity: types.AccessIdentity{Username: "alice"}},
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reqMap, err := requestToMap(tt.req)
			if err != nil {
				t.Fatal(err)
			}
			result, err := evaluateConditions(mustConditions(t, tt.cond), reqMap)
			if err != nil {
				t.Fatal(err)
			}
			if result != tt.expected {
				t.Fatalf("expected %v, got %v", tt.expected, result)
			}
		})
	}
}

func TestBuiltinEngine_NumericOperators(t *testing.T) {
	reqMap := map[string]interface{}{"score": float64(75)}

	gtCond := mustConditions(t, map[string]interface{}{"path": "score", "op": "gt", "value": 50})
	result, err := evaluateConditions(gtCond, reqMap)
	if err != nil {
		t.Fatal(err)
	}
	if !result {
		t.Fatal("expected gt to be true")
	}

	ltCond := mustConditions(t, map[string]interface{}{"path": "score", "op": "lt", "value": 50})
	result, err = evaluateConditions(ltCond, reqMap)
	if err != nil {
		t.Fatal(err)
	}
	if result {
		t.Fatal("expected lt to be false")
	}
}

func TestBuiltinEngine_Composition(t *testing.T) {
	req := types.AccessRequest{
		Identity: types.AccessIdentity{Username: "alice", Groups: []string{"Admins"}, Type: "person"},
		Resource: types.AccessResource{Type: "ssh", Sensitivity: "high"},
	}
	reqMap, err := requestToMap(req)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("all true", func(t *testing.T) {
		cond := map[string]interface{}{
			"all": []interface{}{
				map[string]interface{}{"path": "resource.type", "op": "eq", "value": "ssh"},
				map[string]interface{}{"path": "identity.groups", "op": "contains", "value": "Admins"},
			},
		}
		result, err := evaluateConditions(mustConditions(t, cond), reqMap)
		if err != nil {
			t.Fatal(err)
		}
		if !result {
			t.Fatal("expected true")
		}
	})

	t.Run("all false", func(t *testing.T) {
		cond := map[string]interface{}{
			"all": []interface{}{
				map[string]interface{}{"path": "resource.type", "op": "eq", "value": "ssh"},
				map[string]interface{}{"path": "identity.groups", "op": "contains", "value": "SuperAdmins"},
			},
		}
		result, err := evaluateConditions(mustConditions(t, cond), reqMap)
		if err != nil {
			t.Fatal(err)
		}
		if result {
			t.Fatal("expected false")
		}
	})

	t.Run("any true", func(t *testing.T) {
		cond := map[string]interface{}{
			"any": []interface{}{
				map[string]interface{}{"path": "resource.type", "op": "eq", "value": "rdp"},
				map[string]interface{}{"path": "identity.groups", "op": "contains", "value": "Admins"},
			},
		}
		result, err := evaluateConditions(mustConditions(t, cond), reqMap)
		if err != nil {
			t.Fatal(err)
		}
		if !result {
			t.Fatal("expected true")
		}
	})

	t.Run("any false", func(t *testing.T) {
		cond := map[string]interface{}{
			"any": []interface{}{
				map[string]interface{}{"path": "resource.type", "op": "eq", "value": "rdp"},
				map[string]interface{}{"path": "identity.groups", "op": "contains", "value": "SuperAdmins"},
			},
		}
		result, err := evaluateConditions(mustConditions(t, cond), reqMap)
		if err != nil {
			t.Fatal(err)
		}
		if result {
			t.Fatal("expected false")
		}
	})

	t.Run("not true", func(t *testing.T) {
		inner := map[string]interface{}{"path": "resource.type", "op": "eq", "value": "rdp"}
		innerRaw := mustConditions(t, inner)
		cond := map[string]interface{}{"not": json.RawMessage(innerRaw)}
		result, err := evaluateConditions(mustConditions(t, cond), reqMap)
		if err != nil {
			t.Fatal(err)
		}
		if !result {
			t.Fatal("expected true")
		}
	})

	t.Run("not false", func(t *testing.T) {
		inner := map[string]interface{}{"path": "resource.type", "op": "eq", "value": "ssh"}
		innerRaw := mustConditions(t, inner)
		cond := map[string]interface{}{"not": json.RawMessage(innerRaw)}
		result, err := evaluateConditions(mustConditions(t, cond), reqMap)
		if err != nil {
			t.Fatal(err)
		}
		if result {
			t.Fatal("expected false")
		}
	})
}

func TestBuiltinEngine_PriorityOrdering(t *testing.T) {
	allowCond := map[string]interface{}{"path": "resource.type", "op": "eq", "value": "ssh"}
	denyCond := map[string]interface{}{"path": "resource.type", "op": "eq", "value": "ssh"}

	allowPolicy := &types.Policy{
		ID:         "allow-low",
		Enabled:    true,
		Priority:   1,
		Effect:     types.DecisionAllow,
		Conditions: mustConditions(t, allowCond),
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
	}
	denyPolicy := &types.Policy{
		ID:         "deny-high",
		Enabled:    true,
		Priority:   100,
		Effect:     types.DecisionDeny,
		Conditions: mustConditions(t, denyCond),
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
	}

	store := newTestStore(t, allowPolicy, denyPolicy)
	engine := NewBuiltinEngine(store)

	req := types.AccessRequest{
		Identity: types.AccessIdentity{Username: "alice", Type: "person"},
		Resource: types.AccessResource{Type: "ssh", Sensitivity: "medium"},
	}
	dec, err := engine.Evaluate(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Effect != types.DecisionDeny {
		t.Fatalf("expected deny (higher priority wins), got %s", dec.Effect)
	}
}

func TestBuiltinEngine_EvaluateInlineIgnoresStoredPolicies(t *testing.T) {
	stored := &types.Policy{
		ID:         "stored-deny",
		Enabled:    true,
		Priority:   100,
		Effect:     types.DecisionDeny,
		Conditions: mustConditions(t, map[string]interface{}{"path": "resource.type", "op": "eq", "value": "ssh"}),
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
	}
	store := newTestStore(t, stored)
	engine := NewBuiltinEngine(store)

	inline := &types.Policy{
		ID:         "inline-allow",
		Enabled:    true,
		Priority:   1,
		Effect:     types.DecisionAllow,
		Conditions: mustConditions(t, map[string]interface{}{"path": "resource.type", "op": "eq", "value": "ssh"}),
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
	}
	req := types.AccessRequest{
		Identity: types.AccessIdentity{Username: "alice", Type: "person"},
		Resource: types.AccessResource{Type: "ssh", Name: "prod", Sensitivity: "high"},
	}

	storedDecision, err := engine.Evaluate(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if storedDecision.Effect != types.DecisionDeny {
		t.Fatalf("expected stored deny, got %s", storedDecision.Effect)
	}

	inlineDecision, err := engine.EvaluateInline(context.Background(), inline, req)
	if err != nil {
		t.Fatal(err)
	}
	if inlineDecision.Effect != types.DecisionAllow {
		t.Fatalf("expected inline allow, got %s", inlineDecision.Effect)
	}
	if inlineDecision.PolicyID != "inline-allow" {
		t.Fatalf("expected inline policy id, got %q", inlineDecision.PolicyID)
	}
}

func TestBuiltinEngine_EvaluateInlineConditionFlipAndDisabled(t *testing.T) {
	engine := NewBuiltinEngine(newTestStore(t))
	cond := map[string]interface{}{"path": "resource.sensitivity", "op": "eq", "value": "high"}
	inline := &types.Policy{
		ID:         "inline-deny-high",
		Enabled:    true,
		Priority:   10,
		Effect:     types.DecisionDeny,
		Conditions: mustConditions(t, cond),
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
	}

	matching := types.AccessRequest{
		Identity: types.AccessIdentity{Username: "alice", Type: "person"},
		Resource: types.AccessResource{Type: "api", Name: "prod-api", Sensitivity: "high"},
	}
	dec, err := engine.EvaluateInline(context.Background(), inline, matching)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Effect != types.DecisionDeny || dec.PolicyID != "inline-deny-high" {
		t.Fatalf("expected inline deny match, got %+v", dec)
	}

	nonMatching := matching
	nonMatching.Resource.Sensitivity = "low"
	dec, err = engine.EvaluateInline(context.Background(), inline, nonMatching)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Effect != types.DecisionAllow {
		t.Fatalf("expected low sensitivity default allow, got %s", dec.Effect)
	}
	if dec.PolicyID != "" {
		t.Fatalf("expected default decision without policy id, got %q", dec.PolicyID)
	}

	disabled := *inline
	disabled.Enabled = false
	dec, err = engine.EvaluateInline(context.Background(), &disabled, matching)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Effect != types.DecisionDeny {
		t.Fatalf("expected high sensitivity default deny for disabled policy, got %s", dec.Effect)
	}
	if dec.PolicyID != "" {
		t.Fatalf("disabled policy must not match, got policy id %q", dec.PolicyID)
	}
	if len(dec.Reasons) != 1 || dec.Reasons[0] != "default deny for high/critical sensitivity resource" {
		t.Fatalf("unexpected disabled reasons: %v", dec.Reasons)
	}
}

func TestValidatePolicyAndConditions(t *testing.T) {
	validConditions := mustConditions(t, map[string]interface{}{
		"any": []interface{}{
			map[string]interface{}{"path": "resource.type", "op": "eq", "value": "ssh"},
			map[string]interface{}{"not": map[string]interface{}{"path": "source.ip", "op": "exists"}},
		},
	})
	valid := &types.Policy{Effect: types.DecisionDeny, Conditions: validConditions}
	if err := ValidatePolicy(valid); err != nil {
		t.Fatalf("expected valid policy, got %v", err)
	}

	tests := []struct {
		name   string
		policy *types.Policy
	}{
		{name: "nil policy", policy: nil},
		{name: "missing effect", policy: &types.Policy{Conditions: validConditions}},
		{name: "unknown effect", policy: &types.Policy{Effect: "block", Conditions: validConditions}},
		{name: "missing conditions", policy: &types.Policy{Effect: types.DecisionDeny}},
		{name: "null conditions", policy: &types.Policy{Effect: types.DecisionDeny, Conditions: json.RawMessage("null")}},
		{name: "empty conditions object", policy: &types.Policy{Effect: types.DecisionDeny, Conditions: json.RawMessage(`{}`)}},
		{name: "malformed conditions json", policy: &types.Policy{Effect: types.DecisionDeny, Conditions: json.RawMessage(`{"all":`)}},
		{name: "unknown operator", policy: &types.Policy{Effect: types.DecisionDeny, Conditions: mustConditions(t, map[string]interface{}{"path": "resource.type", "op": "wat", "value": "ssh"})}},
		{name: "leaf missing value", policy: &types.Policy{Effect: types.DecisionDeny, Conditions: mustConditions(t, map[string]interface{}{"path": "resource.type", "op": "eq"})}},
		{name: "empty all", policy: &types.Policy{Effect: types.DecisionDeny, Conditions: json.RawMessage(`{"all":[]}`)}},
		{name: "invalid not", policy: &types.Policy{Effect: types.DecisionDeny, Conditions: json.RawMessage(`{"not":{}}`)}},
		{name: "unknown field", policy: &types.Policy{Effect: types.DecisionDeny, Conditions: json.RawMessage(`{"path":"resource.type","op":"exists","extra":true}`)}},
		{name: "invalid challenge method", policy: &types.Policy{Effect: types.DecisionChallenge, Conditions: validConditions, Challenge: &types.ChallengeSpec{Methods: []types.MFAMethod{"carrier-pigeon"}}}},
		{name: "empty challenge methods", policy: &types.Policy{Effect: types.DecisionChallenge, Conditions: validConditions, Challenge: &types.ChallengeSpec{}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidatePolicy(tc.policy); err == nil {
				t.Fatalf("expected validation error")
			}
		})
	}
}
