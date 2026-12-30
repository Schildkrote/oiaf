// Copyright 2026 OIAF Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/Schildkrote/oiaf/core/internal/types"
)

type adapterCredentialResponse struct {
	Adapter types.Adapter `json:"adapter"`
	Token   string        `json:"token"`
}

func createAdapter(t *testing.T, fixture *rbacFixture, adminToken, name, typ string) adapterCredentialResponse {
	t.Helper()
	body := `{"name":` + quoteJSON(name) + `,"type":` + quoteJSON(typ) + `,"enabled":true}`
	w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/adapters", adminToken, strings.NewReader(body))
	if w.Code != http.StatusCreated {
		t.Fatalf("create adapter %q: expected 201, got %d: %s", name, w.Code, w.Body.String())
	}
	var resp adapterCredentialResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode create adapter response: %v", err)
	}
	if resp.Adapter.ID == "" {
		t.Fatal("create adapter response missing adapter id")
	}
	if resp.Token == "" {
		t.Fatal("create adapter response missing token")
	}
	return resp
}

func quoteJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func listAuthTokens(t *testing.T, fixture *rbacFixture, ctx context.Context) []*types.AuthToken {
	t.Helper()
	tokens, err := fixture.store.AuthTokens(ctx).List(ctx)
	if err != nil {
		t.Fatalf("list auth tokens: %v", err)
	}
	return tokens
}

func boundTokens(t *testing.T, fixture *rbacFixture, ctx context.Context, adapterID string) []*types.AuthToken {
	t.Helper()
	var out []*types.AuthToken
	for _, tok := range listAuthTokens(t, fixture, ctx) {
		if tok.Role == types.RoleAdapter && tok.Name == "adapter:"+adapterID {
			out = append(out, tok)
		}
	}
	return out
}

func TestAdapterTokenAuthenticatesWithAdapterPrivileges(t *testing.T) {
	fixture := newRBACFixtureWithRealAuth(t)
	ctx := context.Background()

	adminToken, _, err := fixture.authSvc.CreateToken(ctx, "admin-test", types.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}

	created := createAdapter(t, fixture, adminToken, "radius-1", "radius")
	adapter := created.Adapter
	if adapter.Name != "radius-1" || adapter.Type != "radius" || !adapter.Enabled {
		t.Fatalf("unexpected adapter returned: %+v", adapter)
	}
	storedAdapter, err := fixture.store.Adapters(ctx).Get(ctx, adapter.ID)
	if err != nil {
		t.Fatalf("get stored adapter: %v", err)
	}
	if storedAdapter.TokenHash == "" {
		t.Fatal("stored adapter missing token hash")
	}

	// The same bcrypt hash is stored on both the adapter and its bound AuthToken.
	bound := boundTokens(t, fixture, ctx, adapter.ID)
	if len(bound) != 1 {
		t.Fatalf("expected exactly 1 bound AuthToken, got %d", len(bound))
	}
	tok := bound[0]
	if tok.Revoked {
		t.Fatal("newly issued bound token must not be revoked")
	}
	if tok.TokenHash != storedAdapter.TokenHash {
		t.Fatal("adapter and bound AuthToken must share the same bcrypt hash")
	}
	if tok.TokenHash == created.Token || strings.Contains(tok.TokenHash, created.Token) {
		t.Fatal("stored hash must not equal or contain the raw token")
	}
	if tok.Role != types.RoleAdapter {
		t.Fatalf("bound token role: expected adapter, got %s", tok.Role)
	}

	validated, err := fixture.authSvc.Validate(ctx, created.Token)
	if err != nil {
		t.Fatalf("API-issued adapter token failed validation: %v", err)
	}
	if validated.ID != tok.ID {
		t.Fatalf("validated token id: expected %s, got %s", tok.ID, validated.ID)
	}

	// The API-issued token can use adapter routes.
	w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/access/evaluate", created.Token, strings.NewReader(`{}`))
	if w.Code != http.StatusOK {
		t.Fatalf("adapter evaluating access: expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// The API-issued token cannot use admin-only routes.
	w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/identities", created.Token, strings.NewReader(`{"username":"denied","type":"person"}`))
	if w.Code != http.StatusForbidden {
		t.Fatalf("adapter creating identity: expected 403, got %d: %s", w.Code, w.Body.String())
	}

	// List/get never expose raw tokens or hashes.
	for _, path := range []string{"/v1/adapters", "/v1/adapters/" + adapter.ID} {
		w = serveRealAuth(t, fixture.mux, http.MethodGet, path, adminToken, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s: expected 200, got %d: %s", path, w.Code, w.Body.String())
		}
		body := w.Body.String()
		if strings.Contains(body, created.Token) {
			t.Fatalf("GET %s leaked raw token", path)
		}
		if strings.Contains(body, storedAdapter.TokenHash) || strings.Contains(body, "token_hash") {
			t.Fatalf("GET %s leaked token hash", path)
		}
	}
}

func TestAdapterTokenRotationRevokesOldToken(t *testing.T) {
	fixture := newRBACFixtureWithRealAuth(t)
	ctx := context.Background()

	adminToken, _, err := fixture.authSvc.CreateToken(ctx, "admin-test", types.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}

	created := createAdapter(t, fixture, adminToken, "rotate-me", "radius")
	adapterID := created.Adapter.ID
	oldToken := created.Token
	oldBound := boundTokens(t, fixture, ctx, adapterID)
	if len(oldBound) != 1 {
		t.Fatalf("expected 1 bound token before rotation, got %d", len(oldBound))
	}

	w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/adapters/"+adapterID+"/rotate-token", adminToken, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("rotate adapter token: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var rotated adapterCredentialResponse
	if err := json.Unmarshal(w.Body.Bytes(), &rotated); err != nil {
		t.Fatalf("decode rotate response: %v", err)
	}
	if rotated.Token == "" || rotated.Token == oldToken {
		t.Fatal("rotation must return a new raw token")
	}
	if rotated.Adapter.ID != adapterID {
		t.Fatalf("rotation changed adapter id: %s -> %s", adapterID, rotated.Adapter.ID)
	}
	adapters, err := fixture.store.Adapters(ctx).List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(adapters) != 1 {
		t.Fatalf("rotation must not create a second adapter, got %d", len(adapters))
	}
	stored, err := fixture.store.Adapters(ctx).Get(ctx, adapterID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(w.Body.String(), stored.TokenHash) || strings.Contains(w.Body.String(), "token_hash") {
		t.Fatal("rotate response leaked token hash")
	}
	if stored.TokenHash == oldBound[0].TokenHash {
		t.Fatal("rotation did not persist a new adapter token hash")
	}

	bound := boundTokens(t, fixture, ctx, adapterID)
	if len(bound) != 2 {
		t.Fatalf("expected old revoked + new active bound token, got %d", len(bound))
	}
	var active []*types.AuthToken
	revokedOld := false
	for _, tok := range bound {
		if tok.ID == oldBound[0].ID {
			if !tok.Revoked {
				t.Fatal("old bound token should be revoked after rotation")
			}
			revokedOld = true
			continue
		}
		if tok.Revoked {
			t.Fatal("replacement bound token must be active")
		}
		if tok.TokenHash != stored.TokenHash {
			t.Fatal("replacement bound token must share the updated adapter hash")
		}
		active = append(active, tok)
	}
	if !revokedOld {
		t.Fatal("old bound token was not found after rotation")
	}
	if len(active) != 1 {
		t.Fatalf("expected exactly 1 active bound token, got %d", len(active))
	}

	if _, err := fixture.authSvc.Validate(ctx, oldToken); err == nil {
		t.Fatal("old adapter token must fail validation after rotation")
	}
	if validated, err := fixture.authSvc.Validate(ctx, rotated.Token); err != nil {
		t.Fatalf("new adapter token failed validation: %v", err)
	} else if validated.ID != active[0].ID {
		t.Fatalf("validated new token id: expected %s, got %s", active[0].ID, validated.ID)
	}

	// Old token is rejected on adapter routes, new token works.
	w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/access/evaluate", oldToken, strings.NewReader(`{}`))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("old token after rotation: expected 401, got %d: %s", w.Code, w.Body.String())
	}
	w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/access/evaluate", rotated.Token, strings.NewReader(`{}`))
	if w.Code != http.StatusOK {
		t.Fatalf("new token after rotation: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/identities", rotated.Token, strings.NewReader(`{"username":"denied","type":"person"}`))
	if w.Code != http.StatusForbidden {
		t.Fatalf("new token creating identity: expected 403, got %d: %s", w.Code, w.Body.String())
	}
}

func TestAdapterTokenRotationAndDeletionAreScopedToAdapterID(t *testing.T) {
	fixture := newRBACFixtureWithRealAuth(t)
	ctx := context.Background()

	adminToken, _, err := fixture.authSvc.CreateToken(ctx, "admin-test", types.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	bootstrapPlain := "bootstrap-adapter-token"
	if _, err := fixture.authSvc.RegisterToken(ctx, bootstrapPlain, "adapter", types.RoleAdapter); err != nil {
		t.Fatal(err)
	}

	// Two adapters deliberately share a display name; binding must use the ID.
	first := createAdapter(t, fixture, adminToken, "same-name", "radius")
	second := createAdapter(t, fixture, adminToken, "same-name", "radius")
	if first.Adapter.ID == second.Adapter.ID {
		t.Fatal("test adapters must have distinct IDs")
	}

	w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/adapters/"+first.Adapter.ID+"/rotate-token", adminToken, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("rotate first adapter: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var rotatedFirst adapterCredentialResponse
	if err := json.Unmarshal(w.Body.Bytes(), &rotatedFirst); err != nil {
		t.Fatal(err)
	}

	if _, err := fixture.authSvc.Validate(ctx, first.Token); err == nil {
		t.Fatal("rotated adapter's old token must be rejected")
	}
	if _, err := fixture.authSvc.Validate(ctx, rotatedFirst.Token); err != nil {
		t.Fatalf("rotated adapter's new token must validate: %v", err)
	}
	if _, err := fixture.authSvc.Validate(ctx, second.Token); err != nil {
		t.Fatalf("other adapter's token must remain valid after first rotation: %v", err)
	}
	if _, err := fixture.authSvc.Validate(ctx, bootstrapPlain); err != nil {
		t.Fatalf("bootstrap token must remain valid after rotation: %v", err)
	}

	w = serveRealAuth(t, fixture.mux, http.MethodDelete, "/v1/adapters/"+second.Adapter.ID, adminToken, nil)
	if w.Code != http.StatusNoContent {
		t.Fatalf("delete second adapter: expected 204, got %d: %s", w.Code, w.Body.String())
	}
	if _, err := fixture.store.Adapters(ctx).Get(ctx, second.Adapter.ID); err == nil {
		t.Fatal("deleted adapter still present")
	}
	if _, err := fixture.authSvc.Validate(ctx, second.Token); err == nil {
		t.Fatal("deleted adapter token must fail validation")
	}
	if _, err := fixture.authSvc.Validate(ctx, rotatedFirst.Token); err != nil {
		t.Fatalf("surviving adapter token must remain valid after other deletion: %v", err)
	}
	if _, err := fixture.authSvc.Validate(ctx, bootstrapPlain); err != nil {
		t.Fatalf("bootstrap token must remain valid after adapter deletion: %v", err)
	}
}

func TestAdapterDeletionRevokesToken(t *testing.T) {
	fixture := newRBACFixtureWithRealAuth(t)
	ctx := context.Background()

	adminToken, _, err := fixture.authSvc.CreateToken(ctx, "admin-test", types.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}

	created := createAdapter(t, fixture, adminToken, "delete-me", "pam")
	adapterID := created.Adapter.ID

	w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/access/evaluate", created.Token, strings.NewReader(`{}`))
	if w.Code != http.StatusOK {
		t.Fatalf("adapter token before deletion: expected 200, got %d: %s", w.Code, w.Body.String())
	}

	w = serveRealAuth(t, fixture.mux, http.MethodDelete, "/v1/adapters/"+adapterID, adminToken, nil)
	if w.Code != http.StatusNoContent {
		t.Fatalf("delete adapter: expected 204, got %d: %s", w.Code, w.Body.String())
	}
	if _, err := fixture.store.Adapters(ctx).Get(ctx, adapterID); err == nil {
		t.Fatal("deleted adapter still present in store")
	}
	bound := boundTokens(t, fixture, ctx, adapterID)
	if len(bound) == 0 {
		t.Fatal("expected bound AuthToken records for deleted adapter")
	}
	for _, tok := range bound {
		if !tok.Revoked {
			t.Fatalf("bound token %s was not revoked on adapter deletion", tok.ID)
		}
	}
	if _, err := fixture.authSvc.Validate(ctx, created.Token); err == nil {
		t.Fatal("deleted adapter token must fail validation")
	}

	w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/access/evaluate", created.Token, strings.NewReader(`{}`))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("deleted adapter token: expected 401, got %d: %s", w.Code, w.Body.String())
	}
}

func TestBootstrapAdapterTokenRemainsCompatible(t *testing.T) {
	fixture := newRBACFixtureWithRealAuth(t)
	ctx := context.Background()

	adminToken, _, err := fixture.authSvc.CreateToken(ctx, "admin-test", types.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	bootstrapPlain := "bootstrap-adapter-token"
	if _, err := fixture.authSvc.RegisterToken(ctx, bootstrapPlain, "adapter", types.RoleAdapter); err != nil {
		t.Fatal(err)
	}

	// Bootstrap token authenticates with adapter privileges and is denied
	// admin routes, exactly as in main.go's startup registration.
	w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/access/evaluate", bootstrapPlain, strings.NewReader(`{}`))
	if w.Code != http.StatusOK {
		t.Fatalf("bootstrap adapter token evaluating access: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/identities", bootstrapPlain, strings.NewReader(`{"username":"denied","type":"person"}`))
	if w.Code != http.StatusForbidden {
		t.Fatalf("bootstrap adapter token creating identity: expected 403, got %d: %s", w.Code, w.Body.String())
	}

	// API adapter lifecycle operations must not revoke the bootstrap token.
	created := createAdapter(t, fixture, adminToken, "api-adapter", "radius")
	if _, err := fixture.authSvc.Validate(ctx, bootstrapPlain); err != nil {
		t.Fatalf("bootstrap token invalid after adapter creation: %v", err)
	}
	w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/adapters/"+created.Adapter.ID+"/rotate-token", adminToken, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("rotate adapter token: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if _, err := fixture.authSvc.Validate(ctx, bootstrapPlain); err != nil {
		t.Fatalf("bootstrap token invalid after rotation: %v", err)
	}
	w = serveRealAuth(t, fixture.mux, http.MethodDelete, "/v1/adapters/"+created.Adapter.ID, adminToken, nil)
	if w.Code != http.StatusNoContent {
		t.Fatalf("delete adapter: expected 204, got %d: %s", w.Code, w.Body.String())
	}
	if _, err := fixture.authSvc.Validate(ctx, bootstrapPlain); err != nil {
		t.Fatalf("bootstrap token invalid after adapter deletion: %v", err)
	}
	w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/access/evaluate", bootstrapPlain, strings.NewReader(`{}`))
	if w.Code != http.StatusOK {
		t.Fatalf("bootstrap adapter token after lifecycle operations: expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestAdapterStoreDoesNotAliasStoredAdapter(t *testing.T) {
	fixture := newRBACFixtureWithRealAuth(t)
	ctx := context.Background()

	adminToken, _, err := fixture.authSvc.CreateToken(ctx, "admin-test", types.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	created := createAdapter(t, fixture, adminToken, "alias-check", "radius")
	adapterID := created.Adapter.ID

	stored, err := fixture.store.Adapters(ctx).Get(ctx, adapterID)
	if err != nil {
		t.Fatal(err)
	}
	originalHash := stored.TokenHash

	// Mutating a value returned by Get must not mutate the store.
	stored.TokenHash = "mutated-without-update"
	reloaded, err := fixture.store.Adapters(ctx).Get(ctx, adapterID)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.TokenHash != originalHash {
		t.Fatal("mutating a Get result changed the stored adapter")
	}

	// Update must persist a replacement hash.
	reloaded.TokenHash = "updated-through-store"
	if err := fixture.store.Adapters(ctx).Update(ctx, reloaded); err != nil {
		t.Fatal(err)
	}
	afterUpdate, err := fixture.store.Adapters(ctx).Get(ctx, adapterID)
	if err != nil {
		t.Fatal(err)
	}
	if afterUpdate.TokenHash != "updated-through-store" {
		t.Fatalf("Update did not persist adapter hash: got %q", afterUpdate.TokenHash)
	}
}

func TestAdapterTokenConcurrentRotationsRemainAtomic(t *testing.T) {
	fixture := newRBACFixtureWithRealAuth(t)
	ctx := context.Background()

	adminToken, _, err := fixture.authSvc.CreateToken(ctx, "admin-test", types.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	created := createAdapter(t, fixture, adminToken, "concurrent-rotate", "radius")
	adapterID := created.Adapter.ID
	oldToken := created.Token

	const rotations = 6
	type rotationResult struct {
		status int
		token  string
		body   string
	}
	results := make([]rotationResult, rotations)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < rotations; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/adapters/"+adapterID+"/rotate-token", adminToken, nil)
			res := rotationResult{status: w.Code, body: w.Body.String()}
			if w.Code == http.StatusOK {
				var resp adapterCredentialResponse
				if err := json.Unmarshal(w.Body.Bytes(), &resp); err == nil {
					res.token = resp.Token
				}
			}
			results[idx] = res
		}(i)
	}
	close(start)
	wg.Wait()

	returned := make(map[string]bool, rotations)
	for i, res := range results {
		if res.status != http.StatusOK {
			t.Fatalf("concurrent rotation %d: expected 200, got %d: %s", i, res.status, res.body)
		}
		if res.token == "" {
			t.Fatalf("concurrent rotation %d returned no raw token: %s", i, res.body)
		}
		if res.token == oldToken {
			t.Fatalf("concurrent rotation %d returned the previous raw token", i)
		}
		returned[res.token] = true
	}
	if len(returned) != rotations {
		t.Fatalf("expected %d distinct raw tokens, got %d", rotations, len(returned))
	}

	stored, err := fixture.store.Adapters(ctx).Get(ctx, adapterID)
	if err != nil {
		t.Fatal(err)
	}
	bound := boundTokens(t, fixture, ctx, adapterID)
	var active []*types.AuthToken
	for _, tok := range bound {
		if !tok.Revoked {
			active = append(active, tok)
		}
	}
	if len(active) != 1 {
		t.Fatalf("expected exactly 1 active bound token after concurrent rotations, got %d", len(active))
	}
	if active[0].TokenHash != stored.TokenHash {
		t.Fatal("active bound token hash does not match stored adapter hash")
	}
	if len(bound) != rotations+1 {
		t.Fatalf("expected old + %d replacement bound tokens, got %d", rotations, len(bound))
	}

	if _, err := fixture.authSvc.Validate(ctx, oldToken); err == nil {
		t.Fatal("original adapter token must fail validation after rotations")
	}

	validTokens := 0
	var validToken string
	for tok := range returned {
		if _, err := fixture.authSvc.Validate(ctx, tok); err == nil {
			validTokens++
			validToken = tok
		}
	}
	if validTokens != 1 {
		t.Fatalf("expected exactly 1 returned token to validate, got %d", validTokens)
	}
	validated, err := fixture.authSvc.Validate(ctx, validToken)
	if err != nil {
		t.Fatal(err)
	}
	if validated.ID != active[0].ID {
		t.Fatalf("validated token id: expected %s, got %s", active[0].ID, validated.ID)
	}
	w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/access/evaluate", validToken, strings.NewReader(`{}`))
	if w.Code != http.StatusOK {
		t.Fatalf("surviving adapter token: expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestAdapterTokenConcurrentRotationAndDeletionLeaveNoActiveToken(t *testing.T) {
	fixture := newRBACFixtureWithRealAuth(t)
	ctx := context.Background()

	adminToken, _, err := fixture.authSvc.CreateToken(ctx, "admin-test", types.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	created := createAdapter(t, fixture, adminToken, "concurrent-delete", "radius")
	adapterID := created.Adapter.ID

	start := make(chan struct{})
	var wg sync.WaitGroup
	var rotateCode, deleteCode int
	var rotateToken string
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/adapters/"+adapterID+"/rotate-token", adminToken, nil)
		rotateCode = w.Code
		if w.Code == http.StatusOK {
			var resp adapterCredentialResponse
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err == nil {
				rotateToken = resp.Token
			}
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		w := serveRealAuth(t, fixture.mux, http.MethodDelete, "/v1/adapters/"+adapterID, adminToken, nil)
		deleteCode = w.Code
	}()
	close(start)
	wg.Wait()

	if deleteCode != http.StatusNoContent {
		t.Fatalf("delete adapter: expected 204, got %d", deleteCode)
	}
	if rotateCode != http.StatusOK && rotateCode != http.StatusNotFound {
		t.Fatalf("concurrent rotate: expected 200 or 404, got %d", rotateCode)
	}
	if _, err := fixture.store.Adapters(ctx).Get(ctx, adapterID); err == nil {
		t.Fatal("deleted adapter still present")
	}
	for _, tok := range boundTokens(t, fixture, ctx, adapterID) {
		if !tok.Revoked {
			t.Fatalf("bound token %s left active after concurrent rotation/deletion", tok.ID)
		}
	}
	if _, err := fixture.authSvc.Validate(ctx, created.Token); err == nil {
		t.Fatal("original token must fail validation after deletion")
	}
	if rotateToken != "" {
		if _, err := fixture.authSvc.Validate(ctx, rotateToken); err == nil {
			t.Fatal("rotation token must fail validation after deletion")
		}
	}
}
