// Copyright 2026 OIAF Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package storage_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Schildkrote/oiaf/core/internal/audit"
	"github.com/Schildkrote/oiaf/core/internal/auth"
	"github.com/Schildkrote/oiaf/core/internal/storage"
	"github.com/Schildkrote/oiaf/core/internal/types"
)

var fixedTime = time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)

func assertPerm(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %q: %v", path, err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("mode of %q = %04o, want %04o", path, got, want)
	}
}

func jsonEqual(t *testing.T, a, b []byte) bool {
	t.Helper()
	var av, bv interface{}
	if err := json.Unmarshal(a, &av); err != nil {
		t.Fatalf("unmarshal %q: %v", a, err)
	}
	if err := json.Unmarshal(b, &bv); err != nil {
		t.Fatalf("unmarshal %q: %v", b, err)
	}
	return reflect.DeepEqual(av, bv)
}

func TestFileStoreEmptySnapshotAndOpenValidation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "deeper", "state.json")

	store, err := storage.NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	assertPerm(t, path, 0o600)
	assertPerm(t, filepath.Dir(path), 0o700)

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if raw["version"] != float64(1) {
		t.Fatalf("snapshot version = %v, want 1", raw["version"])
	}
	for _, key := range []string{
		"identities", "devices", "resources", "adapters", "policies",
		"challenges", "factors", "auth_tokens", "audit_events",
		"behavioural_profiles",
	} {
		got, ok := raw[key]
		if !ok {
			t.Fatalf("snapshot missing key %q", key)
		}
		items, ok := got.([]interface{})
		if !ok {
			t.Fatalf("snapshot key %q = %T, want array", key, got)
		}
		if len(items) != 0 {
			t.Fatalf("snapshot key %q has %d entries, want 0", key, len(items))
		}
	}
	if raw["audit_last_hash"] != "" {
		t.Fatalf("audit_last_hash = %v, want empty", raw["audit_last_hash"])
	}

	// Reopening an empty snapshot yields empty collections and no synthetic
	// audit events.
	reopened, err := storage.OpenFileStore(path)
	if err != nil {
		t.Fatalf("OpenFileStore: %v", err)
	}
	defer reopened.Close()
	if events, err := reopened.AuditEvents(ctx).List(ctx, storage.AuditFilter{}); err != nil {
		t.Fatal(err)
	} else if len(events) != 0 {
		t.Fatalf("reopen produced %d audit events, want 0", len(events))
	}
	if hash, err := reopened.AuditEvents(ctx).GetLastHash(ctx); err != nil {
		t.Fatal(err)
	} else if hash != "" {
		t.Fatalf("last hash = %q, want empty", hash)
	}
	if ok, n, err := reopened.AuditEvents(ctx).Verify(ctx); err != nil || !ok || n != 0 {
		t.Fatalf("Verify = (%v, %d, %v), want (true, 0, nil)", ok, n, err)
	}
	if list, err := reopened.Identities(ctx).List(ctx); err != nil || len(list) != 0 {
		t.Fatalf("Identities.List = (%d, %v), want empty", len(list), err)
	}
	if list, err := reopened.Factors(ctx).ListByIdentity(ctx, "missing"); err != nil || len(list) != 0 {
		t.Fatalf("Factors.ListByIdentity = (%d, %v), want empty", len(list), err)
	}

	if _, err := storage.NewFileStore(""); err == nil {
		t.Fatal("NewFileStore accepted empty path")
	}
	if _, err := storage.NewFileStore("   \t\x00"); err == nil {
		t.Fatal("NewFileStore accepted blank path")
	}
	if _, err := storage.NewFileStore(dir); err == nil {
		t.Fatal("NewFileStore accepted a directory path")
	}

	// An existing snapshot with overly broad permissions is tightened to 0600.
	loose := filepath.Join(t.TempDir(), "loose.json")
	if err := os.WriteFile(loose, data, 0o644); err != nil {
		t.Fatal(err)
	}
	looseStore, err := storage.NewFileStore(loose)
	if err != nil {
		t.Fatalf("open loose snapshot: %v", err)
	}
	if err := looseStore.Close(); err != nil {
		t.Fatal(err)
	}
	assertPerm(t, loose, 0o600)
}

func TestFileStorePersistsAllCollections(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "data", "oiaf.json")
	store, err := storage.NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}

	// Identities: create, update, delete, and map/slice fields.
	id1 := &types.Identity{
		ID:          "id-1",
		Username:    "alice",
		DisplayName: "Alice",
		Type:        types.IdentityTypePerson,
		Groups:      []string{"admins", "engineering"},
		Email:       "alice@example.com",
		Privileged:  true,
		UsualGeo:    "DE",
		Attributes:  map[string]string{"team": "platform"},
		CreatedAt:   fixedTime,
		UpdatedAt:   fixedTime,
	}
	id2 := &types.Identity{
		ID: "id-2", Username: "bob", Type: types.IdentityTypeServiceAccount,
		CreatedAt: fixedTime, UpdatedAt: fixedTime,
	}
	for _, id := range []*types.Identity{id1, id2} {
		if err := store.Identities(ctx).Create(ctx, id); err != nil {
			t.Fatalf("create identity %s: %v", id.ID, err)
		}
	}
	id1.DisplayName = "Alice Updated"
	id1.Groups = []string{"admins"}
	id1.Attributes = map[string]string{"team": "security"}
	id1.UpdatedAt = fixedTime.Add(time.Hour)
	if err := store.Identities(ctx).Update(ctx, id1); err != nil {
		t.Fatalf("update identity: %v", err)
	}
	if err := store.Identities(ctx).Delete(ctx, "id-2"); err != nil {
		t.Fatalf("delete identity: %v", err)
	}

	// Devices: hidden SecretHash, list-by-identity, and delete.
	dev1 := &types.Device{
		ID: "dev-1", IdentityID: "id-1", Name: "MacBook",
		Managed: true, Compliant: false, SecretHash: "device-secret-hash",
		CreatedAt: fixedTime,
	}
	dev2 := &types.Device{
		ID: "dev-2", IdentityID: "id-1", Name: "Old Phone",
		Managed: false, Compliant: true, SecretHash: "old-secret",
		CreatedAt: fixedTime,
	}
	for _, d := range []*types.Device{dev1, dev2} {
		if err := store.Devices(ctx).Create(ctx, d); err != nil {
			t.Fatalf("create device %s: %v", d.ID, err)
		}
	}
	if err := store.Devices(ctx).Delete(ctx, "dev-2"); err != nil {
		t.Fatalf("delete device: %v", err)
	}

	// Resources: create and delete.
	res1 := &types.Resource{
		ID: "res-1", Type: "database", Name: "prod-db",
		Sensitivity: types.SensitivityCritical,
	}
	res2 := &types.Resource{
		ID: "res-2", Type: "server", Name: "old-host",
		Sensitivity: types.SensitivityLow,
	}
	for _, r := range []*types.Resource{res1, res2} {
		if err := store.Resources(ctx).Create(ctx, r); err != nil {
			t.Fatalf("create resource %s: %v", r.ID, err)
		}
	}
	if err := store.Resources(ctx).Delete(ctx, "res-2"); err != nil {
		t.Fatalf("delete resource: %v", err)
	}

	// Adapters: hidden TokenHash, update, and delete.
	ad1 := &types.Adapter{
		ID: "ad-1", Name: "okta", Type: "okta", TokenHash: "adapter-token-hash",
		Enabled: true, CreatedAt: fixedTime,
	}
	ad2 := &types.Adapter{
		ID: "ad-2", Name: "temp", Type: "radius", TokenHash: "temp-hash",
		Enabled: false, CreatedAt: fixedTime,
	}
	for _, a := range []*types.Adapter{ad1, ad2} {
		if err := store.Adapters(ctx).Create(ctx, a); err != nil {
			t.Fatalf("create adapter %s: %v", a.ID, err)
		}
	}
	ad1.Name = "okta-prod"
	ad1.Enabled = false
	if err := store.Adapters(ctx).Update(ctx, ad1); err != nil {
		t.Fatalf("update adapter: %v", err)
	}
	if err := store.Adapters(ctx).Delete(ctx, "ad-2"); err != nil {
		t.Fatalf("delete adapter: %v", err)
	}

	// Policies: raw JSON conditions (including nil), challenge spec, update/delete.
	conditions := json.RawMessage(`{"all":[{"type":"identity_group","value":"admins"}]}`)
	pol1 := &types.Policy{
		ID: "pol-1", Description: "Admin access", Enabled: true, Priority: 10,
		Effect:     types.DecisionChallenge,
		Conditions: conditions,
		Challenge: &types.ChallengeSpec{
			Methods: []types.MFAMethod{types.MFAMethodTOTP, types.MFAMethodWebAuthn},
		},
		CreatedAt: fixedTime,
		UpdatedAt: fixedTime,
	}
	pol2 := &types.Policy{
		ID: "pol-2", Description: "No conditions", Enabled: true, Priority: 20,
		Effect: types.DecisionAllow, Conditions: nil, Challenge: nil,
		CreatedAt: fixedTime, UpdatedAt: fixedTime,
	}
	pol3 := &types.Policy{
		ID: "pol-3", Enabled: false, Priority: 30, Effect: types.DecisionDeny,
		Conditions: json.RawMessage(`{}`), CreatedAt: fixedTime, UpdatedAt: fixedTime,
	}
	for _, p := range []*types.Policy{pol1, pol2, pol3} {
		if err := store.Policies(ctx).Create(ctx, p); err != nil {
			t.Fatalf("create policy %s: %v", p.ID, err)
		}
	}
	pol1.Priority = 5
	pol1.UpdatedAt = fixedTime.Add(2 * time.Hour)
	pol1.Challenge.Methods = []types.MFAMethod{types.MFAMethodPush}
	if err := store.Policies(ctx).Update(ctx, pol1); err != nil {
		t.Fatalf("update policy: %v", err)
	}
	if err := store.Policies(ctx).Delete(ctx, "pol-3"); err != nil {
		t.Fatalf("delete policy: %v", err)
	}

	// Challenges: hidden nonce/session, update, and nil vs set ResolvedAt.
	resolved := fixedTime.Add(15 * time.Minute)
	ch1 := &types.Challenge{
		ID: "ch-1", IdentityID: "id-1", RequestID: "req-1",
		Methods:    []types.MFAMethod{types.MFAMethodTOTP},
		Status:     types.ChallengeStatusPending,
		PushNumber: 42, Nonce: "challenge-nonce",
		WebAuthnSession: `{"ceremony":"registration","challenge":"abc"}`,
		Attempts:        1, MaxAttempts: 5,
		ExpiresAt: fixedTime.Add(10 * time.Minute), CreatedAt: fixedTime,
	}
	ch2 := &types.Challenge{
		ID: "ch-2", IdentityID: "id-2", RequestID: "req-2",
		Methods: []types.MFAMethod{types.MFAMethodPush},
		Status:  types.ChallengeStatusApproved, Attempts: 0, MaxAttempts: 3,
		ExpiresAt: fixedTime.Add(10 * time.Minute), CreatedAt: fixedTime,
		ResolvedAt: &resolved,
	}
	for _, c := range []*types.Challenge{ch1, ch2} {
		if err := store.Challenges(ctx).Create(ctx, c); err != nil {
			t.Fatalf("create challenge %s: %v", c.ID, err)
		}
	}
	ch1.Status = types.ChallengeStatusApproved
	ch1.ResolvedAt = &resolved
	ch1.Nonce = "updated-nonce"
	ch1.WebAuthnSession = ""
	if err := store.Challenges(ctx).Update(ctx, ch1); err != nil {
		t.Fatalf("update challenge: %v", err)
	}

	// Factors: hidden secret/credentials, update, list, and delete.
	f1 := &types.Factor{
		ID: "fac-1", IdentityID: "id-1", Method: types.MFAMethodWebAuthn,
		Status:      types.FactorStatusPendingActivation,
		Secret:      "factor-secret",
		Credentials: []byte(`{"credential_id":"cred-abc","sign_count":7}`),
		CreatedAt:   fixedTime,
	}
	f2 := &types.Factor{
		ID: "fac-2", IdentityID: "id-1", Method: types.MFAMethodTOTP,
		Status: types.FactorStatusActive, Secret: "old-secret",
		CreatedAt: fixedTime,
	}
	for _, f := range []*types.Factor{f1, f2} {
		if err := store.Factors(ctx).Create(ctx, f); err != nil {
			t.Fatalf("create factor %s: %v", f.ID, err)
		}
	}
	f1.Status = types.FactorStatusActive
	f1.Credentials = []byte(`{"credential_id":"cred-abc","sign_count":8}`)
	if err := store.Factors(ctx).Update(ctx, f1); err != nil {
		t.Fatalf("update factor: %v", err)
	}
	if err := store.Factors(ctx).Delete(ctx, "fac-2"); err != nil {
		t.Fatalf("delete factor: %v", err)
	}

	// Auth tokens: hidden TokenHash, expiration pointer, and revocation.
	expires := fixedTime.Add(24 * time.Hour)
	tok1 := &types.AuthToken{
		ID: "tok-1", TokenHash: "bcrypt-hash-one", Role: types.RoleAdmin,
		Name: "admin", ExpiresAt: &expires, CreatedAt: fixedTime,
	}
	tok2 := &types.AuthToken{
		ID: "tok-2", TokenHash: "bcrypt-hash-two", Role: types.RoleAdapter,
		Name: "adapter", CreatedAt: fixedTime,
	}
	for _, tok := range []*types.AuthToken{tok1, tok2} {
		if err := store.AuthTokens(ctx).Create(ctx, tok); err != nil {
			t.Fatalf("create auth token %s: %v", tok.ID, err)
		}
	}
	if err := store.AuthTokens(ctx).Revoke(ctx, "tok-2"); err != nil {
		t.Fatalf("revoke auth token: %v", err)
	}

	// Behavioural profiles: histograms, typed maps, baseline windows, upsert/delete.
	baseline := &types.ServiceAccountBaseline{
		AllowedSourceIPs:   []string{"10.0.0.1", "10.0.0.2"},
		AllowedTargetSPNs:  []string{"MSSQLSvc/db.example.com"},
		AllowedLogonTypes:  []int{3, 5},
		AllowedProtocols:   []string{"Kerberos", "NTLM"},
		AllowedTimeWindows: []types.TimeWindow{{StartMinuteOfDay: 480, EndMinuteOfDay: 1020, DaysOfWeek: []int{1, 2, 3, 4, 5}}},
	}
	profile1 := &types.BehaviouralProfile{
		AccountSID:          "S-1-5-21-1000",
		SamAccountName:      "svc-sql",
		ObservationStart:    fixedTime,
		ObservationEnd:      fixedTime.Add(72 * time.Hour),
		TotalAuthCount:      120,
		TimeOfDayHistogram:  [24]int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23},
		DayOfWeekHistogram:  [7]int{1, 2, 3, 4, 5, 6, 7},
		SourceIPs:           map[string]int{"10.0.0.1": 100, "10.0.0.2": 20},
		TargetSPNs:          map[string]int{"MSSQLSvc/db.example.com": 120},
		LogonTypes:          map[int]int{3: 100, 5: 20},
		AuthPackages:        map[string]int{"Kerberos": 110, "NTLM": 10},
		LastEventTime:       fixedTime.Add(71 * time.Hour),
		InterArrivalSum:     1.5,
		InterArrivalSumSq:   2.25,
		InterArrivalCount:   2,
		ClassificationScore: 0.75,
		Classified:          true,
		ClassifiedAt:        fixedTime.Add(72 * time.Hour),
		Baseline:            baseline,
	}
	profile2 := &types.BehaviouralProfile{
		AccountSID: "S-1-5-21-2000", SamAccountName: "svc-temp",
		ObservationStart: fixedTime, ObservationEnd: fixedTime,
	}
	if err := store.BehaviouralProfiles(ctx).Upsert(ctx, profile1); err != nil {
		t.Fatalf("upsert profile1: %v", err)
	}
	if err := store.BehaviouralProfiles(ctx).Upsert(ctx, profile2); err != nil {
		t.Fatalf("upsert profile2: %v", err)
	}
	profile1.TotalAuthCount = 121
	if err := store.BehaviouralProfiles(ctx).Upsert(ctx, profile1); err != nil {
		t.Fatalf("update profile1: %v", err)
	}
	if err := store.BehaviouralProfiles(ctx).Delete(ctx, profile2.AccountSID); err != nil {
		t.Fatalf("delete profile2: %v", err)
	}

	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Reopen the snapshot and verify every collection.
	store, err = storage.NewFileStore(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer store.Close()

	// Identities.
	gotID, err := store.Identities(ctx).Get(ctx, "id-1")
	if err != nil {
		t.Fatalf("get identity: %v", err)
	}
	if gotID.DisplayName != "Alice Updated" || gotID.Username != "alice" ||
		gotID.Type != types.IdentityTypePerson || !gotID.Privileged ||
		!reflect.DeepEqual(gotID.Groups, []string{"admins"}) ||
		!reflect.DeepEqual(gotID.Attributes, map[string]string{"team": "security"}) ||
		!gotID.CreatedAt.Equal(fixedTime) || !gotID.UpdatedAt.Equal(fixedTime.Add(time.Hour)) {
		t.Fatalf("identity did not survive round trip: %+v", gotID)
	}
	if got, err := store.Identities(ctx).GetByUsername(ctx, "alice"); err != nil || got.ID != "id-1" {
		t.Fatalf("GetByUsername = (%+v, %v)", got, err)
	}
	if _, err := store.Identities(ctx).Get(ctx, "id-2"); err == nil {
		t.Fatal("deleted identity id-2 reappeared")
	}

	// Devices.
	gotDev, err := store.Devices(ctx).Get(ctx, "dev-1")
	if err != nil {
		t.Fatalf("get device: %v", err)
	}
	if gotDev.Name != "MacBook" || !gotDev.Managed || gotDev.Compliant ||
		gotDev.SecretHash != "device-secret-hash" || !gotDev.CreatedAt.Equal(fixedTime) {
		t.Fatalf("device did not survive round trip: %+v", gotDev)
	}
	if list, err := store.Devices(ctx).ListByIdentity(ctx, "id-1"); err != nil || len(list) != 1 || list[0].ID != "dev-1" {
		t.Fatalf("ListByIdentity = (%v, %v)", list, err)
	}
	if _, err := store.Devices(ctx).Get(ctx, "dev-2"); err == nil {
		t.Fatal("deleted device dev-2 reappeared")
	}

	// Resources.
	gotRes, err := store.Resources(ctx).Get(ctx, "res-1")
	if err != nil {
		t.Fatalf("get resource: %v", err)
	}
	if gotRes.Name != "prod-db" || gotRes.Type != "database" || gotRes.Sensitivity != types.SensitivityCritical {
		t.Fatalf("resource did not survive round trip: %+v", gotRes)
	}
	if _, err := store.Resources(ctx).Get(ctx, "res-2"); err == nil {
		t.Fatal("deleted resource res-2 reappeared")
	}

	// Adapters.
	gotAd, err := store.Adapters(ctx).Get(ctx, "ad-1")
	if err != nil {
		t.Fatalf("get adapter: %v", err)
	}
	if gotAd.Name != "okta-prod" || gotAd.Enabled || gotAd.TokenHash != "adapter-token-hash" {
		t.Fatalf("adapter did not survive round trip: %+v", gotAd)
	}
	if _, err := store.Adapters(ctx).Get(ctx, "ad-2"); err == nil {
		t.Fatal("deleted adapter ad-2 reappeared")
	}

	// Policies.
	gotPol, err := store.Policies(ctx).Get(ctx, "pol-1")
	if err != nil {
		t.Fatalf("get policy: %v", err)
	}
	if gotPol.Description != "Admin access" || !gotPol.Enabled || gotPol.Priority != 5 ||
		gotPol.Effect != types.DecisionChallenge ||
		!jsonEqual(t, gotPol.Conditions, conditions) ||
		gotPol.Challenge == nil ||
		!reflect.DeepEqual(gotPol.Challenge.Methods, []types.MFAMethod{types.MFAMethodPush}) ||
		!gotPol.CreatedAt.Equal(fixedTime) || !gotPol.UpdatedAt.Equal(fixedTime.Add(2*time.Hour)) {
		t.Fatalf("policy did not survive round trip: %+v", gotPol)
	}
	gotNilPol, err := store.Policies(ctx).Get(ctx, "pol-2")
	if err != nil {
		t.Fatalf("get nil-conditions policy: %v", err)
	}
	if gotNilPol.Conditions != nil {
		t.Fatalf("nil policy conditions became %q", gotNilPol.Conditions)
	}
	if gotNilPol.Challenge != nil {
		t.Fatalf("nil policy challenge became %+v", gotNilPol.Challenge)
	}
	if _, err := store.Policies(ctx).Get(ctx, "pol-3"); err == nil {
		t.Fatal("deleted policy pol-3 reappeared")
	}

	// Challenges.
	gotCh, err := store.Challenges(ctx).Get(ctx, "ch-1")
	if err != nil {
		t.Fatalf("get challenge: %v", err)
	}
	if gotCh.IdentityID != "id-1" || gotCh.RequestID != "req-1" ||
		!reflect.DeepEqual(gotCh.Methods, []types.MFAMethod{types.MFAMethodTOTP}) ||
		gotCh.Status != types.ChallengeStatusApproved || gotCh.PushNumber != 42 ||
		gotCh.Nonce != "updated-nonce" || gotCh.WebAuthnSession != "" ||
		gotCh.Attempts != 1 || gotCh.MaxAttempts != 5 ||
		!gotCh.ExpiresAt.Equal(fixedTime.Add(10*time.Minute)) ||
		!gotCh.CreatedAt.Equal(fixedTime) ||
		gotCh.ResolvedAt == nil || !gotCh.ResolvedAt.Equal(resolved) {
		t.Fatalf("challenge did not survive round trip: %+v", gotCh)
	}
	gotCh2, err := store.Challenges(ctx).Get(ctx, "ch-2")
	if err != nil {
		t.Fatalf("get challenge 2: %v", err)
	}
	if gotCh2.ResolvedAt == nil || !gotCh2.ResolvedAt.Equal(resolved) ||
		gotCh2.Status != types.ChallengeStatusApproved || gotCh2.WebAuthnSession != "" {
		t.Fatalf("challenge 2 did not survive round trip: %+v", gotCh2)
	}

	// Factors.
	gotFac, err := store.Factors(ctx).Get(ctx, "fac-1")
	if err != nil {
		t.Fatalf("get factor: %v", err)
	}
	if gotFac.IdentityID != "id-1" || gotFac.Method != types.MFAMethodWebAuthn ||
		gotFac.Status != types.FactorStatusActive || gotFac.Secret != "factor-secret" ||
		string(gotFac.Credentials) != `{"credential_id":"cred-abc","sign_count":8}` ||
		!gotFac.CreatedAt.Equal(fixedTime) {
		t.Fatalf("factor did not survive round trip: %+v", gotFac)
	}
	if list, err := store.Factors(ctx).ListByIdentity(ctx, "id-1"); err != nil || len(list) != 1 {
		t.Fatalf("Factors.ListByIdentity = (%d, %v)", len(list), err)
	}
	if _, err := store.Factors(ctx).Get(ctx, "fac-2"); err == nil {
		t.Fatal("deleted factor fac-2 reappeared")
	}

	// Auth tokens.
	gotTok, err := store.AuthTokens(ctx).GetByHash(ctx, "bcrypt-hash-one")
	if err != nil {
		t.Fatalf("get auth token by hash: %v", err)
	}
	if gotTok.ID != "tok-1" || gotTok.Role != types.RoleAdmin || gotTok.Name != "admin" ||
		gotTok.Revoked || gotTok.ExpiresAt == nil || !gotTok.ExpiresAt.Equal(expires) ||
		!gotTok.CreatedAt.Equal(fixedTime) {
		t.Fatalf("auth token did not survive round trip: %+v", gotTok)
	}
	gotTok2, err := store.AuthTokens(ctx).GetByHash(ctx, "bcrypt-hash-two")
	if err != nil {
		t.Fatalf("get revoked auth token: %v", err)
	}
	if !gotTok2.Revoked || gotTok2.ExpiresAt != nil || gotTok2.TokenHash != "bcrypt-hash-two" {
		t.Fatalf("revoked auth token did not survive round trip: %+v", gotTok2)
	}
	if list, err := store.AuthTokens(ctx).List(ctx); err != nil || len(list) != 2 {
		t.Fatalf("AuthTokens.List = (%d, %v)", len(list), err)
	}

	// Behavioural profiles.
	gotProfile, err := store.BehaviouralProfiles(ctx).Get(ctx, profile1.AccountSID)
	if err != nil {
		t.Fatalf("get behavioural profile: %v", err)
	}
	if gotProfile.SamAccountName != "svc-sql" || gotProfile.TotalAuthCount != 121 ||
		gotProfile.TimeOfDayHistogram != profile1.TimeOfDayHistogram ||
		gotProfile.DayOfWeekHistogram != profile1.DayOfWeekHistogram ||
		!reflect.DeepEqual(gotProfile.SourceIPs, profile1.SourceIPs) ||
		!reflect.DeepEqual(gotProfile.TargetSPNs, profile1.TargetSPNs) ||
		!reflect.DeepEqual(gotProfile.LogonTypes, profile1.LogonTypes) ||
		!reflect.DeepEqual(gotProfile.AuthPackages, profile1.AuthPackages) ||
		!gotProfile.ObservationStart.Equal(fixedTime) ||
		!gotProfile.ObservationEnd.Equal(fixedTime.Add(72*time.Hour)) ||
		!gotProfile.LastEventTime.Equal(fixedTime.Add(71*time.Hour)) ||
		gotProfile.InterArrivalSum != 1.5 || gotProfile.InterArrivalSumSq != 2.25 ||
		gotProfile.InterArrivalCount != 2 || gotProfile.ClassificationScore != 0.75 ||
		!gotProfile.Classified || !gotProfile.ClassifiedAt.Equal(fixedTime.Add(72*time.Hour)) ||
		gotProfile.Baseline == nil ||
		!reflect.DeepEqual(gotProfile.Baseline, baseline) {
		t.Fatalf("behavioural profile did not survive round trip: %+v", gotProfile)
	}
	if _, err := store.BehaviouralProfiles(ctx).Get(ctx, profile2.AccountSID); err == nil {
		t.Fatal("deleted behavioural profile reappeared")
	}
	if list, err := store.BehaviouralProfiles(ctx).List(ctx); err != nil || len(list) != 1 {
		t.Fatalf("BehaviouralProfiles.List = (%d, %v)", len(list), err)
	}
}

func TestFileStoreAuditChainPersists(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "audit.json")
	store, err := storage.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	auditSvc := audit.New(store)

	if err := auditSvc.Emit(ctx,
		"access.evaluate",
		types.AuditActor{Type: types.ActorUser, ID: "id-1"},
		types.AuditTarget{Type: types.TargetResource, ID: "res-1"},
		types.DecisionAllow, 10, []string{"policy-allow"},
		map[string]interface{}{"count": 3, "nested": map[string]interface{}{"key": "value"}},
	); err != nil {
		t.Fatalf("emit event 1: %v", err)
	}
	if err := auditSvc.Emit(ctx,
		"access.evaluate",
		types.AuditActor{Type: types.ActorUser, ID: "id-2"},
		types.AuditTarget{Type: types.TargetResource, ID: "res-2"},
		types.DecisionDeny, 85, []string{"policy-deny"},
		nil,
	); err != nil {
		t.Fatalf("emit event 2: %v", err)
	}
	ok, n, err := auditSvc.Verify(ctx)
	if err != nil || !ok || n != 2 {
		t.Fatalf("Verify before close = (%v, %d, %v), want (true, 2, nil)", ok, n, err)
	}
	before, err := auditSvc.List(ctx, storage.AuditFilter{})
	if err != nil || len(before) != 2 {
		t.Fatalf("List before close = (%d, %v)", len(before), err)
	}
	lastHash := before[1].Hash
	if got, err := store.AuditEvents(ctx).GetLastHash(ctx); err != nil || got != lastHash {
		t.Fatalf("GetLastHash = (%q, %v), want %q", got, err, lastHash)
	}
	if before[1].PreviousHash != before[0].Hash {
		t.Fatalf("event 2 PreviousHash = %q, want %q", before[1].PreviousHash, before[0].Hash)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = storage.NewFileStore(path)
	if err != nil {
		t.Fatalf("reopen audit store: %v", err)
	}
	defer store.Close()
	auditSvc = audit.New(store)

	ok, n, err = auditSvc.Verify(ctx)
	if err != nil || !ok || n != 2 {
		t.Fatalf("Verify after reopen = (%v, %d, %v), want (true, 2, nil)", ok, n, err)
	}
	if got, err := store.AuditEvents(ctx).GetLastHash(ctx); err != nil || got != lastHash {
		t.Fatalf("GetLastHash after reopen = (%q, %v), want %q", got, err, lastHash)
	}
	after, err := auditSvc.List(ctx, storage.AuditFilter{})
	if err != nil || len(after) != 2 {
		t.Fatalf("List after reopen = (%d, %v)", len(after), err)
	}
	if after[0].ID != before[0].ID || after[1].ID != before[1].ID ||
		after[0].Hash != before[0].Hash || after[1].Hash != before[1].Hash ||
		after[0].Type != "access.evaluate" || after[0].Actor.ID != "id-1" ||
		after[0].Target.ID != "res-1" || after[0].Decision != types.DecisionAllow ||
		after[0].RiskScore != 10 ||
		!reflect.DeepEqual(after[0].Reasons, []string{"policy-allow"}) ||
		after[1].Decision != types.DecisionDeny || after[1].RiskScore != 85 ||
		!reflect.DeepEqual(after[1].Reasons, []string{"policy-deny"}) ||
		!after[0].Timestamp.Equal(before[0].Timestamp) ||
		!after[1].Timestamp.Equal(before[1].Timestamp) {
		t.Fatalf("audit events changed across reopen:\nbefore=%+v\nafter=%+v", before, after)
	}
	if after[0].Metadata == nil || fmt.Sprint(after[0].Metadata["count"]) != "3" {
		t.Fatalf("metadata count lost across reopen: %#v", after[0].Metadata)
	}
	nested, ok := after[0].Metadata["nested"].(map[string]interface{})
	if !ok || nested["key"] != "value" {
		t.Fatalf("nested metadata lost across reopen: %#v", after[0].Metadata)
	}

	// Filters operate on the restored data.
	filtered, err := auditSvc.List(ctx, storage.AuditFilter{RiskScoreMin: 50})
	if err != nil || len(filtered) != 1 || filtered[0].ID != before[1].ID {
		t.Fatalf("risk filter = (%v, %v)", filtered, err)
	}

	// Emitting after a restart continues the existing chain.
	if err := auditSvc.Emit(ctx,
		"policy.update",
		types.AuditActor{Type: types.ActorAdmin, ID: "admin"},
		types.AuditTarget{Type: types.TargetPolicy, ID: "pol-1"},
		types.DecisionAllow, 0, nil, nil,
	); err != nil {
		t.Fatalf("emit event 3: %v", err)
	}
	ok, n, err = auditSvc.Verify(ctx)
	if err != nil || !ok || n != 3 {
		t.Fatalf("Verify after emit = (%v, %d, %v), want (true, 3, nil)", ok, n, err)
	}
	events, err := auditSvc.List(ctx, storage.AuditFilter{})
	if err != nil || len(events) != 3 {
		t.Fatalf("List after emit = (%d, %v)", len(events), err)
	}
	if events[2].PreviousHash != lastHash {
		t.Fatalf("event 3 PreviousHash = %q, want %q", events[2].PreviousHash, lastHash)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = storage.NewFileStore(path)
	if err != nil {
		t.Fatalf("reopen after third event: %v", err)
	}
	defer store.Close()
	ok, n, err = store.AuditEvents(ctx).Verify(ctx)
	if err != nil || !ok || n != 3 {
		t.Fatalf("Verify after second reopen = (%v, %d, %v), want (true, 3, nil)", ok, n, err)
	}
	if got, err := store.AuditEvents(ctx).GetLastHash(ctx); err != nil || got != events[2].Hash {
		t.Fatalf("last hash after second reopen = (%q, %v), want %q", got, err, events[2].Hash)
	}
}

func TestFileStoreAuthPersists(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "auth.json")
	store, err := storage.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	authSvc := auth.New(store)

	const adminToken = "admin-plaintext-token"
	adminRec, err := authSvc.RegisterToken(ctx, adminToken, "admin", types.RoleAdmin)
	if err != nil {
		t.Fatalf("RegisterToken: %v", err)
	}
	adapterToken, adapterRec, err := authSvc.CreateToken(ctx, "adapter", types.RoleAdapter)
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	if err := authSvc.Revoke(ctx, adapterRec.ID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	expiredHash, err := auth.HashToken("expired-plaintext-token")
	if err != nil {
		t.Fatalf("HashToken: %v", err)
	}
	past := fixedTime.Add(-time.Hour)
	expiredRec := &types.AuthToken{
		ID: "tok-expired", TokenHash: expiredHash, Role: types.RoleAdmin,
		Name: "expired", ExpiresAt: &past, CreatedAt: fixedTime,
	}
	if err := store.AuthTokens(ctx).Create(ctx, expiredRec); err != nil {
		t.Fatalf("create expired token: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = storage.NewFileStore(path)
	if err != nil {
		t.Fatalf("reopen auth store: %v", err)
	}
	defer store.Close()
	authSvc = auth.New(store)

	got, err := authSvc.Validate(ctx, adminToken)
	if err != nil {
		t.Fatalf("Validate admin token after reopen: %v", err)
	}
	if got.ID != adminRec.ID || got.Role != types.RoleAdmin || got.Name != "admin" {
		t.Fatalf("validated admin token = %+v", got)
	}
	if _, err := authSvc.Validate(ctx, "wrong-token"); err == nil || !strings.Contains(err.Error(), "invalid token") {
		t.Fatalf("Validate wrong token error = %v", err)
	}
	if _, err := authSvc.Validate(ctx, adapterToken); err == nil {
		t.Fatal("revoked adapter token validated after reopen")
	}
	if _, err := authSvc.Validate(ctx, "expired-plaintext-token"); err == nil {
		t.Fatal("expired token validated after reopen")
	}
	byHash, err := store.AuthTokens(ctx).GetByHash(ctx, adminRec.TokenHash)
	if err != nil {
		t.Fatalf("GetByHash after reopen: %v", err)
	}
	if byHash.ID != adminRec.ID || byHash.TokenHash != adminRec.TokenHash || byHash.Revoked {
		t.Fatalf("GetByHash after reopen = %+v", byHash)
	}
	revoked, err := store.AuthTokens(ctx).GetByHash(ctx, adapterRec.TokenHash)
	if err != nil || !revoked.Revoked {
		t.Fatalf("revoked by hash = (%+v, %v)", revoked, err)
	}
	expired, err := store.AuthTokens(ctx).GetByHash(ctx, expiredHash)
	if err != nil || expired.ExpiresAt == nil || !expired.ExpiresAt.Equal(past) {
		t.Fatalf("expired by hash = (%+v, %v)", expired, err)
	}
}

func TestFileStoreRejectsCorruptSnapshot(t *testing.T) {
	ctx := context.Background()
	basePath := filepath.Join(t.TempDir(), "base.json")
	store, err := storage.NewFileStore(basePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Identities(ctx).Create(ctx, &types.Identity{
		ID: "id-1", Username: "alice", Type: types.IdentityTypePerson,
		CreatedAt: fixedTime, UpdatedAt: fixedTime,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.BehaviouralProfiles(ctx).Upsert(ctx, &types.BehaviouralProfile{
		AccountSID: "S-1-5-21-1", SamAccountName: "svc",
	}); err != nil {
		t.Fatal(err)
	}
	if err := audit.New(store).Emit(ctx,
		"access.evaluate",
		types.AuditActor{Type: types.ActorUser, ID: "id-1"},
		types.AuditTarget{Type: types.TargetResource, ID: "res-1"},
		types.DecisionAllow, 5, []string{"ok"}, nil,
	); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	base, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatal(err)
	}

	mutate := func(fn func(map[string]interface{})) []byte {
		var raw map[string]interface{}
		if err := json.Unmarshal(base, &raw); err != nil {
			t.Fatal(err)
		}
		fn(raw)
		out, err := json.Marshal(raw)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	cases := []struct {
		name string
		data []byte
	}{
		{name: "empty", data: []byte{}},
		{name: "whitespace", data: []byte(" \n\t ")},
		{name: "invalid-json", data: []byte("{not json")},
		{name: "trailing-json", data: append(append([]byte{}, base...), []byte("\n{}")...)},
		{name: "wrong-version", data: mutate(func(raw map[string]interface{}) {
			raw["version"] = 2
		})},
		{name: "missing-version", data: mutate(func(raw map[string]interface{}) {
			delete(raw, "version")
		})},
		{name: "duplicate-identity", data: mutate(func(raw map[string]interface{}) {
			ids := raw["identities"].([]interface{})
			raw["identities"] = append(ids, ids[0])
		})},
		{name: "null-identity", data: mutate(func(raw map[string]interface{}) {
			raw["identities"] = []interface{}{nil}
		})},
		{name: "duplicate-profile", data: mutate(func(raw map[string]interface{}) {
			profiles := raw["behavioural_profiles"].([]interface{})
			raw["behavioural_profiles"] = append(profiles, profiles[0])
		})},
		{name: "null-device-record", data: mutate(func(raw map[string]interface{}) {
			raw["devices"] = []interface{}{nil}
		})},
		{name: "tampered-audit-hash", data: mutate(func(raw map[string]interface{}) {
			events := raw["audit_events"].([]interface{})
			events[0].(map[string]interface{})["hash"] = "0000"
		})},
		{name: "tampered-audit-previous-hash", data: mutate(func(raw map[string]interface{}) {
			events := raw["audit_events"].([]interface{})
			events[0].(map[string]interface{})["previous_hash"] = "0000"
		})},
		{name: "tampered-audit-last-hash", data: mutate(func(raw map[string]interface{}) {
			raw["audit_last_hash"] = "0000"
		})},
		{name: "tampered-audit-event-body", data: mutate(func(raw map[string]interface{}) {
			events := raw["audit_events"].([]interface{})
			events[0].(map[string]interface{})["decision"] = "deny"
		})},
		{name: "missing-audit-events-with-last-hash", data: mutate(func(raw map[string]interface{}) {
			raw["audit_events"] = []interface{}{}
		})},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "corrupt.json")
			if err := os.WriteFile(path, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			if store, err := storage.NewFileStore(path); err == nil {
				_ = store.Close()
				t.Fatalf("NewFileStore accepted corrupt snapshot (%s)", tc.name)
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(after, tc.data) {
				t.Fatalf("corrupt snapshot was modified on failed open")
			}
			assertPerm(t, path, 0o600)
			entries, err := os.ReadDir(filepath.Dir(path))
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 || entries[0].Name() != "corrupt.json" {
				t.Fatalf("failed open left unexpected files: %v", entries)
			}
		})
	}
}

func TestFileStoreFailedMutationRollsBack(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "readonly")
	path := filepath.Join(dir, "state.json")
	store, err := storage.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	if err := store.Identities(ctx).Create(ctx, &types.Identity{
		ID: "id-1", Username: "alice", Type: types.IdentityTypePerson,
		CreatedAt: fixedTime, UpdatedAt: fixedTime,
	}); err != nil {
		t.Fatal(err)
	}
	if err := audit.New(store).Emit(ctx,
		"access.evaluate",
		types.AuditActor{Type: types.ActorUser, ID: "id-1"},
		types.AuditTarget{Type: types.TargetResource, ID: "res-1"},
		types.DecisionAllow, 1, []string{"ok"}, nil,
	); err != nil {
		t.Fatal(err)
	}

	// Functional failure: updating a missing identity must not touch disk.
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Identities(ctx).Update(ctx, &types.Identity{
		ID: "missing", Username: "ghost", Type: types.IdentityTypePerson,
	}); err == nil {
		t.Fatal("Update missing identity succeeded")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("failed functional mutation changed snapshot on disk")
	}

	// Persistence failure: make the snapshot directory unwritable.
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}

	createErr := store.Identities(ctx).Create(ctx, &types.Identity{
		ID: "id-2", Username: "bob", Type: types.IdentityTypePerson,
		CreatedAt: fixedTime, UpdatedAt: fixedTime,
	})
	appendErr := store.AuditEvents(ctx).Append(ctx, &types.AuditEvent{
		ID: "evt-failed", Timestamp: fixedTime, Type: "access.evaluate",
		Actor:  types.AuditActor{Type: types.ActorUser, ID: "id-1"},
		Target: types.AuditTarget{Type: types.TargetResource, ID: "res-1"},
	})
	inMemoryErr := store.Adapters(ctx).Delete(ctx, "missing")
	if createErr == nil || appendErr == nil {
		_ = os.Chmod(dir, 0o700)
		t.Skipf("directory permissions not enforced (createErr=%v appendErr=%v)", createErr, appendErr)
	}
	if inMemoryErr != nil {
		// Delete of a missing key is a no-op success in MemoryStore, which
		// would still need a snapshot write; accept either a write error or nil.
		t.Logf("adapter delete under read-only dir: %v", inMemoryErr)
	}

	after, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("failed persistence changed snapshot on disk")
	}
	if _, err := store.Identities(ctx).Get(ctx, "id-2"); err == nil {
		t.Fatal("failed create leaked into in-memory state")
	}
	got, err := store.Identities(ctx).Get(ctx, "id-1")
	if err != nil || got.Username != "alice" {
		t.Fatalf("existing identity lost after failed mutation: (%+v, %v)", got, err)
	}
	if ok, n, err := store.AuditEvents(ctx).Verify(ctx); err != nil || !ok || n != 1 {
		t.Fatalf("audit state corrupted after failed append: (%v, %d, %v)", ok, n, err)
	}
	events, err := store.AuditEvents(ctx).List(ctx, storage.AuditFilter{})
	if err != nil || len(events) != 1 {
		t.Fatalf("audit events after failed append = (%d, %v)", len(events), err)
	}

	// Restoring permissions makes writes succeed again.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := store.Identities(ctx).Create(ctx, &types.Identity{
		ID: "id-3", Username: "carol", Type: types.IdentityTypePerson,
		CreatedAt: fixedTime, UpdatedAt: fixedTime,
	}); err != nil {
		t.Fatalf("create after restoring permissions: %v", err)
	}
}

func TestFileStoreConcurrentMutations(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "concurrent.json")
	store, err := storage.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	const workers = 8
	var wg sync.WaitGroup
	errCh := make(chan error, workers*3)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := fmt.Sprintf("id-%02d", i)
			devID := fmt.Sprintf("dev-%02d", i)
			if err := store.Identities(ctx).Create(ctx, &types.Identity{
				ID: id, Username: id, Type: types.IdentityTypePerson,
				CreatedAt: fixedTime, UpdatedAt: fixedTime,
			}); err != nil {
				errCh <- fmt.Errorf("create identity %s: %w", id, err)
				return
			}
			if err := store.Devices(ctx).Create(ctx, &types.Device{
				ID: devID, IdentityID: id, Name: "device",
				SecretHash: "hash-" + id, CreatedAt: fixedTime,
			}); err != nil {
				errCh <- fmt.Errorf("create device %s: %w", devID, err)
				return
			}
			if err := store.AuditEvents(ctx).Append(ctx, &types.AuditEvent{
				ID: fmt.Sprintf("evt-%02d", i), Timestamp: fixedTime.Add(time.Duration(i) * time.Second),
				Type:     "access.evaluate",
				Actor:    types.AuditActor{Type: types.ActorUser, ID: id},
				Target:   types.AuditTarget{Type: types.TargetResource, ID: devID},
				Decision: types.DecisionAllow, RiskScore: i,
			}); err != nil {
				errCh <- fmt.Errorf("append audit %d: %w", i, err)
				return
			}
			// Concurrent reads must be safe alongside writes.
			if _, err := store.Identities(ctx).List(ctx); err != nil {
				errCh <- fmt.Errorf("list identities %d: %w", i, err)
			}
			if _, _, err := store.AuditEvents(ctx).Verify(ctx); err != nil {
				errCh <- fmt.Errorf("verify audit %d: %w", i, err)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = storage.NewFileStore(path)
	if err != nil {
		t.Fatalf("reopen concurrent snapshot: %v", err)
	}
	defer store.Close()
	identities, err := store.Identities(ctx).List(ctx)
	if err != nil || len(identities) != workers {
		t.Fatalf("identities after reopen = (%d, %v), want %d", len(identities), err, workers)
	}
	devices, err := store.Devices(ctx).List(ctx)
	if err != nil || len(devices) != workers {
		t.Fatalf("devices after reopen = (%d, %v), want %d", len(devices), err, workers)
	}
	events, err := store.AuditEvents(ctx).List(ctx, storage.AuditFilter{})
	if err != nil || len(events) != workers {
		t.Fatalf("audit events after reopen = (%d, %v), want %d", len(events), err, workers)
	}
	ok, n, err := store.AuditEvents(ctx).Verify(ctx)
	if err != nil || !ok || n != workers {
		t.Fatalf("Verify after reopen = (%v, %d, %v), want (true, %d, nil)", ok, n, err, workers)
	}
	for i, e := range events {
		if i == 0 {
			if e.PreviousHash != "" {
				t.Fatalf("first event PreviousHash = %q, want empty", e.PreviousHash)
			}
			continue
		}
		if e.PreviousHash != events[i-1].Hash {
			t.Fatalf("event %d PreviousHash = %q, want %q", i, e.PreviousHash, events[i-1].Hash)
		}
	}
	// All records in memory must be independent copies, not aliases of the
	// temporary values used by a mutation.
	for _, id := range identities {
		got, err := store.Identities(ctx).Get(ctx, id.ID)
		if err != nil || got.Username != id.ID {
			t.Fatalf("reloaded identity %q = (%+v, %v)", id.ID, got, err)
		}
	}
	for _, d := range devices {
		if d.SecretHash != "hash-"+d.IdentityID {
			t.Fatalf("device %s lost SecretHash: %+v", d.ID, d)
		}
	}
}
