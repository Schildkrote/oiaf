// Copyright 2026 OIAF Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package storage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Schildkrote/oiaf/core/internal/types"
)

// FileStore is an interim durable store that keeps the full state in memory
// and persists an atomic JSON snapshot of it after every mutation.
//
// It is intended for single-node deployments. A snapshot is written to a
// temporary file in the same directory, fsynced, and atomically renamed over
// the target path, so a crash never leaves a partially written snapshot.
// Writes are serialized; readers continue to observe the previous snapshot
// until a mutation has been durably persisted.
type FileStore struct {
	path  string
	mu    sync.Mutex
	state atomic.Pointer[MemoryStore]
}

var _ Store = (*FileStore)(nil)

const fileSnapshotVersion = 1

// NewFileStore opens the snapshot at path, or creates a new empty snapshot if
// the file does not exist. Invalid or corrupted snapshots are rejected and are
// never overwritten.
func NewFileStore(path string) (*FileStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("storage: file path is required")
	}
	clean := filepath.Clean(path)

	info, err := os.Stat(clean)
	switch {
	case err == nil:
		if info.IsDir() {
			return nil, fmt.Errorf("storage: path %q is a directory", clean)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("storage: path %q is not a regular file", clean)
		}
		data, err := os.ReadFile(clean)
		if err != nil {
			return nil, fmt.Errorf("storage: read snapshot %q: %w", clean, err)
		}
		mem, err := decodeSnapshot(data)
		if err != nil {
			return nil, fmt.Errorf("storage: load snapshot %q: %w", clean, err)
		}
		if info.Mode().Perm() != 0o600 {
			if err := os.Chmod(clean, 0o600); err != nil {
				return nil, fmt.Errorf("storage: secure snapshot %q: %w", clean, err)
			}
		}
		f := &FileStore{path: clean}
		f.state.Store(mem)
		return f, nil

	case os.IsNotExist(err):
		f := &FileStore{path: clean}
		f.state.Store(NewMemoryStore())
		if err := f.persist(f.state.Load()); err != nil {
			return nil, err
		}
		return f, nil

	default:
		return nil, fmt.Errorf("storage: stat snapshot %q: %w", clean, err)
	}
}

// OpenFileStore is an alias for NewFileStore.
func OpenFileStore(path string) (*FileStore, error) {
	return NewFileStore(path)
}

func (f *FileStore) current() *MemoryStore {
	return f.state.Load()
}

// mutate applies fn to a private copy of the store, persists the result, and
// only then publishes the new in-memory state. If either fn or persistence
// fails, existing state and the on-disk snapshot remain unchanged.
func (f *FileStore) mutate(fn func(*MemoryStore) error) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	next := cloneMemoryStore(f.state.Load())
	if err := fn(next); err != nil {
		return err
	}
	if err := f.persist(next); err != nil {
		return err
	}
	f.state.Store(next)
	return nil
}

func (f *FileStore) persist(mem *MemoryStore) error {
	data, err := encodeSnapshot(mem)
	if err != nil {
		return fmt.Errorf("storage: encode snapshot: %w", err)
	}
	if err := writeFileAtomic(f.path, data); err != nil {
		return fmt.Errorf("storage: persist snapshot %q: %w", f.path, err)
	}
	return nil
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create directory: %w", err)
	}

	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false

	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil && !isUnsupportedSyncError(syncErr) {
		return syncErr
	}
	return closeErr
}

func isUnsupportedSyncError(err error) bool {
	return errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.ENOSYS)
}

type fileSnapshot struct {
	Version             int                         `json:"version"`
	Identities          []*types.Identity           `json:"identities"`
	Devices             []fileDeviceRecord          `json:"devices"`
	Resources           []*types.Resource           `json:"resources"`
	Adapters            []fileAdapterRecord         `json:"adapters"`
	Policies            []*types.Policy             `json:"policies"`
	Challenges          []fileChallengeRecord       `json:"challenges"`
	Factors             []fileFactorRecord          `json:"factors"`
	AuthTokens          []fileAuthTokenRecord       `json:"auth_tokens"`
	AuditEvents         []*types.AuditEvent         `json:"audit_events"`
	BehaviouralProfiles []*types.BehaviouralProfile `json:"behavioural_profiles"`
	AuditLastHash       string                      `json:"audit_last_hash"`
}

type fileDeviceRecord struct {
	Device     *types.Device `json:"device"`
	SecretHash string        `json:"secret_hash,omitempty"`
}

type fileAdapterRecord struct {
	Adapter   *types.Adapter `json:"adapter"`
	TokenHash string         `json:"token_hash,omitempty"`
}

type fileChallengeRecord struct {
	Challenge       *types.Challenge `json:"challenge"`
	Nonce           string           `json:"nonce,omitempty"`
	WebAuthnSession string           `json:"webauthn_session,omitempty"`
}

type fileFactorRecord struct {
	Factor      *types.Factor `json:"factor"`
	Secret      string        `json:"secret,omitempty"`
	Credentials []byte        `json:"credentials,omitempty"`
}

type fileAuthTokenRecord struct {
	AuthToken *types.AuthToken `json:"auth_token"`
	TokenHash string           `json:"token_hash,omitempty"`
}

func encodeSnapshot(mem *MemoryStore) ([]byte, error) {
	mem.mu.RLock()
	defer mem.mu.RUnlock()

	snap := fileSnapshot{
		Version:             fileSnapshotVersion,
		Identities:          make([]*types.Identity, 0, len(mem.identities)),
		Devices:             make([]fileDeviceRecord, 0, len(mem.devices)),
		Resources:           make([]*types.Resource, 0, len(mem.resources)),
		Adapters:            make([]fileAdapterRecord, 0, len(mem.adapters)),
		Policies:            make([]*types.Policy, 0, len(mem.policies)),
		Challenges:          make([]fileChallengeRecord, 0, len(mem.challenges)),
		Factors:             make([]fileFactorRecord, 0, len(mem.factors)),
		AuthTokens:          make([]fileAuthTokenRecord, 0, len(mem.authTokens)),
		AuditEvents:         make([]*types.AuditEvent, len(mem.auditEvents)),
		BehaviouralProfiles: make([]*types.BehaviouralProfile, 0, len(mem.behaviouralProfiles)),
		AuditLastHash:       mem.auditLastHash,
	}
	copy(snap.AuditEvents, mem.auditEvents)

	for _, id := range sortedKeys(mem.identities) {
		snap.Identities = append(snap.Identities, mem.identities[id])
	}
	for _, id := range sortedKeys(mem.devices) {
		v := mem.devices[id]
		snap.Devices = append(snap.Devices, fileDeviceRecord{Device: v, SecretHash: v.SecretHash})
	}
	for _, id := range sortedKeys(mem.resources) {
		snap.Resources = append(snap.Resources, mem.resources[id])
	}
	for _, id := range sortedKeys(mem.adapters) {
		v := mem.adapters[id]
		snap.Adapters = append(snap.Adapters, fileAdapterRecord{Adapter: v, TokenHash: v.TokenHash})
	}
	for _, id := range sortedKeys(mem.policies) {
		snap.Policies = append(snap.Policies, mem.policies[id])
	}
	for _, id := range sortedKeys(mem.challenges) {
		v := mem.challenges[id]
		snap.Challenges = append(snap.Challenges, fileChallengeRecord{
			Challenge:       v,
			Nonce:           v.Nonce,
			WebAuthnSession: v.WebAuthnSession,
		})
	}
	for _, id := range sortedKeys(mem.factors) {
		v := mem.factors[id]
		snap.Factors = append(snap.Factors, fileFactorRecord{
			Factor:      v,
			Secret:      v.Secret,
			Credentials: v.Credentials,
		})
	}
	for _, id := range sortedKeys(mem.authTokens) {
		v := mem.authTokens[id]
		snap.AuthTokens = append(snap.AuthTokens, fileAuthTokenRecord{AuthToken: v, TokenHash: v.TokenHash})
	}
	for _, sid := range sortedKeys(mem.behaviouralProfiles) {
		snap.BehaviouralProfiles = append(snap.BehaviouralProfiles, mem.behaviouralProfiles[sid])
	}

	return json.MarshalIndent(snap, "", "  ")
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func decodeSnapshot(data []byte) (*MemoryStore, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("snapshot is empty")
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var snap fileSnapshot
	if err := dec.Decode(&snap); err != nil {
		return nil, fmt.Errorf("decode JSON: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("unexpected trailing JSON value")
		}
		return nil, fmt.Errorf("trailing data: %w", err)
	}
	if snap.Version != fileSnapshotVersion {
		return nil, fmt.Errorf("unsupported snapshot version %d", snap.Version)
	}

	mem := NewMemoryStore()

	identityIDs := make(map[string]struct{}, len(snap.Identities))
	for _, v := range snap.Identities {
		if v == nil {
			return nil, fmt.Errorf("identities: null entry")
		}
		if _, dup := identityIDs[v.ID]; dup {
			return nil, fmt.Errorf("identities: duplicate id %q", v.ID)
		}
		identityIDs[v.ID] = struct{}{}
		mem.identities[v.ID] = v
	}

	deviceIDs := make(map[string]struct{}, len(snap.Devices))
	for _, r := range snap.Devices {
		if r.Device == nil {
			return nil, fmt.Errorf("devices: null entry")
		}
		if _, dup := deviceIDs[r.Device.ID]; dup {
			return nil, fmt.Errorf("devices: duplicate id %q", r.Device.ID)
		}
		deviceIDs[r.Device.ID] = struct{}{}
		r.Device.SecretHash = r.SecretHash
		mem.devices[r.Device.ID] = r.Device
	}

	resourceIDs := make(map[string]struct{}, len(snap.Resources))
	for _, v := range snap.Resources {
		if v == nil {
			return nil, fmt.Errorf("resources: null entry")
		}
		if _, dup := resourceIDs[v.ID]; dup {
			return nil, fmt.Errorf("resources: duplicate id %q", v.ID)
		}
		resourceIDs[v.ID] = struct{}{}
		mem.resources[v.ID] = v
	}

	adapterIDs := make(map[string]struct{}, len(snap.Adapters))
	for _, r := range snap.Adapters {
		if r.Adapter == nil {
			return nil, fmt.Errorf("adapters: null entry")
		}
		if _, dup := adapterIDs[r.Adapter.ID]; dup {
			return nil, fmt.Errorf("adapters: duplicate id %q", r.Adapter.ID)
		}
		adapterIDs[r.Adapter.ID] = struct{}{}
		r.Adapter.TokenHash = r.TokenHash
		mem.adapters[r.Adapter.ID] = r.Adapter
	}

	policyIDs := make(map[string]struct{}, len(snap.Policies))
	for _, v := range snap.Policies {
		if v == nil {
			return nil, fmt.Errorf("policies: null entry")
		}
		if _, dup := policyIDs[v.ID]; dup {
			return nil, fmt.Errorf("policies: duplicate id %q", v.ID)
		}
		policyIDs[v.ID] = struct{}{}
		// json.RawMessage decodes JSON null into the literal bytes "null";
		// restore a nil Conditions slice so a nil value round-trips as nil.
		if bytes.Equal(v.Conditions, []byte("null")) {
			v.Conditions = nil
		}
		mem.policies[v.ID] = v
	}

	challengeIDs := make(map[string]struct{}, len(snap.Challenges))
	for _, r := range snap.Challenges {
		if r.Challenge == nil {
			return nil, fmt.Errorf("challenges: null entry")
		}
		if _, dup := challengeIDs[r.Challenge.ID]; dup {
			return nil, fmt.Errorf("challenges: duplicate id %q", r.Challenge.ID)
		}
		challengeIDs[r.Challenge.ID] = struct{}{}
		r.Challenge.Nonce = r.Nonce
		r.Challenge.WebAuthnSession = r.WebAuthnSession
		mem.challenges[r.Challenge.ID] = r.Challenge
	}

	factorIDs := make(map[string]struct{}, len(snap.Factors))
	for _, r := range snap.Factors {
		if r.Factor == nil {
			return nil, fmt.Errorf("factors: null entry")
		}
		if _, dup := factorIDs[r.Factor.ID]; dup {
			return nil, fmt.Errorf("factors: duplicate id %q", r.Factor.ID)
		}
		factorIDs[r.Factor.ID] = struct{}{}
		r.Factor.Secret = r.Secret
		r.Factor.Credentials = r.Credentials
		mem.factors[r.Factor.ID] = r.Factor
	}

	tokenIDs := make(map[string]struct{}, len(snap.AuthTokens))
	for _, r := range snap.AuthTokens {
		if r.AuthToken == nil {
			return nil, fmt.Errorf("auth tokens: null entry")
		}
		if _, dup := tokenIDs[r.AuthToken.ID]; dup {
			return nil, fmt.Errorf("auth tokens: duplicate id %q", r.AuthToken.ID)
		}
		tokenIDs[r.AuthToken.ID] = struct{}{}
		r.AuthToken.TokenHash = r.TokenHash
		mem.authTokens[r.AuthToken.ID] = r.AuthToken
	}

	auditIDs := make(map[string]struct{}, len(snap.AuditEvents))
	prevHash := ""
	for i, e := range snap.AuditEvents {
		if e == nil {
			return nil, fmt.Errorf("audit events: null entry at index %d", i)
		}
		if _, dup := auditIDs[e.ID]; dup {
			return nil, fmt.Errorf("audit events: duplicate id %q", e.ID)
		}
		auditIDs[e.ID] = struct{}{}
		if e.PreviousHash != prevHash {
			return nil, fmt.Errorf("audit chain broken at index %d: previous hash mismatch", i)
		}
		expected := computeAuditHash(prevHash, e)
		if e.Hash != expected {
			return nil, fmt.Errorf("audit chain broken at index %d: hash mismatch", i)
		}
		prevHash = e.Hash
	}
	if snap.AuditLastHash != prevHash {
		return nil, fmt.Errorf("audit chain broken: last hash mismatch")
	}
	mem.auditEvents = snap.AuditEvents
	mem.auditLastHash = snap.AuditLastHash

	profileSIDs := make(map[string]struct{}, len(snap.BehaviouralProfiles))
	for _, v := range snap.BehaviouralProfiles {
		if v == nil {
			return nil, fmt.Errorf("behavioural profiles: null entry")
		}
		if _, dup := profileSIDs[v.AccountSID]; dup {
			return nil, fmt.Errorf("behavioural profiles: duplicate account sid %q", v.AccountSID)
		}
		profileSIDs[v.AccountSID] = struct{}{}
		mem.behaviouralProfiles[v.AccountSID] = v
	}

	return mem, nil
}

func cloneMemoryStore(src *MemoryStore) *MemoryStore {
	src.mu.RLock()
	defer src.mu.RUnlock()

	dst := NewMemoryStore()
	dst.auditLastHash = src.auditLastHash
	for k, v := range src.identities {
		dst.identities[k] = cloneIdentity(v)
	}
	for k, v := range src.devices {
		dst.devices[k] = cloneDevice(v)
	}
	for k, v := range src.resources {
		dst.resources[k] = cloneResource(v)
	}
	for k, v := range src.adapters {
		dst.adapters[k] = cloneAdapter(v)
	}
	for k, v := range src.policies {
		dst.policies[k] = clonePolicy(v)
	}
	for k, v := range src.challenges {
		dst.challenges[k] = cloneChallenge(v)
	}
	for k, v := range src.factors {
		dst.factors[k] = cloneFactor(v)
	}
	for k, v := range src.authTokens {
		dst.authTokens[k] = cloneAuthToken(v)
	}
	for k, v := range src.behaviouralProfiles {
		dst.behaviouralProfiles[k] = cloneBehaviouralProfile(v)
	}
	if src.auditEvents != nil {
		dst.auditEvents = make([]*types.AuditEvent, len(src.auditEvents))
		for i, e := range src.auditEvents {
			dst.auditEvents[i] = cloneAuditEvent(e)
		}
	}
	return dst
}

func cloneSlice[T any](s []T) []T {
	if s == nil {
		return nil
	}
	out := make([]T, len(s))
	copy(out, s)
	return out
}

func cloneMap[K comparable, V any](m map[K]V) map[K]V {
	if m == nil {
		return nil
	}
	out := make(map[K]V, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	cp := *t
	return &cp
}

func cloneIdentity(v *types.Identity) *types.Identity {
	if v == nil {
		return nil
	}
	cp := *v
	cp.Groups = cloneSlice(v.Groups)
	cp.Attributes = cloneMap(v.Attributes)
	return &cp
}

func cloneDevice(v *types.Device) *types.Device {
	if v == nil {
		return nil
	}
	cp := *v
	return &cp
}

func cloneResource(v *types.Resource) *types.Resource {
	if v == nil {
		return nil
	}
	cp := *v
	return &cp
}

func cloneAdapter(v *types.Adapter) *types.Adapter {
	if v == nil {
		return nil
	}
	cp := *v
	return &cp
}

func clonePolicy(v *types.Policy) *types.Policy {
	if v == nil {
		return nil
	}
	cp := *v
	cp.Conditions = cloneSlice([]byte(v.Conditions))
	if v.Challenge != nil {
		ch := *v.Challenge
		ch.Methods = cloneSlice(v.Challenge.Methods)
		cp.Challenge = &ch
	}
	return &cp
}

func cloneChallenge(v *types.Challenge) *types.Challenge {
	if v == nil {
		return nil
	}
	cp := *v
	cp.Methods = cloneSlice(v.Methods)
	cp.ResolvedAt = cloneTimePtr(v.ResolvedAt)
	return &cp
}

func cloneFactor(v *types.Factor) *types.Factor {
	if v == nil {
		return nil
	}
	cp := *v
	cp.Credentials = cloneSlice(v.Credentials)
	return &cp
}

func cloneAuthToken(v *types.AuthToken) *types.AuthToken {
	if v == nil {
		return nil
	}
	cp := *v
	cp.ExpiresAt = cloneTimePtr(v.ExpiresAt)
	return &cp
}

func cloneAuditEvent(v *types.AuditEvent) *types.AuditEvent {
	if v == nil {
		return nil
	}
	cp := *v
	cp.Reasons = cloneSlice(v.Reasons)
	if v.Metadata != nil {
		cp.Metadata = make(map[string]interface{}, len(v.Metadata))
		for k, val := range v.Metadata {
			cp.Metadata[k] = cloneMetadataValue(val)
		}
	}
	return &cp
}

func cloneMetadataValue(v interface{}) interface{} {
	switch x := v.(type) {
	case map[string]interface{}:
		if x == nil {
			return map[string]interface{}(nil)
		}
		out := make(map[string]interface{}, len(x))
		for k, val := range x {
			out[k] = cloneMetadataValue(val)
		}
		return out
	case []interface{}:
		if x == nil {
			return []interface{}(nil)
		}
		out := make([]interface{}, len(x))
		for i, val := range x {
			out[i] = cloneMetadataValue(val)
		}
		return out
	case []string:
		return cloneSlice(x)
	case []int:
		return cloneSlice(x)
	case map[string]string:
		return cloneMap(x)
	case map[string]int:
		return cloneMap(x)
	default:
		return v
	}
}

func cloneBehaviouralProfile(v *types.BehaviouralProfile) *types.BehaviouralProfile {
	if v == nil {
		return nil
	}
	cp := *v
	cp.SourceIPs = cloneMap(v.SourceIPs)
	cp.TargetSPNs = cloneMap(v.TargetSPNs)
	cp.LogonTypes = cloneMap(v.LogonTypes)
	cp.AuthPackages = cloneMap(v.AuthPackages)
	if v.Baseline != nil {
		b := *v.Baseline
		b.AllowedSourceIPs = cloneSlice(v.Baseline.AllowedSourceIPs)
		b.AllowedTargetSPNs = cloneSlice(v.Baseline.AllowedTargetSPNs)
		b.AllowedLogonTypes = cloneSlice(v.Baseline.AllowedLogonTypes)
		b.AllowedProtocols = cloneSlice(v.Baseline.AllowedProtocols)
		if v.Baseline.AllowedTimeWindows != nil {
			b.AllowedTimeWindows = make([]types.TimeWindow, len(v.Baseline.AllowedTimeWindows))
			for i, w := range v.Baseline.AllowedTimeWindows {
				b.AllowedTimeWindows[i] = w
				b.AllowedTimeWindows[i].DaysOfWeek = cloneSlice(w.DaysOfWeek)
			}
		}
		cp.Baseline = &b
	}
	return &cp
}

// Store accessors. Each accessor returns a FileStore-backed sub-store so
// mutations always go through mutate/persist rather than the embedded memory
// implementation.

func (f *FileStore) Identities(_ context.Context) IdentityStore {
	return &fileIdentityStore{f}
}

func (f *FileStore) Devices(_ context.Context) DeviceStore {
	return &fileDeviceStore{f}
}

func (f *FileStore) Resources(_ context.Context) ResourceStore {
	return &fileResourceStore{f}
}

func (f *FileStore) Adapters(_ context.Context) AdapterStore {
	return &fileAdapterStore{f}
}

func (f *FileStore) Policies(_ context.Context) PolicyStore {
	return &filePolicyStore{f}
}

func (f *FileStore) Challenges(_ context.Context) ChallengeStore {
	return &fileChallengeStore{f}
}

func (f *FileStore) Factors(_ context.Context) FactorStore {
	return &fileFactorStore{f}
}

func (f *FileStore) AuthTokens(_ context.Context) AuthTokenStore {
	return &fileAuthTokenStore{f}
}

func (f *FileStore) AuditEvents(_ context.Context) AuditEventStore {
	return &fileAuditEventStore{f}
}

func (f *FileStore) BehaviouralProfiles(_ context.Context) BehaviouralProfileStore {
	return &fileBehaviouralProfileStore{f}
}

func (f *FileStore) Close() error { return nil }

type fileIdentityStore struct{ f *FileStore }

func (s *fileIdentityStore) Create(ctx context.Context, identity *types.Identity) error {
	return s.f.mutate(func(m *MemoryStore) error {
		return m.Identities(ctx).Create(ctx, identity)
	})
}

func (s *fileIdentityStore) Get(ctx context.Context, id string) (*types.Identity, error) {
	return s.f.current().Identities(ctx).Get(ctx, id)
}

func (s *fileIdentityStore) GetByUsername(ctx context.Context, username string) (*types.Identity, error) {
	return s.f.current().Identities(ctx).GetByUsername(ctx, username)
}

func (s *fileIdentityStore) List(ctx context.Context) ([]*types.Identity, error) {
	return s.f.current().Identities(ctx).List(ctx)
}

func (s *fileIdentityStore) Update(ctx context.Context, identity *types.Identity) error {
	return s.f.mutate(func(m *MemoryStore) error {
		return m.Identities(ctx).Update(ctx, identity)
	})
}

func (s *fileIdentityStore) Delete(ctx context.Context, id string) error {
	return s.f.mutate(func(m *MemoryStore) error {
		return m.Identities(ctx).Delete(ctx, id)
	})
}

type fileDeviceStore struct{ f *FileStore }

func (s *fileDeviceStore) Create(ctx context.Context, device *types.Device) error {
	return s.f.mutate(func(m *MemoryStore) error {
		return m.Devices(ctx).Create(ctx, device)
	})
}

func (s *fileDeviceStore) Get(ctx context.Context, id string) (*types.Device, error) {
	return s.f.current().Devices(ctx).Get(ctx, id)
}

func (s *fileDeviceStore) List(ctx context.Context) ([]*types.Device, error) {
	return s.f.current().Devices(ctx).List(ctx)
}

func (s *fileDeviceStore) ListByIdentity(ctx context.Context, identityID string) ([]*types.Device, error) {
	return s.f.current().Devices(ctx).ListByIdentity(ctx, identityID)
}

func (s *fileDeviceStore) Delete(ctx context.Context, id string) error {
	return s.f.mutate(func(m *MemoryStore) error {
		return m.Devices(ctx).Delete(ctx, id)
	})
}

type fileResourceStore struct{ f *FileStore }

func (s *fileResourceStore) Create(ctx context.Context, resource *types.Resource) error {
	return s.f.mutate(func(m *MemoryStore) error {
		return m.Resources(ctx).Create(ctx, resource)
	})
}

func (s *fileResourceStore) Get(ctx context.Context, id string) (*types.Resource, error) {
	return s.f.current().Resources(ctx).Get(ctx, id)
}

func (s *fileResourceStore) List(ctx context.Context) ([]*types.Resource, error) {
	return s.f.current().Resources(ctx).List(ctx)
}

func (s *fileResourceStore) Delete(ctx context.Context, id string) error {
	return s.f.mutate(func(m *MemoryStore) error {
		return m.Resources(ctx).Delete(ctx, id)
	})
}

type fileAdapterStore struct{ f *FileStore }

func (s *fileAdapterStore) Create(ctx context.Context, adapter *types.Adapter) error {
	return s.f.mutate(func(m *MemoryStore) error {
		return m.Adapters(ctx).Create(ctx, adapter)
	})
}

func (s *fileAdapterStore) Get(ctx context.Context, id string) (*types.Adapter, error) {
	return s.f.current().Adapters(ctx).Get(ctx, id)
}

func (s *fileAdapterStore) List(ctx context.Context) ([]*types.Adapter, error) {
	return s.f.current().Adapters(ctx).List(ctx)
}

func (s *fileAdapterStore) Update(ctx context.Context, adapter *types.Adapter) error {
	return s.f.mutate(func(m *MemoryStore) error {
		return m.Adapters(ctx).Update(ctx, adapter)
	})
}

func (s *fileAdapterStore) Delete(ctx context.Context, id string) error {
	return s.f.mutate(func(m *MemoryStore) error {
		return m.Adapters(ctx).Delete(ctx, id)
	})
}

type filePolicyStore struct{ f *FileStore }

func (s *filePolicyStore) Create(ctx context.Context, policy *types.Policy) error {
	return s.f.mutate(func(m *MemoryStore) error {
		return m.Policies(ctx).Create(ctx, policy)
	})
}

func (s *filePolicyStore) Get(ctx context.Context, id string) (*types.Policy, error) {
	return s.f.current().Policies(ctx).Get(ctx, id)
}

func (s *filePolicyStore) List(ctx context.Context) ([]*types.Policy, error) {
	return s.f.current().Policies(ctx).List(ctx)
}

func (s *filePolicyStore) Update(ctx context.Context, policy *types.Policy) error {
	return s.f.mutate(func(m *MemoryStore) error {
		return m.Policies(ctx).Update(ctx, policy)
	})
}

func (s *filePolicyStore) Delete(ctx context.Context, id string) error {
	return s.f.mutate(func(m *MemoryStore) error {
		return m.Policies(ctx).Delete(ctx, id)
	})
}

type fileChallengeStore struct{ f *FileStore }

func (s *fileChallengeStore) Create(ctx context.Context, challenge *types.Challenge) error {
	return s.f.mutate(func(m *MemoryStore) error {
		return m.Challenges(ctx).Create(ctx, challenge)
	})
}

func (s *fileChallengeStore) Get(ctx context.Context, id string) (*types.Challenge, error) {
	return s.f.current().Challenges(ctx).Get(ctx, id)
}

func (s *fileChallengeStore) Update(ctx context.Context, challenge *types.Challenge) error {
	return s.f.mutate(func(m *MemoryStore) error {
		return m.Challenges(ctx).Update(ctx, challenge)
	})
}

func (s *fileChallengeStore) List(ctx context.Context) ([]*types.Challenge, error) {
	return s.f.current().Challenges(ctx).List(ctx)
}

type fileFactorStore struct{ f *FileStore }

func (s *fileFactorStore) Create(ctx context.Context, factor *types.Factor) error {
	return s.f.mutate(func(m *MemoryStore) error {
		return m.Factors(ctx).Create(ctx, factor)
	})
}

func (s *fileFactorStore) Get(ctx context.Context, id string) (*types.Factor, error) {
	return s.f.current().Factors(ctx).Get(ctx, id)
}

func (s *fileFactorStore) ListByIdentity(ctx context.Context, identityID string) ([]*types.Factor, error) {
	return s.f.current().Factors(ctx).ListByIdentity(ctx, identityID)
}

func (s *fileFactorStore) Update(ctx context.Context, factor *types.Factor) error {
	return s.f.mutate(func(m *MemoryStore) error {
		return m.Factors(ctx).Update(ctx, factor)
	})
}

func (s *fileFactorStore) Delete(ctx context.Context, id string) error {
	return s.f.mutate(func(m *MemoryStore) error {
		return m.Factors(ctx).Delete(ctx, id)
	})
}

type fileAuthTokenStore struct{ f *FileStore }

func (s *fileAuthTokenStore) Create(ctx context.Context, token *types.AuthToken) error {
	return s.f.mutate(func(m *MemoryStore) error {
		return m.AuthTokens(ctx).Create(ctx, token)
	})
}

func (s *fileAuthTokenStore) GetByHash(ctx context.Context, hash string) (*types.AuthToken, error) {
	return s.f.current().AuthTokens(ctx).GetByHash(ctx, hash)
}

func (s *fileAuthTokenStore) List(ctx context.Context) ([]*types.AuthToken, error) {
	return s.f.current().AuthTokens(ctx).List(ctx)
}

func (s *fileAuthTokenStore) Revoke(ctx context.Context, id string) error {
	return s.f.mutate(func(m *MemoryStore) error {
		return m.AuthTokens(ctx).Revoke(ctx, id)
	})
}

type fileAuditEventStore struct{ f *FileStore }

func (s *fileAuditEventStore) Append(ctx context.Context, event *types.AuditEvent) error {
	return s.f.mutate(func(m *MemoryStore) error {
		return m.AuditEvents(ctx).Append(ctx, event)
	})
}

func (s *fileAuditEventStore) List(ctx context.Context, filter AuditFilter) ([]*types.AuditEvent, error) {
	return s.f.current().AuditEvents(ctx).List(ctx, filter)
}

func (s *fileAuditEventStore) GetLastHash(ctx context.Context) (string, error) {
	return s.f.current().AuditEvents(ctx).GetLastHash(ctx)
}

func (s *fileAuditEventStore) Verify(ctx context.Context) (bool, int, error) {
	return s.f.current().AuditEvents(ctx).Verify(ctx)
}

type fileBehaviouralProfileStore struct{ f *FileStore }

func (s *fileBehaviouralProfileStore) Get(ctx context.Context, accountSID string) (*types.BehaviouralProfile, error) {
	return s.f.current().BehaviouralProfiles(ctx).Get(ctx, accountSID)
}

func (s *fileBehaviouralProfileStore) Upsert(ctx context.Context, profile *types.BehaviouralProfile) error {
	return s.f.mutate(func(m *MemoryStore) error {
		return m.BehaviouralProfiles(ctx).Upsert(ctx, profile)
	})
}

func (s *fileBehaviouralProfileStore) List(ctx context.Context) ([]*types.BehaviouralProfile, error) {
	return s.f.current().BehaviouralProfiles(ctx).List(ctx)
}

func (s *fileBehaviouralProfileStore) Delete(ctx context.Context, accountSID string) error {
	return s.f.mutate(func(m *MemoryStore) error {
		return m.BehaviouralProfiles(ctx).Delete(ctx, accountSID)
	})
}
