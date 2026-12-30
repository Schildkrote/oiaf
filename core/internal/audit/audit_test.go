// Copyright 2026 OIAF Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package audit

import (
	"context"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Schildkrote/oiaf/core/internal/storage"
	"github.com/Schildkrote/oiaf/core/internal/types"
)

func TestEmitCreatesEventsWithHashChain(t *testing.T) {
	ctx := context.Background()
	store := storage.NewMemoryStore()
	svc := New(store)

	actor := types.AuditActor{Type: types.ActorUser, ID: "user-1"}
	target := types.AuditTarget{Type: types.TargetResource, ID: "res-1"}

	for i := 0; i < 3; i++ {
		err := svc.Emit(ctx, "access_decision", actor, target, types.DecisionAllow, 10, []string{"ok"}, nil)
		if err != nil {
			t.Fatal(err)
		}
	}

	events, err := svc.List(ctx, storage.AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 {
		t.Fatalf("expected 3 events, got %d", len(events))
	}

	if events[0].PreviousHash != "" {
		t.Fatal("first event should have empty previous hash")
	}
	for i := 1; i < len(events); i++ {
		if events[i].PreviousHash != events[i-1].Hash {
			t.Fatalf("hash chain broken at index %d", i)
		}
	}
}

func TestVerifyReturnsTrueForValidChain(t *testing.T) {
	ctx := context.Background()
	store := storage.NewMemoryStore()
	svc := New(store)

	actor := types.AuditActor{Type: types.ActorAdmin, ID: "admin-1"}
	target := types.AuditTarget{Type: types.TargetPolicy, ID: "pol-1"}

	for i := 0; i < 5; i++ {
		err := svc.Emit(ctx, "policy_change", actor, target, types.DecisionAllow, 0, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
	}

	valid, count, err := svc.Verify(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !valid {
		t.Fatal("expected valid chain")
	}
	if count != 5 {
		t.Fatalf("expected 5, got %d", count)
	}
}

func TestHashChainIntegrity(t *testing.T) {
	ctx := context.Background()
	store := storage.NewMemoryStore()
	svc := New(store)

	actor := types.AuditActor{Type: types.ActorSystem, ID: "system"}
	target := types.AuditTarget{Type: types.TargetIdentity, ID: "id-1"}

	err := svc.Emit(ctx, "identity_create", actor, target, types.DecisionAllow, 0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = svc.Emit(ctx, "identity_update", actor, target, types.DecisionAllow, 0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	events, err := svc.List(ctx, storage.AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("expected 2, got %d", len(events))
	}
	if events[1].PreviousHash != events[0].Hash {
		t.Fatal("second event previous_hash must match first event hash")
	}
	if events[0].Hash == "" {
		t.Fatal("first event hash must not be empty")
	}
	if events[0].Hash == events[1].Hash {
		t.Fatal("event hashes must be unique")
	}
}

func assertFullChain(t *testing.T, svc *Service, want int) {
	t.Helper()
	ctx := context.Background()
	events, err := svc.List(ctx, storage.AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != want {
		t.Fatalf("expected %d events, got %d", want, len(events))
	}
	ids := make(map[string]bool, want)
	for i, ev := range events {
		if ids[ev.ID] {
			t.Fatalf("duplicate event id %s", ev.ID)
		}
		ids[ev.ID] = true
		if i == 0 {
			if ev.PreviousHash != "" {
				t.Fatal("first event should have empty previous hash")
			}
			continue
		}
		if ev.PreviousHash != events[i-1].Hash {
			t.Fatalf("hash chain broken at index %d", i)
		}
	}
	ok, count, err := svc.Verify(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || count != want {
		t.Fatalf("Verify = (%v, %d), want (true, %d)", ok, count, want)
	}
}

func emitConcurrently(t *testing.T, svc *Service, workers, perWorker int) {
	t.Helper()
	ctx := context.Background()
	actor := types.AuditActor{Type: types.ActorUser, ID: "user-1"}
	target := types.AuditTarget{Type: types.TargetResource, ID: "res-1"}

	start := make(chan struct{})
	errs := make(chan error, workers*perWorker)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < perWorker; i++ {
				errs <- svc.Emit(ctx, "access_decision", actor, target, types.DecisionAllow, 10, []string{"ok"}, nil)
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("Emit failed: %v", err)
		}
	}
}

func TestConcurrentEmitMemoryStore(t *testing.T) {
	svc := New(storage.NewMemoryStore())
	emitConcurrently(t, svc, 64, 8)
	assertFullChain(t, svc, 64*8)
}

func TestConcurrentEmitFileStoreReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oiaf.json")
	fs, err := storage.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	svc := New(fs)
	emitConcurrently(t, svc, 32, 8)
	assertFullChain(t, svc, 32*8)
	if err := fs.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := storage.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	svc2 := New(reopened)
	assertFullChain(t, svc2, 32*8)

	if err := svc2.Emit(context.Background(), "access_decision", types.AuditActor{Type: types.ActorUser, ID: "user-1"}, types.AuditTarget{Type: types.TargetResource, ID: "res-1"}, types.DecisionAllow, 10, nil, nil); err != nil {
		t.Fatal(err)
	}
	assertFullChain(t, svc2, 32*8+1)
}
