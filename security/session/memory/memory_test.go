package memory

import (
	"context"
	"testing"
	"time"

	"github.com/TwiN/gatus/v5/security/session"
	"github.com/TwiN/gocache/v2"
)

func TestStore_CreateGetAndDelete(t *testing.T) {
	store := NewStore()
	defer store.Close()
	ctx := context.Background()
	if err := store.Create(ctx, "hash-1", "alice", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("Create failed: %s", err)
	}
	subject, err := store.Get(ctx, "hash-1")
	if err != nil {
		t.Fatalf("Get failed: %s", err)
	}
	if subject != "alice" {
		t.Errorf("expected subject alice, got %s", subject)
	}
	if err = store.Delete(ctx, "hash-1"); err != nil {
		t.Fatalf("Delete failed: %s", err)
	}
	if _, err = store.Get(ctx, "hash-1"); err != session.ErrSessionNotFound {
		t.Errorf("expected ErrSessionNotFound after delete, got %v", err)
	}
}

func TestStore_ExpiredSessionIsRejected(t *testing.T) {
	store := NewStore()
	defer store.Close()
	ctx := context.Background()
	if err := store.Create(ctx, "hash-expired", "bob", time.Now().Add(-time.Second)); err != nil {
		t.Fatalf("Create failed: %s", err)
	}
	if _, err := store.Get(ctx, "hash-expired"); err != session.ErrSessionNotFound {
		t.Errorf("expected ErrSessionNotFound for expired session, got %v", err)
	}
}

func TestStore_DeleteBySubject(t *testing.T) {
	store := NewStore()
	defer store.Close()
	ctx := context.Background()
	_ = store.Create(ctx, "h1", "carol", time.Now().Add(time.Hour))
	_ = store.Create(ctx, "h2", "carol", time.Now().Add(time.Hour))
	_ = store.Create(ctx, "h3", "dave", time.Now().Add(time.Hour))
	count, err := store.DeleteBySubject(ctx, "carol")
	if err != nil {
		t.Fatalf("DeleteBySubject failed: %s", err)
	}
	if count != 2 {
		t.Errorf("expected 2 deleted sessions, got %d", count)
	}
	if _, err := store.Get(ctx, "h1"); err != session.ErrSessionNotFound {
		t.Error("expected carol's first session to be gone")
	}
	if _, err := store.Get(ctx, "h3"); err != nil {
		t.Error("expected dave's session to remain")
	}
}

// TestStore_TwoInstancesShareTheSameBackend validates the multi-instance
// scenario: two Store instances wrapping the same backing cache must see each
// other's writes and invalidations immediately.
func TestStore_TwoInstancesShareTheSameBackend(t *testing.T) {
	sharedCache := gocache.NewCache().WithEvictionPolicy(gocache.LeastRecentlyUsed)
	instanceA := NewStoreWithCache(sharedCache)
	instanceB := NewStoreWithCache(sharedCache)
	defer instanceA.Close()
	ctx := context.Background()

	// Token created on instance A must be accepted by instance B.
	if err := instanceA.Create(ctx, "shared-hash", "erin", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("Create on instance A failed: %s", err)
	}
	if subject, err := instanceB.Get(ctx, "shared-hash"); err != nil || subject != "erin" {
		t.Fatalf("instance B should see the session created by A, subject=%q err=%v", subject, err)
	}

	// Logout on instance B must be visible to instance A right away.
	if err := instanceB.Delete(ctx, "shared-hash"); err != nil {
		t.Fatalf("Delete on instance B failed: %s", err)
	}
	if _, err := instanceA.Get(ctx, "shared-hash"); err != session.ErrSessionNotFound {
		t.Errorf("instance A should see the invalidation performed by B, got %v", err)
	}

	// Password change on instance A must invalidate the subject everywhere.
	_ = instanceB.Create(ctx, "pw-1", "frank", time.Now().Add(time.Hour))
	_ = instanceB.Create(ctx, "pw-2", "frank", time.Now().Add(time.Hour))
	if _, err := instanceA.DeleteBySubject(ctx, "frank"); err != nil {
		t.Fatalf("DeleteBySubject on instance A failed: %s", err)
	}
	for _, hash := range []string{"pw-1", "pw-2"} {
		if _, err := instanceB.Get(ctx, hash); err != session.ErrSessionNotFound {
			t.Errorf("instance B should reject %s after subject invalidation on A, got %v", hash, err)
		}
	}
}

func TestHashTokenIsDeterministicAndHexEncoded(t *testing.T) {
	hashA := session.HashToken("token")
	hashB := session.HashToken("token")
	if hashA != hashB {
		t.Error("hashing the same token should produce the same hash")
	}
	if len(hashA) != 64 {
		t.Errorf("expected a 64-char SHA-256 hex digest, got length %d", len(hashA))
	}
	if hashA == "token" {
		t.Error("the hash must not equal the raw token")
	}
}
