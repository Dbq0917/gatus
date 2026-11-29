package sql

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/TwiN/gatus/v5/security/session"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	store, err := NewStore("sqlite", filepath.Join(t.TempDir(), "sessions.db"))
	if err != nil {
		t.Fatalf("NewStore failed: %s", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestNewStore_ValidatesArguments(t *testing.T) {
	if _, err := NewStore("", filepath.Join(t.TempDir(), "x.db")); err != ErrDriverNotSpecified {
		t.Errorf("expected ErrDriverNotSpecified, got %v", err)
	}
	if _, err := NewStore("sqlite", ""); err != ErrPathNotSpecified {
		t.Errorf("expected ErrPathNotSpecified, got %v", err)
	}
}

func TestStore_CreateGetAndDelete(t *testing.T) {
	store := newTestStore(t)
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
	// Deleting a missing session must not error.
	if err = store.Delete(ctx, "hash-1"); err != nil {
		t.Errorf("deleting a missing session should not error, got %s", err)
	}
}

func TestStore_GetUnknownTokenReturnsNotFound(t *testing.T) {
	store := newTestStore(t)
	if _, err := store.Get(context.Background(), "does-not-exist"); err != session.ErrSessionNotFound {
		t.Errorf("expected ErrSessionNotFound, got %v", err)
	}
}

func TestStore_ExpiredSessionIsRejected(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	if err := store.Create(ctx, "hash-expired", "bob", time.Now().Add(-time.Second)); err != nil {
		t.Fatalf("Create failed: %s", err)
	}
	if _, err := store.Get(ctx, "hash-expired"); err != session.ErrSessionNotFound {
		t.Errorf("expected ErrSessionNotFound for expired session, got %v", err)
	}
}

func TestStore_DeleteBySubject(t *testing.T) {
	store := newTestStore(t)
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

func TestStore_DeleteExpired(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	_ = store.Create(ctx, "expired-1", "alice", time.Now().Add(-time.Minute))
	_ = store.Create(ctx, "expired-2", "alice", time.Now().Add(-2*time.Minute))
	_ = store.Create(ctx, "active", "alice", time.Now().Add(time.Hour))
	count, err := store.DeleteExpired(ctx)
	if err != nil {
		t.Fatalf("DeleteExpired failed: %s", err)
	}
	if count != 2 {
		t.Errorf("expected 2 expired sessions to be removed, got %d", count)
	}
	if _, err := store.Get(ctx, "active"); err != nil {
		t.Error("the active session should still exist")
	}
}

func TestStore_CreateIsIdempotentOnConflict(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	_ = store.Create(ctx, "same-hash", "first", time.Now().Add(time.Hour))
	if err := store.Create(ctx, "same-hash", "second", time.Now().Add(2*time.Hour)); err != nil {
		t.Fatalf("re-creating a session with the same hash should upsert, got %s", err)
	}
	subject, err := store.Get(ctx, "same-hash")
	if err != nil {
		t.Fatalf("Get failed: %s", err)
	}
	if subject != "second" {
		t.Errorf("expected upserted subject second, got %s", subject)
	}
}

// TestStore_TwoInstancesShareTheSameBackend is the key multi-instance use
// case: two Store instances open the same SQLite file and must observe each
// other's session creations, logouts and subject-wide invalidations.
func TestStore_TwoInstancesShareTheSameBackend(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "shared-sessions.db")
	instanceA, err := NewStore("sqlite", dbPath)
	if err != nil {
		t.Fatalf("NewStore for instance A failed: %s", err)
	}
	defer instanceA.Close()
	instanceB, err := NewStore("sqlite", dbPath)
	if err != nil {
		t.Fatalf("NewStore for instance B failed: %s", err)
	}
	defer instanceB.Close()
	ctx := context.Background()

	// A session created by instance A must be accepted by instance B.
	if err := instanceA.Create(ctx, "shared-hash", "erin", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("Create on instance A failed: %s", err)
	}
	if subject, err := instanceB.Get(ctx, "shared-hash"); err != nil || subject != "erin" {
		t.Fatalf("instance B should see the session created by A, subject=%q err=%v", subject, err)
	}

	// A logout performed by instance B must take effect on instance A.
	if err := instanceB.Delete(ctx, "shared-hash"); err != nil {
		t.Fatalf("Delete on instance B failed: %s", err)
	}
	if _, err := instanceA.Get(ctx, "shared-hash"); err != session.ErrSessionNotFound {
		t.Errorf("instance A should see the invalidation performed by B, got %v", err)
	}

	// A subject-wide invalidation (password change) on A must be visible on B.
	_ = instanceB.Create(ctx, "pw-1", "frank", time.Now().Add(time.Hour))
	_ = instanceB.Create(ctx, "pw-2", "frank", time.Now().Add(time.Hour))
	count, err := instanceA.DeleteBySubject(ctx, "frank")
	if err != nil {
		t.Fatalf("DeleteBySubject on instance A failed: %s", err)
	}
	if count != 2 {
		t.Errorf("expected 2 sessions invalidated, got %d", count)
	}
	for _, hash := range []string{"pw-1", "pw-2"} {
		if _, err := instanceB.Get(ctx, hash); err != session.ErrSessionNotFound {
			t.Errorf("instance B should reject %s after subject invalidation on A, got %v", hash, err)
		}
	}
}

// TestStore_SessionsSurviveStoreRestart ensures that restarting a process
// (represented by closing and reopening the same file) does not log users out.
func TestStore_SessionsSurviveStoreRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "restart-sessions.db")
	first, err := NewStore("sqlite", dbPath)
	if err != nil {
		t.Fatalf("NewStore failed: %s", err)
	}
	ctx := context.Background()
	if err = first.Create(ctx, "restart-hash", "grace", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("Create failed: %s", err)
	}
	if err = first.Close(); err != nil {
		t.Fatalf("Close failed: %s", err)
	}
	reopened, err := NewStore("sqlite", dbPath)
	if err != nil {
		t.Fatalf("reopening the store failed: %s", err)
	}
	defer reopened.Close()
	subject, err := reopened.Get(ctx, "restart-hash")
	if err != nil {
		t.Fatalf("session should survive a restart, got %v", err)
	}
	if subject != "grace" {
		t.Errorf("expected subject grace, got %s", subject)
	}
}
