package security

import (
	"context"
	"testing"
	"time"

	"github.com/TwiN/gatus/v5/security/session"
	sessionmemory "github.com/TwiN/gatus/v5/security/session/memory"
	"github.com/TwiN/gocache/v2"
)

func TestSessionManager_CreateAndValidate(t *testing.T) {
	manager := NewSessionManager(sessionmemory.NewStore())
	token, err := manager.Create("alice", time.Hour)
	if err != nil {
		t.Fatalf("Create failed: %s", err)
	}
	if len(token) == 0 {
		t.Fatal("expected a non-empty session token")
	}
	if !manager.IsValid(token) {
		t.Error("the newly created token should be valid")
	}
	if manager.IsValid("") {
		t.Error("an empty token must never be valid")
	}
	if manager.IsValid("unknown-token") {
		t.Error("an unknown token must not be valid")
	}
}

func TestSessionManager_LogoutInvalidatesImmediately(t *testing.T) {
	manager := NewSessionManager(sessionmemory.NewStore())
	token, _ := manager.Create("alice", time.Hour)
	if !manager.IsValid(token) {
		t.Fatal("the session should be valid before logout")
	}
	if err := manager.Logout(token); err != nil {
		t.Fatalf("Logout failed: %s", err)
	}
	if manager.IsValid(token) {
		t.Error("the session should be invalid immediately after logout")
	}
}

func TestSessionManager_InvalidateSubject(t *testing.T) {
	manager := NewSessionManager(sessionmemory.NewStore())
	token1, _ := manager.Create("carol", time.Hour)
	token2, _ := manager.Create("carol", time.Hour)
	otherToken, _ := manager.Create("dave", time.Hour)
	// Prime the local cache for all tokens.
	if !manager.IsValid(token1) || !manager.IsValid(token2) || !manager.IsValid(otherToken) {
		t.Fatal("all sessions should be valid before invalidation")
	}
	if err := manager.InvalidateSubject("carol"); err != nil {
		t.Fatalf("InvalidateSubject failed: %s", err)
	}
	if manager.IsValid(token1) || manager.IsValid(token2) {
		t.Error("every session of the subject should be invalid")
	}
	if !manager.IsValid(otherToken) {
		t.Error("sessions of other subjects should remain valid")
	}
}

func TestSessionManager_DoesNotCacheNegativeLookups(t *testing.T) {
	manager := NewSessionManager(sessionmemory.NewStore())
	if manager.IsValid("ghost") {
		t.Fatal("the token should not be valid")
	}
	// Simulate the token appearing in the shared backend (e.g. created by
	// another instance) by writing it directly.
	if err := manager.store.Create(context.Background(), session.HashToken("ghost"), "alice", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("Create failed: %s", err)
	}
	if !manager.IsValid("ghost") {
		t.Error("a token valid in the shared store should be accepted even if it was previously unknown")
	}
}

// TestSessionManager_TwoManagersShareTheSameBackend validates the deployment
// scenario: two application instances (each with its own local cache) backed
// by the same shared store. Logout on one instance becomes visible on the other
// once its short-lived local cache entry expires.
func TestSessionManager_TwoManagersShareTheSameBackend(t *testing.T) {
	sharedCache := gocache.NewCache().WithEvictionPolicy(gocache.LeastRecentlyUsed)
	instanceA := NewSessionManager(sessionmemory.NewStoreWithCache(sharedCache))
	instanceB := NewSessionManager(sessionmemory.NewStoreWithCache(sharedCache))

	token, err := instanceA.Create("erin", time.Hour)
	if err != nil {
		t.Fatalf("Create on instance A failed: %s", err)
	}
	if !instanceB.IsValid(token) {
		t.Fatal("instance B should accept the token created by instance A")
	}

	// Logout on B removes the token from the shared store and B's local cache.
	if err := instanceB.Logout(token); err != nil {
		t.Fatalf("Logout on instance B failed: %s", err)
	}

	// A may still serve the token from its local cache until its TTL elapses,
	// so expire the local entry manually and assert convergence on the store.
	instanceA.localCache.Clear()
	if instanceA.IsValid(token) {
		t.Error("after its local cache expires, instance A must reject the logged-out token")
	}
}

func TestSessionManager_CreatePersistsOnlyTokenHash(t *testing.T) {
	store := sessionmemory.NewStore()
	manager := NewSessionManager(store)
	token, _ := manager.Create("alice", time.Hour)
	// The shared backend must contain the hash, never the raw token.
	if _, err := store.Get(context.Background(), session.HashToken(token)); err != nil {
		t.Fatalf("the hashed token should be present in the store: %s", err)
	}
	if _, exists := store.LookupForTest(token); exists {
		t.Error("the raw token must never be persisted in the shared store")
	}
}
