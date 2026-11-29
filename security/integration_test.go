package security

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/TwiN/gatus/v5/security/session"
	"github.com/TwiN/gatus/v5/security/session/sql"
	"github.com/coreos/go-oidc/v3/oidc"
)

// TestTwoInstancesSharingSQLBackend exercises the full session lifecycle across
// two application instances backed by the same SQLite file:
//  1. instance A creates a session at login,
//  2. instance B accepts the same token,
//  3. logout through instance B is rejected by instance A afterwards.
func TestTwoInstancesSharingSQLBackend(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "integration-sessions.db")
	storeA, err := sql.NewStore("sqlite", dbPath)
	if err != nil {
		t.Fatalf("NewStore for instance A failed: %s", err)
	}
	defer storeA.Close()
	storeB, err := sql.NewStore("sqlite", dbPath)
	if err != nil {
		t.Fatalf("NewStore for instance B failed: %s", err)
	}
	defer storeB.Close()
	instanceA := NewSessionManager(storeA)
	instanceB := NewSessionManager(storeB)

	// Login happens on instance A.
	token, err := instanceA.Create("user@example.com", time.Hour)
	if err != nil {
		t.Fatalf("Create on instance A failed: %s", err)
	}
	// Instance B (the other replica behind the load balancer) must accept it.
	if !instanceB.IsValid(token) {
		t.Fatal("instance B should accept the session created by instance A")
	}
	// Repeated refreshes keep working on both instances.
	for i := 0; i < 10; i++ {
		if !instanceA.IsValid(token) || !instanceB.IsValid(token) {
			t.Fatalf("iteration %d: the session should remain valid on both instances", i)
		}
	}

	// Logout through instance B must invalidate the token in the shared backend.
	if err := instanceB.Logout(token); err != nil {
		t.Fatalf("Logout on instance B failed: %s", err)
	}
	instanceA.localCache.Clear() // simulate instance A's short local cache expiring
	if instanceA.IsValid(token) {
		t.Error("instance A must reject the token after logout on instance B")
	}
	if instanceB.IsValid(token) {
		t.Error("instance B must reject its own logged-out token")
	}
}

// TestOIDCSessionPersistsToSharedStore makes sure the OIDC callback's session
// cookie is backed by the shared store and only the token hash is persisted.
func TestOIDCSessionPersistsToSharedStore(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "oidc-sessions.db")
	sharedStore, err := sql.NewStore("sqlite", dbPath)
	if err != nil {
		t.Fatalf("NewStore failed: %s", err)
	}
	defer sharedStore.Close()
	oidcConfig := &OIDCConfig{SessionTTL: time.Hour, sessionManager: NewSessionManager(sharedStore)}
	recorder := httptest.NewRecorder()
	oidcConfig.setSessionCookie(recorder, &oidc.IDToken{Subject: "alice@example.com"})
	cookies := recorder.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 cookie, got %d", len(cookies))
	}
	rawToken := cookies[0].Value
	if len(rawToken) == 0 {
		t.Fatal("expected a non-empty session token in the cookie")
	}
	// The shared store must contain the hash rather than the raw token.
	if _, err := sharedStore.Get(context.Background(), session.HashToken(rawToken)); err != nil {
		t.Fatalf("the session should be persisted under its hash: %s", err)
	}
}
