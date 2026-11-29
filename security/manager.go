package security

import (
	"context"
	"time"

	"github.com/TwiN/gatus/v5/security/session"
	"github.com/TwiN/gocache/v2"
	"github.com/TwiN/logr"
	"github.com/google/uuid"
)

const (
	// localCacheTTL bounds how long a token lookup is served from the instance's
	// local cache before re-validating against the shared backend.
	//
	// It is deliberately short: invalidations performed on another instance
	// (logout, password change) become visible at most one TTL later, while the
	// vast majority of requests never touch the shared backend.
	localCacheTTL = 15 * time.Second

	localCacheMaxSize = 10000
)

// SessionManager is the single entry point for everything related to sessions.
//
// Sessions live in a shared session.Store so that every instance of the
// application recognizes tokens issued by any other instance. A short-lived
// local cache avoids hitting the shared backend on every request.
type SessionManager struct {
	store session.Store

	// localCache maps a raw session token to its subject. Entries expire after
	// localCacheTTL, after which the next request re-validates the token against
	// the shared store. Only positive lookups are cached.
	localCache *gocache.Cache
}

// NewSessionManager creates a SessionManager backed by the provided store.
func NewSessionManager(store session.Store) *SessionManager {
	return &SessionManager{
		store: store,
		localCache: gocache.NewCache().
			WithEvictionPolicy(gocache.LeastRecentlyUsed).
			WithMaxSize(localCacheMaxSize).
			WithDefaultTTL(localCacheTTL),
	}
}

// Create issues a new opaque session token for the subject and persists it in
// the shared store with the given TTL. The raw token is returned so it can be
// handed to the client; only its hash is ever persisted.
func (m *SessionManager) Create(subject string, ttl time.Duration) (string, error) {
	token := uuid.NewString()
	if err := m.store.Create(context.Background(), session.HashToken(token), subject, time.Now().Add(ttl)); err != nil {
		return "", err
	}
	m.localCache.SetWithTTL(token, subject, localCacheTTL)
	return token, nil
}

// IsValid returns whether the raw session token identifies a session that
// exists in the shared store and has not expired.
func (m *SessionManager) IsValid(token string) bool {
	if len(token) == 0 {
		return false
	}
	if _, exists := m.localCache.Get(token); exists {
		return true
	}
	subject, err := m.store.Get(context.Background(), session.HashToken(token))
	if err != nil {
		return false
	}
	m.localCache.SetWithTTL(token, subject, localCacheTTL)
	return true
}

// Logout invalidates the session identified by the raw token in the shared
// store and evicts it from this instance's local cache.
//
// Other instances stop accepting the token as soon as their local cache entry
// expires (at most localCacheTTL later).
func (m *SessionManager) Logout(token string) error {
	m.localCache.Delete(token)
	if len(token) == 0 {
		return nil
	}
	return m.store.Delete(context.Background(), session.HashToken(token))
}

// InvalidateSubject invalidates every session owned by the subject in the
// shared store. Called when a user's credentials change (e.g. password reset).
func (m *SessionManager) InvalidateSubject(subject string) error {
	count, err := m.store.DeleteBySubject(context.Background(), subject)
	if err != nil {
		return err
	}
	// Drop any local cache entries belonging to the subject so that this
	// instance rejects the tokens immediately rather than waiting for the TTL.
	for token, value := range m.localCache.GetAll() {
		if cachedSubject, ok := value.(string); ok && cachedSubject == subject {
			m.localCache.Delete(token)
		}
	}
	logr.Infof("[security.SessionManager.InvalidateSubject] Invalidated %d session(s)", count)
	return nil
}

// Close releases the resources held by the shared store.
func (m *SessionManager) Close() error {
	m.localCache.Clear()
	return m.store.Close()
}
