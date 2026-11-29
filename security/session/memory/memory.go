package memory

import (
	"context"
	"time"

	"github.com/TwiN/gatus/v5/security/session"
	"github.com/TwiN/gocache/v2"
)

// entry is the value persisted for every session in the shared cache.
type entry struct {
	subject   string
	expiresAt time.Time
}

// Store is a session.Store implementation backed by a shared gocache.
//
// Multiple Store instances created with the same *gocache.Cache share the
// exact same sessions, which is useful to emulate multiple application
// instances in tests. In production, prefer the SQL store when more than one
// process must share sessions.
type Store struct {
	cache *gocache.Cache
}

// NewStore creates an in-memory session store with its own backing cache.
func NewStore() *Store {
	return NewStoreWithCache(gocache.NewCache().WithEvictionPolicy(gocache.LeastRecentlyUsed))
}

// NewStoreWithCache creates an in-memory session store backed by the provided
// cache. Passing the same cache to multiple stores makes them share sessions.
func NewStoreWithCache(cache *gocache.Cache) *Store {
	return &Store{cache: cache}
}

func (s *Store) Create(_ context.Context, tokenHash, subject string, expiresAt time.Time) error {
	s.cache.SetWithTTL(tokenHash, &entry{subject: subject, expiresAt: expiresAt}, time.Until(expiresAt))
	return nil
}

func (s *Store) Get(_ context.Context, tokenHash string) (string, error) {
	value, exists := s.cache.Get(tokenHash)
	if !exists {
		return "", session.ErrSessionNotFound
	}
	sessionEntry, ok := value.(*entry)
	if !ok || time.Now().After(sessionEntry.expiresAt) {
		s.cache.Delete(tokenHash)
		return "", session.ErrSessionNotFound
	}
	return sessionEntry.subject, nil
}

func (s *Store) Delete(_ context.Context, tokenHash string) error {
	s.cache.Delete(tokenHash)
	return nil
}

func (s *Store) DeleteBySubject(_ context.Context, subject string) (int64, error) {
	var count int64
	for tokenHash, value := range s.cache.GetAll() {
		if sessionEntry, ok := value.(*entry); ok && sessionEntry.subject == subject {
			if s.cache.Delete(tokenHash) {
				count++
			}
		}
	}
	return count, nil
}

func (s *Store) DeleteExpired(_ context.Context) (int64, error) {
	var count int64
	now := time.Now()
	for tokenHash, value := range s.cache.GetAll() {
		if sessionEntry, ok := value.(*entry); ok && now.After(sessionEntry.expiresAt) {
			if s.cache.Delete(tokenHash) {
				count++
			}
		}
	}
	return count, nil
}

func (s *Store) Close() error {
	s.cache.Clear()
	return nil
}

// LookupForTest reports whether the provided raw (unhashed) key is stored as
// a cache key. Session tokens are only persisted under their hash, so this is
// expected to return false for a raw token. Test-only helper.
func (s *Store) LookupForTest(rawKey string) (any, bool) {
	return s.cache.Get(rawKey)
}

// Validate interface implementation on compile
var _ session.Store = (*Store)(nil)
