package session

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"
)

var (
	// ErrSessionNotFound is returned when a session does not exist or has expired
	ErrSessionNotFound = errors.New("session not found")
)

// Store is the shared backend used to persist sessions across instances.
//
// Implementations must be safe for concurrent use and must support multiple
// processes/instances sharing the same backend (e.g. the same SQLite file or
// the same PostgreSQL database).
type Store interface {
	// Create persists a session identified by the provided token hash with the
	// given subject and expiration time.
	Create(ctx context.Context, tokenHash, subject string, expiresAt time.Time) error

	// Get returns the subject associated with the token hash if the session
	// exists and has not expired.
	//
	// Returns ErrSessionNotFound when no valid session matches the token hash.
	Get(ctx context.Context, tokenHash string) (subject string, err error)

	// Delete invalidates a single session identified by its token hash.
	// It must not return an error when the session does not exist.
	Delete(ctx context.Context, tokenHash string) error

	// DeleteBySubject invalidates every session owned by the given subject.
	// Used to force re-authentication after a password change or account lock.
	// Returns the number of sessions that were invalidated.
	DeleteBySubject(ctx context.Context, subject string) (int64, error)

	// DeleteExpired removes every session whose expiration time is in the past.
	DeleteExpired(ctx context.Context) (int64, error)

	// Close terminates every connection held by the store, if applicable.
	Close() error
}

// HashToken returns the SHA-256 hex digest of a session token.
//
// Only the digest is ever persisted or logged, so that a leak of the shared
// backend cannot be used to forge session cookies.
func HashToken(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}
