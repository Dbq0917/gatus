package sql

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/TwiN/gatus/v5/security/session"
	"github.com/TwiN/logr"
	_ "github.com/lib/pq"
	_ "modernc.org/sqlite"
)

const (
	driverSQLite   = "sqlite"
	driverPostgres = "postgres"

	// cleanupInterval is how often expired sessions are purged from the backend
	cleanupInterval = time.Minute
)

var (
	// ErrDriverNotSpecified is returned when NewStore is called without a driver
	ErrDriverNotSpecified = errors.New("session store driver cannot be empty")

	// ErrPathNotSpecified is returned when NewStore is called without a path/DSN
	ErrPathNotSpecified = errors.New("session store path cannot be empty")
)

// Store is a session.Store implementation backed by a SQL database.
//
// Multiple Store instances pointing at the same SQLite file or PostgreSQL
// database share the exact same sessions, so any instance can validate tokens
// issued by another one and observe invalidations immediately.
type Store struct {
	db          *sql.DB
	cleanupStop context.CancelFunc
}

// NewStore opens (or creates) the session database at path and makes sure the
// schema exists. path is a file path for SQLite and a DSN for PostgreSQL.
func NewStore(driver, path string) (*Store, error) {
	if len(driver) == 0 {
		return nil, ErrDriverNotSpecified
	}
	if len(path) == 0 {
		return nil, ErrPathNotSpecified
	}
	db, err := sql.Open(driver, path)
	if err != nil {
		return nil, err
	}
	if err = db.Ping(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if driver == driverSQLite {
		_, _ = db.Exec("PRAGMA journal_mode=WAL")
		_, _ = db.Exec("PRAGMA synchronous=NORMAL")
		_, _ = db.Exec("PRAGMA busy_timeout=5000")
	}
	store := &Store{db: db}
	if err = store.createSchema(); err != nil {
		_ = db.Close()
		return nil, err
	}
	store.startCleanup()
	return store, nil
}

func (s *Store) createSchema() error {
	_, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS sessions (
			token_hash  CHAR(64)    PRIMARY KEY,
			subject     TEXT        NOT NULL,
			expires_at  TIMESTAMP   NOT NULL
		)
	`)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_sessions_subject ON sessions(subject)`)
	return err
}

func (s *Store) Create(ctx context.Context, tokenHash, subject string, expiresAt time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (token_hash, subject, expires_at) VALUES ($1, $2, $3)
		 ON CONFLICT(token_hash) DO UPDATE SET subject = $2, expires_at = $3`,
		tokenHash, subject, expiresAt,
	)
	return err
}

func (s *Store) Get(ctx context.Context, tokenHash string) (string, error) {
	var (
		subject   string
		expiresAt time.Time
	)
	err := s.db.QueryRowContext(ctx,
		`SELECT subject, expires_at FROM sessions WHERE token_hash = $1`,
		tokenHash,
	).Scan(&subject, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return "", session.ErrSessionNotFound
	}
	if err != nil {
		return "", err
	}
	if time.Now().After(expiresAt) {
		// The cleanup goroutine will purge the row eventually, but remove it
		// right away so that the token cannot be used again.
		_, _ = s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = $1`, tokenHash)
		return "", session.ErrSessionNotFound
	}
	return subject, nil
}

func (s *Store) Delete(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = $1`, tokenHash)
	return err
}

func (s *Store) DeleteBySubject(ctx context.Context, subject string) (int64, error) {
	result, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE subject = $1`, subject)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (s *Store) DeleteExpired(ctx context.Context) (int64, error) {
	result, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at < $1`, time.Now())
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (s *Store) Close() error {
	if s.cleanupStop != nil {
		s.cleanupStop()
	}
	return s.db.Close()
}

// startCleanup launches a background goroutine that periodically purges
// expired sessions from the shared backend. Each store owns its own goroutine,
// which is stopped in Close so hot-reloads do not leave zombies behind.
func (s *Store) startCleanup() {
	ctx, cancel := context.WithCancel(context.Background())
	s.cleanupStop = cancel
	go func() {
		ticker := time.NewTicker(cleanupInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at < $1`, time.Now()); err != nil {
					logr.Errorf("[session.sql.cleanup] Failed to delete expired sessions: %s", err.Error())
				}
			}
		}
	}()
}

// Validate interface implementation on compile
var _ session.Store = (*Store)(nil)
