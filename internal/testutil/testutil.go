// Package testutil gives each integration test its own Postgres schema so
// tests can run in parallel against one database without seeing each other.
package testutil

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
)

// DatabaseURL returns RELAY_TEST_DATABASE_URL or skips the test.
func DatabaseURL(t testing.TB) string {
	t.Helper()
	u := os.Getenv("RELAY_TEST_DATABASE_URL")
	if u == "" {
		t.Skip("RELAY_TEST_DATABASE_URL not set; skipping integration test")
	}
	return u
}

// Schema creates a fresh schema and returns a DSN whose search_path points at
// it. The schema is dropped when the test ends.
func Schema(t testing.TB) string {
	t.Helper()
	base := DatabaseURL(t)
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	name := "t_" + hex.EncodeToString(b)

	ctx := context.Background()
	conn, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+name); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		c, err := pgx.Connect(context.Background(), base)
		if err != nil {
			return
		}
		defer c.Close(context.Background())
		_, _ = c.Exec(context.Background(), "DROP SCHEMA "+name+" CASCADE")
	})

	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", name)
	u.RawQuery = q.Encode()
	return u.String()
}

// Key returns a random 32-byte encryption key.
func Key() []byte {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return k
}
