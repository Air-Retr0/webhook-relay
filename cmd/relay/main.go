// Command relay is the webhook relay server.
//
//	relay serve     run ingest, workers and admin API (RELAY_MODE picks which)
//	relay migrate   apply database migrations and exit
//	relay genkey    print a fresh base64 encryption key for RELAY_ENCRYPTION_KEY
//	relay version   print the version
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/Air-Retr0/webhook-relay/internal/config"
	"github.com/Air-Retr0/webhook-relay/internal/db"
	"github.com/Air-Retr0/webhook-relay/internal/server"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	cmd := "serve"
	if len(args) > 0 {
		cmd = args[0]
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: logLevel()}))

	switch cmd {
	case "serve":
		cfg, err := config.Load()
		if err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return server.Run(ctx, cfg, log, nil)

	case "migrate":
		url := os.Getenv("RELAY_DATABASE_URL")
		if url == "" {
			return fmt.Errorf("RELAY_DATABASE_URL is required")
		}
		ctx := context.Background()
		pool, err := db.Open(ctx, url, 2)
		if err != nil {
			return err
		}
		defer pool.Close()
		applied, err := db.Migrate(ctx, pool)
		if err != nil {
			return err
		}
		fmt.Printf("applied %d migration(s) %v\n", len(applied), applied)
		return nil

	case "genkey":
		k := make([]byte, 32)
		if _, err := rand.Read(k); err != nil {
			return err
		}
		fmt.Println(base64.StdEncoding.EncodeToString(k))
		return nil

	case "version":
		fmt.Println(server.Version)
		return nil
	}
	return fmt.Errorf("unknown command %q (want serve, migrate, genkey or version)", cmd)
}

func logLevel() slog.Level {
	var l slog.Level
	if err := l.UnmarshalText([]byte(os.Getenv("RELAY_LOG_LEVEL"))); err != nil {
		return slog.LevelInfo
	}
	return l
}
