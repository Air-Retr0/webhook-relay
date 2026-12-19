// Package janitor enforces payload retention. Every process runs the loop,
// but a Postgres advisory lock makes sure only one deletes at a time: leader
// election without ZooKeeper or etcd.
package janitor

import (
	"context"
	"log/slog"
	"time"

	"github.com/Air-Retr0/webhook-relay/internal/store"
	"github.com/Air-Retr0/webhook-relay/internal/telemetry"
)

const batch = 1000

func Run(ctx context.Context, s *store.Store, m *telemetry.Metrics, log *slog.Logger, retention, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cutoff := time.Now().Add(-retention)
		// Delete in small batches so no single transaction holds locks for long.
		for ctx.Err() == nil {
			n, ran, err := s.DeleteExpired(ctx, cutoff, batch)
			if err != nil {
				if ctx.Err() == nil {
					log.Error("retention sweep failed", "err", err)
				}
				break
			}
			if !ran {
				break // another process holds the janitor lock
			}
			m.JanitorDeleted.Add(float64(n))
			if n < batch {
				break
			}
		}
	}
}
