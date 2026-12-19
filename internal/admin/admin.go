// Package admin is the private management API: sources, destinations,
// event lookup, replay and the dead-letter queue. It listens on a separate
// port from ingest so it can stay off the public internet entirely, and it
// also requires a bearer token.
package admin

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Air-Retr0/webhook-relay/internal/ssrf"
	"github.com/Air-Retr0/webhook-relay/internal/store"
	"github.com/Air-Retr0/webhook-relay/internal/telemetry"
)

type API struct {
	store    *store.Store
	metrics  *telemetry.Metrics
	log      *slog.Logger
	token    []byte
	guard    ssrf.Guard
	onSource func(name string) // invalidates the ingest cache in this process
}

func New(s *store.Store, m *telemetry.Metrics, log *slog.Logger, token string, guard ssrf.Guard, onSource func(string)) *API {
	if onSource == nil {
		onSource = func(string) {}
	}
	return &API{store: s, metrics: m, log: log, token: []byte(token), guard: guard, onSource: onSource}
}

func (a *API) Register(mux *http.ServeMux) {
	h := func(pattern string, fn http.HandlerFunc) { mux.Handle(pattern, a.auth(fn)) }
	h("POST /admin/sources", a.createSource)
	h("GET /admin/sources", a.listSources)
	h("POST /admin/destinations", a.createDestination)
	h("GET /admin/destinations", a.listDestinations)
	h("PATCH /admin/destinations/{id}", a.patchDestination)
	h("GET /admin/events/{id}", a.getEvent)
	h("POST /admin/replay", a.replay)
	h("GET /admin/dlq", a.listDLQ)
	h("POST /admin/dlq/redrive", a.redriveMany)
	h("POST /admin/dlq/{id}/redrive", a.redriveOne)
	h("GET /admin/stats", a.stats)
}

func (a *API) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(got), a.token) != 1 {
			writeJSON(w, http.StatusUnauthorized, errBody("missing or invalid admin token"))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		next.ServeHTTP(w, r)
	})
}

var sourceName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

func (a *API) createSource(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name     string `json:"name"`
		Provider string `json:"provider"`
		Secret   string `json:"secret"`
	}
	if !decode(w, r, &in) {
		return
	}
	if !sourceName.MatchString(in.Name) {
		writeJSON(w, http.StatusBadRequest, errBody("name must match ^[a-z0-9][a-z0-9_-]{0,62}$"))
		return
	}
	src, err := a.store.CreateSource(r.Context(), in.Name, in.Provider, []byte(in.Secret))
	if a.storeErr(w, err) {
		return
	}
	a.onSource(src.Name)
	writeJSON(w, http.StatusCreated, src)
}

func (a *API) listSources(w http.ResponseWriter, r *http.Request) {
	out, err := a.store.ListSources(r.Context())
	if a.storeErr(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sources": out})
}

func (a *API) createDestination(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Source      string `json:"source"`
		URL         string `json:"url"`
		MaxInFlight int    `json:"max_in_flight"`
	}
	if !decode(w, r, &in) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if _, err := a.guard.CheckURL(ctx, in.URL); err != nil {
		writeJSON(w, http.StatusBadRequest, errBody("destination rejected: "+err.Error()))
		return
	}
	if in.MaxInFlight < 0 || in.MaxInFlight > 1000 {
		writeJSON(w, http.StatusBadRequest, errBody("max_in_flight must be between 1 and 1000"))
		return
	}
	d, err := a.store.CreateDestination(ctx, in.Source, in.URL, in.MaxInFlight)
	if a.storeErr(w, err) {
		return
	}
	// The signing secret is shown once; only its ciphertext is stored.
	writeJSON(w, http.StatusCreated, d)
}

func (a *API) listDestinations(w http.ResponseWriter, r *http.Request) {
	out, err := a.store.ListDestinations(r.Context(), r.URL.Query().Get("source"))
	if a.storeErr(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"destinations": out})
}

func (a *API) patchDestination(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in struct {
		Enabled *bool `json:"enabled"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.Enabled == nil {
		writeJSON(w, http.StatusBadRequest, errBody("enabled is required"))
		return
	}
	if a.storeErr(w, a.store.SetDestinationEnabled(r.Context(), id, *in.Enabled)) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "enabled": *in.Enabled})
}

func (a *API) getEvent(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	ev, err := a.store.Event(r.Context(), id)
	if a.storeErr(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, ev)
}

func (a *API) replay(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Source        string    `json:"source"`
		From          time.Time `json:"from"`
		To            time.Time `json:"to"`
		DestinationID int64     `json:"destination_id"`
		EventType     string    `json:"event_type"`
		Limit         int       `json:"limit"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.Source == "" || in.From.IsZero() || in.To.IsZero() {
		writeJSON(w, http.StatusBadRequest, errBody("source, from and to (RFC 3339) are required"))
		return
	}
	n, err := a.store.Replay(r.Context(), store.ReplayFilter{
		Source: in.Source, From: in.From, To: in.To, DestinationID: in.DestinationID, EventType: in.EventType, Limit: in.Limit,
	})
	if err != nil && strings.HasPrefix(err.Error(), "replay:") {
		writeJSON(w, http.StatusBadRequest, errBody(err.Error()))
		return
	}
	if a.storeErr(w, err) {
		return
	}
	a.metrics.ReplayEnqueued.Add(float64(n))
	a.log.Info("replay enqueued", "source", in.Source, "from", in.From, "to", in.To, "deliveries", n)
	writeJSON(w, http.StatusAccepted, map[string]any{"enqueued": n})
}

func (a *API) listDLQ(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	dest, _ := strconv.ParseInt(q.Get("destination_id"), 10, 64)
	after, _ := strconv.ParseInt(q.Get("after_id"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	out, err := a.store.ListDead(r.Context(), dest, after, limit)
	if a.storeErr(w, err) {
		return
	}
	resp := map[string]any{"dead": out}
	if len(out) > 0 {
		resp["next_after_id"] = out[len(out)-1].ID
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *API) redriveOne(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	n, err := a.store.Redrive(r.Context(), id, 0)
	if a.storeErr(w, err) {
		return
	}
	if n == 0 {
		writeJSON(w, http.StatusNotFound, errBody("no dead delivery with that id"))
		return
	}
	a.metrics.DLQRedriven.Add(float64(n))
	writeJSON(w, http.StatusAccepted, map[string]any{"redriven": n})
}

func (a *API) redriveMany(w http.ResponseWriter, r *http.Request) {
	var in struct {
		DestinationID int64 `json:"destination_id"`
		All           bool  `json:"all"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.DestinationID == 0 && !in.All {
		writeJSON(w, http.StatusBadRequest, errBody(`set destination_id, or "all": true to redrive everything`))
		return
	}
	n, err := a.store.Redrive(r.Context(), 0, in.DestinationID)
	if a.storeErr(w, err) {
		return
	}
	a.metrics.DLQRedriven.Add(float64(n))
	writeJSON(w, http.StatusAccepted, map[string]any{"redriven": n})
}

func (a *API) stats(w http.ResponseWriter, r *http.Request) {
	q, err := a.store.Stats(r.Context())
	if a.storeErr(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, q)
}

// ---------------------------------------------------------------- helpers

func (a *API) storeErr(w http.ResponseWriter, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, errBody("not found"))
	case errors.Is(err, store.ErrConflict):
		writeJSON(w, http.StatusConflict, errBody("already exists"))
	case strings.Contains(err.Error(), "provider") || strings.Contains(err.Error(), "secret"):
		writeJSON(w, http.StatusBadRequest, errBody(err.Error()))
	default:
		a.log.Error("admin request failed", "err", err)
		writeJSON(w, http.StatusInternalServerError, errBody("internal error"))
	}
	return true
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeJSON(w, http.StatusBadRequest, errBody("invalid JSON: "+err.Error()))
		return false
	}
	return true
}

func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, errBody("id must be a positive integer"))
		return 0, false
	}
	return id, true
}

func errBody(msg string) map[string]string { return map[string]string{"error": msg} }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
