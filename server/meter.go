package main

import (
	"context"
	"log"
	"net/http"
	"sync"
	"time"
)

const (
	flushTime     = 10 * time.Second
	flushRequests = 100
	perRequest    = 5 * time.Millisecond // Lambda's own share of each call
	startCost     = 2 * time.Second      // billed start of a new copy
)

type usage struct {
	run      time.Duration
	requests int64
}

// meter keeps one running total for every copy of the function and shuts the
// address off for good once a limit is reached.
type meter struct {
	add   func(context.Context, usage) (usage, error) // adds and returns the new total
	shut  func(context.Context) error
	limit usage
	hold  time.Duration // charged before scoring, the longest one call can run

	mu      sync.Mutex
	pending usage
	synced  bool
	closed  bool
}

func newMeter(limit usage, hold time.Duration, add func(context.Context, usage) (usage, error), shut func(context.Context) error) *meter {
	return &meter{add: add, shut: shut, limit: limit, hold: hold, pending: usage{run: startCost}}
}

// flush sends what is pending. It reports whether work may go on, and says no
// when the total can't be read.
func (m *meter) flush(ctx context.Context) bool {
	total, err := m.add(ctx, m.pending)
	if err != nil {
		log.Printf("usage total unavailable: %v", err)
		m.synced = false
		return false
	}
	m.pending, m.synced = usage{}, true
	if total.run < m.limit.run && total.requests < m.limit.requests {
		return true
	}
	m.closed = true
	log.Printf("limit reached: ran %s over %d requests", total.run, total.requests)
	m.close(ctx)
	return false
}

func (m *meter) close(ctx context.Context) {
	if err := m.shut(ctx); err != nil {
		log.Printf("shut-off failed, refusing all work: %v", err)
	}
}

func (m *meter) allowed(ctx context.Context) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		m.close(ctx)
		return false
	}
	return m.synced || m.flush(ctx)
}

// reserve charges the longest possible run before any scoring starts, so a call
// that dies halfway is still counted. The returned func gives it back.
func (m *meter) reserve(ctx context.Context) (func(), bool) {
	if m == nil {
		return func() {}, true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pending.run += m.hold
	if !m.flush(ctx) {
		if !m.closed {
			m.pending.run -= m.hold // never charged
		}
		return nil, false
	}
	return func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.pending.run -= m.hold
		m.synced = false // settle at the end of this request
	}, true
}

func (m *meter) wrap(next http.Handler) http.Handler {
	if m == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ctx := context.WithoutCancel(r.Context())
		if m.allowed(ctx) {
			next.ServeHTTP(w, r)
		} else {
			fail(w, http.StatusServiceUnavailable, "closed")
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		m.pending.run += time.Since(start) + perRequest
		m.pending.requests++
		if !m.closed && (!m.synced || m.pending.run >= flushTime || m.pending.requests >= flushRequests) {
			m.flush(ctx)
		}
	})
}
