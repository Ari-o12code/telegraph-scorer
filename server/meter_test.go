package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

type ledger struct {
	total usage
	shuts int
	err   error
}

func (l *ledger) add(_ context.Context, u usage) (usage, error) {
	if l.err != nil {
		return usage{}, l.err
	}
	l.total.run += u.run
	l.total.requests += u.requests
	return l.total, nil
}
func (l *ledger) shut(context.Context) error { l.shuts++; return nil }

const batch = `{"batch":[{"tokens":[1,5,2]}]}`

func metered(l *ledger, f *fake) *server {
	s := newServer("a", open(f))
	s.meter = newMeter(usage{time.Hour, 1000}, 15*time.Minute, l.add, l.shut)
	return s
}

func TestMeterGivesBackWhatWasNotUsed(t *testing.T) {
	l, f := &ledger{}, &fake{}
	h := metered(l, f).routes()
	for range 10 {
		if w, _ := ask(t, h, batch); w.Code != 200 {
			t.Fatalf("got %d", w.Code)
		}
	}
	if l.total.run > 5*time.Second || l.total.run < startCost || l.total.requests != 10 {
		t.Fatalf("total %+v", l.total)
	}
}

func TestMeterChargesBeforeScoring(t *testing.T) {
	l := &ledger{}
	s := newServer("a", func(context.Context) (scorer, error) {
		if l.total.run < 15*time.Minute {
			t.Error("the longest run must be charged before the model loads")
		}
		return &fake{}, nil
	})
	s.meter = metered(l, &fake{}).meter
	ask(t, s.routes(), batch)
}

func TestMeterShutsOffAtTheLimit(t *testing.T) {
	for name, start := range map[string]usage{"time": {run: 50 * time.Minute}, "requests": {requests: 1000}} {
		l, f := &ledger{total: start}, &fake{}
		h := metered(l, f).routes()
		for range 3 {
			if w, _ := ask(t, h, batch); w.Code != 503 {
				t.Fatalf("%s: got %d", name, w.Code)
			}
		}
		if f.calls.Load() != 0 || l.shuts == 0 {
			t.Fatalf("%s: scored %d, shut %d", name, f.calls.Load(), l.shuts)
		}
	}
}

func TestMeterCountsRefusedRequests(t *testing.T) {
	l := &ledger{}
	h := metered(l, &fake{}).routes()
	for range 2000 {
		ask(t, h, `{}`)
	}
	if l.shuts == 0 || l.total.requests > 1000 {
		t.Fatalf("shut %d after %d", l.shuts, l.total.requests)
	}
}

func TestMeterRefusesWhenTotalIsUnknown(t *testing.T) {
	l, f := &ledger{err: errors.New("down")}, &fake{}
	h := metered(l, f).routes()
	if w, _ := ask(t, h, batch); w.Code != 503 || f.calls.Load() != 0 || l.shuts != 0 {
		t.Fatalf("got %d, scored %d, shut %d", w.Code, f.calls.Load(), l.shuts)
	}
	l.err = nil
	if w, _ := ask(t, h, batch); w.Code != 200 {
		t.Fatalf("should recover, got %d", w.Code)
	}
	if l.total.run > 5*time.Second {
		t.Fatalf("a hold that was never charged was counted: %s", l.total.run)
	}
}
