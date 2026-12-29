package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	wasmrt "github.com/telegraphprotocol/telegraph-wasm-baseline/pkg/wasm/runtime"
)

type fake struct{ calls atomic.Int32 }

func (f *fake) Identity() wasmrt.ScoreIdentity {
	return wasmrt.ScoreIdentity{FoundationHash: "f", AdapterHash: "a", TokenizerHash: "t"}
}
func (f *fake) ScoreTokens(_ context.Context, ids []int64) (wasmrt.ModelScore, error) {
	f.calls.Add(1)
	if ids[0] < 0 {
		return wasmrt.ModelScore{}, errors.New("bad id")
	}
	return wasmrt.ModelScore{}, nil
}

func open(f scorer) func(context.Context) (scorer, error) {
	return func(context.Context) (scorer, error) { return f, nil }
}

func ask(t *testing.T, h http.Handler, body string) (*httptest.ResponseRecorder, reply) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/runnable", strings.NewReader(body)))
	var out reply
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

func TestBatch(t *testing.T) {
	f := &fake{}
	h := newServer("a", open(f)).routes()
	w, out := ask(t, h, `{"batch":[{"tokens":[1,5,2]},{"tokens":[-1]},{"tokens":[]}],"adapter_hash":"a","input_root":"x"}`)
	if w.Code != 200 || len(out.Results) != 3 || out.Results[0].Score == nil || out.Results[1].Error == "" || out.Results[2].Error == "" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if out.AdapterHash != "a" || out.FoundationHash != "f" || out.TokenizerHash != "t" || out.InputRoot == "x" || out.InputRoot == "" {
		t.Fatalf("identity must be what was scored with: %+v", out)
	}
	n := f.calls.Load()
	ask(t, h, `{"batch":[{"tokens":[1,5,2]}]}`)
	if f.calls.Load() != n {
		t.Fatal("a repeated input should come from the cache")
	}
}

func TestRefusals(t *testing.T) {
	h := newServer("a", open(&fake{})).routes()
	long := `{"batch":[{"tokens":[` + strings.Repeat("1,", 8*maxTokens) + `1]}]}`
	for body, want := range map[string]int{
		`{}`: 400, `not json`: 400, `{"batch":[]}`: 400, long: 400,
		`{"batch":[` + strings.Repeat(`{"tokens":[1]},`, 100) + `{"tokens":[1]}]}`: 400,
		`{"batch":[{"tokens":[1]}],"x":"` + strings.Repeat("a", maxBody) + `"}`:    413,
	} {
		if w, _ := ask(t, h, body); w.Code != want {
			t.Errorf("%.30s: got %d, want %d", body, w.Code, want)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/runnable", nil))
	if w.Code != 405 {
		t.Errorf("GET: %d", w.Code)
	}
}

func TestBusy(t *testing.T) {
	s := newServer("a", open(&fake{}))
	for range maxWaiting {
		s.waiting <- struct{}{}
	}
	if w, _ := ask(t, s.routes(), `{"batch":[{"tokens":[1]}]}`); w.Code != 503 {
		t.Fatalf("got %d", w.Code)
	}
}

func TestOtherAdapterRefusedBeforeLoading(t *testing.T) {
	s := newServer("a", func(context.Context) (scorer, error) { t.Fatal("must not load"); return nil, nil })
	for _, b := range []string{`{"batch":[{"tokens":[1]}],"adapter_hash":"b"}`, `{"batch":[{"tokens":[1]}],"foundation_hash":"b"}`} {
		if w, _ := ask(t, s.routes(), b); w.Code != 409 {
			t.Fatalf("got %d", w.Code)
		}
	}
}

func TestLoadFailureCanBeRetried(t *testing.T) {
	n := 0
	s := newServer("a", func(context.Context) (scorer, error) {
		if n++; n == 1 {
			return nil, errors.New("download cut")
		}
		return &fake{}, nil
	})
	if w, _ := ask(t, s.routes(), `{"batch":[{"tokens":[1]}]}`); w.Code != 503 {
		t.Fatalf("got %d", w.Code)
	}
	if w, _ := ask(t, s.routes(), `{"batch":[{"tokens":[1]}]}`); w.Code != 200 {
		t.Fatalf("got %d", w.Code)
	}
}

type cut struct {
	fake
	stop context.CancelFunc
}

func (c *cut) ScoreTokens(ctx context.Context, _ []int64) (wasmrt.ModelScore, error) {
	c.stop()
	return wasmrt.ModelScore{}, ctx.Err()
}

func TestCutOffRunGivesNoVerdict(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/runnable", strings.NewReader(`{"batch":[{"tokens":[1]}]}`)).WithContext(ctx)
	newServer("a", open(&cut{stop: stop})).routes().ServeHTTP(w, r)
	if strings.Contains(w.Body.String(), "{") {
		t.Fatalf("got %s", w.Body)
	}
}

func TestHashSpelling(t *testing.T) {
	if other("", "ab") || other("AB", "ab") || other("0xab", "ab") || !other("ac", "ab") {
		t.Fatal("only a different hash may be refused")
	}
}
