package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestSession(t *testing.T) {
	const batch = `{"batch":[{"tokens":[1,2]},{"tokens":[3]}]}`
	got := make(chan string, 1)
	far := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		_ = ws.Write(r.Context(), websocket.MessageText, []byte("job1\n"+batch))
		for {
			_, msg, err := ws.Read(r.Context())
			if err != nil {
				return
			}
			if string(msg) != "ping" {
				got <- string(msg)
				_ = ws.Close(websocket.StatusNormalClosure, "")
				return
			}
			_ = ws.Write(r.Context(), websocket.MessageText, []byte("pong"))
		}
	}))
	defer far.Close()
	s := newServer("a", open(&fake{}))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.session(ctx, far.URL, "wrong"); !errors.Is(err, errKey) {
		t.Fatalf("wrong key: %v", err)
	}
	if err := s.session(ctx, far.URL, "secret"); err == nil {
		t.Fatal("a closed session must report why")
	}
	head, body, _ := strings.Cut(<-got, "\n")
	var out reply
	if err := json.Unmarshal([]byte(body), &out); err != nil || head != "job1 200" || len(out.Results) != 2 {
		t.Fatalf("head %q, body %s, %v", head, body, err)
	}
}

func TestCutOffBatchIsNotAnAnswer(t *testing.T) {
	status, _ := answer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("  ")) }), "")
	if status != http.StatusServiceUnavailable {
		t.Fatal(status)
	}
}
