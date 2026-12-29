package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/coder/websocket"
)

const (
	pingEvery = 20 * time.Second
	maxDelay  = 30 * time.Second
)

var errKey = errors.New("the public address refused the key")

// connect keeps one outgoing connection to the public address and answers the
// batches that arrive on it. Nothing listens on this machine.
func (s *server) connect(ctx context.Context, address, key string) {
	delay := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := s.session(ctx, address, key)
		if ctx.Err() != nil {
			return
		}
		log.Printf("disconnected: %v", err)
		if time.Since(start) > time.Minute {
			delay = time.Second
		}
		select {
		case <-ctx.Done():
		case <-time.After(delay):
		}
		delay = min(2*delay, maxDelay)
	}
}

func (s *server) session(ctx context.Context, address, key string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	dial, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	ws, res, err := websocket.Dial(dial, address+"/connect", &websocket.DialOptions{HTTPHeader: http.Header{
		"Authorization": {"Bearer " + key}, "X-Adapter-Hash": {s.hash},
	}})
	if err != nil {
		if res != nil && res.StatusCode == http.StatusUnauthorized {
			return errKey
		}
		return err
	}
	defer func() { _ = ws.CloseNow() }()
	ws.SetReadLimit(maxBody + 1024)
	log.Printf("connected to %s", address)

	// The far side answers "ping" with "pong". Three missed answers mean the
	// connection is gone, for example after a network change.
	lost := time.AfterFunc(3*pingEvery, cancel)
	defer lost.Stop()
	go func() {
		tick := time.NewTicker(pingEvery)
		defer tick.Stop()
		for {
			if send(ctx, ws, "ping") != nil {
				cancel()
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	routes := s.routes()
	for {
		_, msg, err := ws.Read(ctx)
		if err != nil {
			return err
		}
		if string(msg) == "pong" {
			lost.Reset(3 * pingEvery)
			continue
		}
		id, body, ok := strings.Cut(string(msg), "\n")
		if !ok {
			continue
		}
		go func() {
			// The batch finishes even if the connection drops. It is sent again
			// after the next connection and then answered from the cache.
			status, out := answer(routes, body)
			if err := send(ctx, ws, fmt.Sprintf("%s %d\n%s", id, status, out)); err != nil {
				log.Printf("answer not sent: %v", err)
			}
		}()
	}
}

func send(ctx context.Context, ws *websocket.Conn, msg string) error {
	ctx, cancel := context.WithTimeout(ctx, pingEvery)
	defer cancel()
	return ws.Write(ctx, websocket.MessageText, []byte(msg))
}

func answer(h http.Handler, body string) (int, []byte) {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/runnable", strings.NewReader(body)))
	out := bytes.TrimSpace(w.Body.Bytes())
	if len(out) == 0 {
		return http.StatusServiceUnavailable, []byte(`{"error":"batch not finished, try again"}`)
	}
	return w.Code, out
}
