// Command server answers Telegraph's batch scoring request with the
// VULNERABILITY_TRIAGE adapter on the released foundation and engine.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/aws/aws-lambda-go/lambdaurl"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/rs/zerolog"

	"github.com/telegraphprotocol/telegraph-wasm-baseline/pkg/wasm/remote"
	wasmrt "github.com/telegraphprotocol/telegraph-wasm-baseline/pkg/wasm/runtime"
)

const (
	foundationHash = "ec915083f2861de46875bfafee1a9c93070d81d71a91cb22689a4adb4705b726"
	engineHash     = "95436331aebd81ba5db9c21aa77fdf338cafbe270d574dd1299ab98a82f369bf"
	maxBody        = 1 << 20
	maxBatch       = 100
	maxTokens      = 512 // what the adapter was packaged for
	maxWaiting     = 8   // a batch can arrive twice after a reconnection
	maxCached      = 5000
	firstBeat      = 60 * time.Second
	beatEvery      = 10 * time.Second
	scoreLimit     = 25 * time.Minute
)

type scorer interface {
	ScoreTokens(ctx context.Context, ids []int64) (wasmrt.ModelScore, error)
	Identity() wasmrt.ScoreIdentity
}

type request struct {
	Batch []struct {
		Tokens []int64 `json:"tokens"`
	} `json:"batch"`
	AdapterHash    string `json:"adapter_hash"`
	FoundationHash string `json:"foundation_hash"`
	InputRoot      string `json:"input_root"`
}

type result struct {
	Score *uint32 `json:"score,omitempty"`
	Error string  `json:"error,omitempty"`
}

type reply struct {
	Results        []result `json:"results"`
	FoundationHash string   `json:"foundation_hash"`
	AdapterHash    string   `json:"adapter_hash"`
	TokenizerHash  string   `json:"tokenizer_hash"`
	InputRoot      string   `json:"input_root,omitempty"`
}

type server struct {
	open    func(context.Context) (scorer, error)
	hash    string // the adapter's keccak256, known before the model is loaded
	rt      scorer
	run     sync.Mutex
	waiting chan struct{}
	meter   *meter // nil outside Lambda
	ready   atomic.Bool
	mu      sync.Mutex
	cache   map[[32]byte]uint32
}

func newServer(hash string, open func(context.Context) (scorer, error)) *server {
	return &server{open: open, hash: hash, waiting: make(chan struct{}, maxWaiting), cache: map[[32]byte]uint32{}}
}

func key(ids []int64) [32]byte {
	b := make([]byte, 0, len(ids)*8)
	for _, id := range ids {
		b = binary.LittleEndian.AppendUint64(b, uint64(id))
	}
	return sha256.Sum256(b)
}

func (s *server) score(ctx context.Context, ids []int64) result {
	if len(ids) == 0 {
		return result{Error: "empty token list"}
	}
	k := key(ids)
	s.mu.Lock()
	bits, ok := s.cache[k]
	s.mu.Unlock()
	if !ok {
		v, err := s.rt.ScoreTokens(ctx, ids)
		if err != nil {
			log.Printf("score failed: %v", err)
			return result{Error: "input refused"}
		}
		bits = v.Bits()
		s.mu.Lock()
		if len(s.cache) < maxCached {
			s.cache[k] = bits
		}
		s.mu.Unlock()
	}
	return result{Score: &bits}
}

// other reports whether a request names a different hash than want.
func other(got, want string) bool {
	return got != "" && !strings.EqualFold(strings.TrimPrefix(got, "0x"), want)
}

func fail(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func (s *server) runnable(w http.ResponseWriter, r *http.Request) {
	var req request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&req); err != nil {
		var big *http.MaxBytesError
		if errors.As(err, &big) {
			fail(w, http.StatusRequestEntityTooLarge, "body over 1 MiB")
			return
		}
		fail(w, http.StatusBadRequest, "send JSON with a batch of token lists")
		return
	}
	if len(req.Batch) == 0 || len(req.Batch) > maxBatch {
		fail(w, http.StatusBadRequest, "batch must hold 1 to 100 items")
		return
	}
	for _, it := range req.Batch {
		if len(it.Tokens) > 8*maxTokens {
			fail(w, http.StatusBadRequest, "token list too long")
			return
		}
	}
	// Another adapter or foundation would be rejected anyway, so refuse before
	// spending any compute on it.
	if other(req.AdapterHash, s.hash) || other(req.FoundationHash, foundationHash) {
		fail(w, http.StatusConflict, "this endpoint runs another adapter or foundation")
		return
	}
	select {
	case s.waiting <- struct{}{}:
		defer func() { <-s.waiting }()
	default:
		fail(w, http.StatusServiceUnavailable, "busy, try again")
		return
	}
	release, ok := s.meter.reserve(context.WithoutCancel(r.Context()))
	if !ok {
		fail(w, http.StatusServiceUnavailable, "closed")
		return
	}
	defer release()

	// A batch can take minutes, longer than most proxies wait in silence.
	// Spaces before the JSON keep the connection open and are valid JSON.
	// They start only once the model is loaded, so a failed load still gets a 503.
	done, broken, loaded := make(chan reply, 1), make(chan error, 1), make(chan struct{})
	ctx, cancel := context.WithTimeout(r.Context(), scoreLimit)
	defer cancel()
	early := s.ready.Load()
	if early {
		close(loaded)
	}
	go func() {
		s.run.Lock()
		defer s.run.Unlock()
		if err := s.warm(ctx); err != nil {
			broken <- err
			return
		}
		if !early {
			close(loaded)
		}
		start, id := time.Now(), s.rt.Identity()
		out := reply{Results: make([]result, len(req.Batch)), FoundationHash: id.FoundationHash, AdapterHash: id.AdapterHash, TokenizerHash: id.TokenizerHash}
		tokens := make([][]int64, len(req.Batch))
		for i, it := range req.Batch {
			tokens[i] = it.Tokens
			out.Results[i] = s.score(ctx, it.Tokens)
			if ctx.Err() != nil {
				return // a cut-off run must not read as refused inputs
			}
		}
		if req.InputRoot != "" {
			out.InputRoot = remote.BatchInputRoot(tokens)
		}
		log.Printf("scored %d in %s", len(req.Batch), time.Since(start).Round(time.Millisecond))
		done <- out
	}()

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	begin := time.Now()
	beat := time.NewTimer(0)
	<-beat.C
	defer beat.Stop()
	for {
		select {
		case out := <-done:
			_ = json.NewEncoder(w).Encode(out)
			return
		case err := <-broken:
			log.Printf("model not loaded: %v", err)
			fail(w, http.StatusServiceUnavailable, "model not loaded, try again")
			return
		case <-ctx.Done():
			return
		case <-loaded:
			loaded = nil
			beat.Reset(max(0, firstBeat-time.Since(begin)))
		case <-beat.C:
			_, _ = w.Write([]byte(" "))
			_ = http.NewResponseController(w).Flush()
			beat.Reset(beatEvery)
		}
	}
}

// warm loads the model once. The caller holds s.run.
func (s *server) warm(ctx context.Context) error {
	if s.rt != nil {
		return nil
	}
	rt, err := s.open(ctx)
	if err != nil {
		return err
	}
	s.rt = rt
	s.ready.Store(true)
	return nil
}

// load gets the model ready before the first request.
func (s *server) load(ctx context.Context) error {
	s.run.Lock()
	defer s.run.Unlock()
	return s.warm(ctx)
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /runnable", s.runnable)
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "adapter_hash": s.hash})
	})
	return s.meter.wrap(mux)
}

func load(ctx context.Context, pkg []byte, dir string, lanes int) (*wasmrt.LoRARuntime, error) {
	h, _, err := wasmrt.ParseLoRAHeader(pkg)
	if err != nil {
		return nil, fmt.Errorf("not an adapter package: %w", err)
	}
	for k, v := range map[string]string{
		"FOUNDATION_MODEL_PATH": dir + "/foundation.json", "FOUNDATION_MODEL_HASH": foundationHash,
		"FOUNDATION_MODEL_VERSION":    "minicheck-deberta-v3-large",
		"FOUNDATION_ENGINE_WASM_PATH": dir + "/foundation_engine.wasm", "FOUNDATION_ENGINE_WASM_HASH": engineHash,
	} {
		if err := os.Setenv(k, v); err != nil {
			return nil, err
		}
	}
	cfg, err := wasmrt.FoundationConfigFromEnv("")
	if err != nil {
		return nil, err
	}
	cfg.TokenizerSH, cfg.Lanes = h.TokenizerHash, lanes
	f, err := wasmrt.LoadFoundation(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return wasmrt.NewLoRARuntime(ctx, f, pkg, "")
}

func main() {
	pkgPath := flag.String("package", "adapter/VULNERABILITY_TRIAGE.safetensors", "adapter package")
	dir := flag.String("foundation", "foundation", "folder for the foundation files, filled when missing")
	listen := flag.String("listen", "127.0.0.1:8080", "listen address")
	lanes := flag.Int("lanes", max(1, runtime.NumCPU()/2), "engine threads")
	address := flag.String("connect", "", "public address to connect to, instead of listening")
	keyPath := flag.String("key", "key", "file with the key for -connect")
	test := flag.Bool("check", false, "score the built-in samples, through -connect if given, and stop")
	flag.Parse()
	zerolog.SetGlobalLevel(zerolog.WarnLevel)
	onLambda := os.Getenv("AWS_LAMBDA_RUNTIME_API") != ""
	if onLambda {
		*dir, *lanes = "/tmp/foundation", runtime.NumCPU()
	}
	pkg, err := os.ReadFile(*pkgPath)
	if err != nil {
		log.Fatal(err)
	}
	s := newServer(hex.EncodeToString(crypto.Keccak256(pkg)), func(ctx context.Context) (scorer, error) {
		fetchCtx, cancel := ctx, context.CancelFunc(func() {})
		if onLambda { // an invocation has a time limit of its own
			fetchCtx, cancel = context.WithTimeout(ctx, 4*time.Minute)
		}
		defer cancel()
		if err := fetchFoundation(fetchCtx, *dir); err != nil {
			return nil, err
		}
		return load(context.WithoutCancel(ctx), pkg, *dir, *lanes)
	})
	log.Printf("adapter %s, %d threads", s.hash, *lanes)
	if onLambda {
		if s.meter, err = lambdaMeter(); err != nil {
			log.Fatal(err)
		}
		lambdaurl.Start(s.routes())
		return
	}
	stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if *test {
		do := func(ctx context.Context, body []byte) (int, []byte, error) {
			return post(ctx, strings.TrimRight(*address, "/")+"/runnable", body)
		}
		if *address == "" {
			if err := s.load(stop); err != nil {
				log.Fatal(err)
			}
			do = func(_ context.Context, body []byte) (int, []byte, error) {
				status, out := answer(s.routes(), string(body))
				return status, out, nil
			}
		}
		if err := check(stop, do); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *address != "" {
		secret, err := os.ReadFile(*keyPath)
		if err != nil {
			log.Fatal(err)
		}
		if err := s.load(stop); err != nil {
			log.Fatal(err)
		}
		s.connect(stop, strings.TrimRight(*address, "/"), strings.TrimSpace(string(secret)))
		return
	}
	srv := &http.Server{Addr: *listen, Handler: s.routes(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10}
	go func() {
		<-stop.Done()
		ctx, c := context.WithTimeout(context.Background(), 10*time.Second)
		defer c()
		_ = srv.Shutdown(ctx)
	}()
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
