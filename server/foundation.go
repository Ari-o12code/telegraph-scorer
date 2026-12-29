package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"golang.org/x/sync/errgroup"
)

const release = "https://github.com/telegraphprotocol/telegraph-foundation/releases/download/minicheck-deberta-v3-large-512-with-ref-v1-with-training-base/"

// The files the engine needs, with the SHA-256 each must have.
var files = map[string]string{
	"foundation.json":        "ec915083f2861de46875bfafee1a9c93070d81d71a91cb22689a4adb4705b726",
	"foundation.onnx":        "d59b85650bd3a31f4b29e6c23693336bd5a30674dc6431ea86905b9274b4f46f",
	"foundation.onnx.data":   "fe6cc0ab8bd5edf2c83537f8578131bddb83376af55c04e84c50ca82c6ad761f",
	"head.safetensors":       "23ce7d5588acea643b4bb7f2f2aae0dd5821b1f219ceb4807793d931728c9aff",
	"foundation_engine.wasm": "95436331aebd81ba5db9c21aa77fdf338cafbe270d574dd1299ab98a82f369bf",
	"tokenizer.json":         "8bfb874b90f3b3ea9481289bf351eef77462f0935f526ea107f53789708cc5d4",
}

func matches(path, want string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	_, err = io.Copy(h, f)
	return err == nil && hex.EncodeToString(h.Sum(nil)) == want
}

func fetch(ctx context.Context, url, path, want string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", url, res.Status)
	}
	f, err := os.Create(path + ".part")
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), res.Body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("%s has SHA-256 %s, want %s", filepath.Base(path), got, want)
	}
	return os.Rename(path+".part", path)
}

// fetchFoundation downloads what is missing or damaged and checks every hash.
func fetchFoundation(ctx context.Context, dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	g, ctx := errgroup.WithContext(ctx)
	for name, want := range files {
		g.Go(func() error {
			path := filepath.Join(dir, name)
			if matches(path, want) {
				return nil
			}
			var err error
			for range 3 {
				if err = fetch(ctx, release+name, path, want); err == nil {
					return nil
				}
			}
			return err
		})
	}
	return g.Wait()
}
