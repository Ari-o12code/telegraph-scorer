package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// 30 texts, as many as the network's own check sends, with the scores they get
// on Linux x86-64. The network compares scores bit for bit.
//
//go:embed samples.json
var samples []byte

// check scores the samples with do and compares every bit.
func check(ctx context.Context, do func(context.Context, []byte) (int, []byte, error)) error {
	var in struct {
		Batch  []struct{ Tokens []int64 } `json:"batch"`
		Scores []uint32                   `json:"scores"`
	}
	if err := json.Unmarshal(samples, &in); err != nil {
		return err
	}
	type item struct {
		Tokens []int64 `json:"tokens"`
	}
	batch := make([]item, len(in.Batch))
	for i, b := range in.Batch {
		batch[i].Tokens = b.Tokens
	}
	body, err := json.Marshal(map[string]any{"batch": batch})
	if err != nil {
		return err
	}
	start := time.Now()
	status, out, err := do(ctx, body)
	if err != nil {
		return err
	}
	var got reply
	if err := json.Unmarshal(out, &got); err != nil || status != http.StatusOK || len(got.Results) != len(in.Scores) {
		return fmt.Errorf("answer %d: %.200s", status, out)
	}
	for i, r := range got.Results {
		if r.Score == nil || *r.Score != in.Scores[i] {
			return fmt.Errorf("text %d does not get the expected score", i+1)
		}
	}
	fmt.Printf("All %d scores match exactly. Time: %s.\n", len(in.Scores), time.Since(start).Round(time.Second))
	return nil
}

func post(ctx context.Context, url string, body []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = res.Body.Close() }()
	out, err := io.ReadAll(io.LimitReader(res.Body, maxBody))
	return res.StatusCode, out, err
}
