package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

var awsClient = &http.Client{Timeout: 5 * time.Second}

func endpoint(service string, override string) string {
	if u := os.Getenv(override); u != "" {
		return u
	}
	return "https://" + service + "." + os.Getenv("AWS_REGION") + ".amazonaws.com"
}

// awsCall signs one request with the function's own role and decodes the reply.
func awsCall(ctx context.Context, service, method, url, target string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if target != "" {
		req.Header.Set("Content-Type", "application/x-amz-json-1.0")
		req.Header.Set("X-Amz-Target", target)
	}
	sum := sha256.Sum256(body)
	creds := aws.Credentials{AccessKeyID: os.Getenv("AWS_ACCESS_KEY_ID"), SecretAccessKey: os.Getenv("AWS_SECRET_ACCESS_KEY"), SessionToken: os.Getenv("AWS_SESSION_TOKEN")}
	if err := v4.NewSigner().SignHTTP(ctx, creds, req, hex.EncodeToString(sum[:]), service, os.Getenv("AWS_REGION"), time.Now()); err != nil {
		return err
	}
	res, err := awsClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s: %.200s", service, res.Status, b)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

type number struct {
	N string `json:"N"`
}

func addUsage(table string) func(context.Context, usage) (usage, error) {
	return func(ctx context.Context, u usage) (usage, error) {
		var out struct{ Attributes map[string]number }
		err := awsCall(ctx, "dynamodb", http.MethodPost, endpoint("dynamodb", "AWS_ENDPOINT_URL_DYNAMODB"), "DynamoDB_20120810.UpdateItem", map[string]any{
			"TableName":                 table,
			"Key":                       map[string]any{"id": map[string]string{"S": "total"}},
			"UpdateExpression":          "ADD run_ms :r, requests :n",
			"ExpressionAttributeValues": map[string]number{":r": {strconv.FormatInt(u.run.Milliseconds(), 10)}, ":n": {strconv.FormatInt(u.requests, 10)}},
			"ReturnValues":              "ALL_NEW",
		}, &out)
		if err != nil {
			return usage{}, err
		}
		ms, err1 := strconv.ParseInt(out.Attributes["run_ms"].N, 10, 64)
		n, err2 := strconv.ParseInt(out.Attributes["requests"].N, 10, 64)
		if err1 != nil || err2 != nil {
			return usage{}, fmt.Errorf("unreadable total: %v", out.Attributes)
		}
		return usage{time.Duration(ms) * time.Millisecond, n}, nil
	}
}

// shutOff sets this function's concurrency to zero, which AWS documents as the
// way to deactivate a function URL.
func shutOff(function string) func(context.Context) error {
	return func(ctx context.Context) error {
		return awsCall(ctx, "lambda", http.MethodPut, endpoint("lambda", "AWS_ENDPOINT_URL_LAMBDA")+"/2017-10-31/functions/"+function+"/concurrency", "",
			map[string]int{"ReservedConcurrentExecutions": 0}, nil)
	}
}

func envInt(name string) (int64, error) {
	n, err := strconv.ParseInt(os.Getenv(name), 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%s must be a positive number", name)
	}
	return n, nil
}

// lambdaMeter reads the limits deploy.sh set. Without them the function won't start.
func lambdaMeter() (*meter, error) {
	v := map[string]int64{}
	for _, k := range []string{"MAX_GB_SECONDS", "MAX_REQUESTS", "TIMEOUT_SECONDS", "AWS_LAMBDA_FUNCTION_MEMORY_SIZE"} {
		n, err := envInt(k)
		if err != nil {
			return nil, err
		}
		v[k] = n
	}
	table := os.Getenv("USAGE_TABLE")
	if table == "" {
		return nil, fmt.Errorf("USAGE_TABLE is not set")
	}
	run := time.Duration(v["MAX_GB_SECONDS"]*1024/v["AWS_LAMBDA_FUNCTION_MEMORY_SIZE"]) * time.Second
	return newMeter(usage{run, v["MAX_REQUESTS"]}, time.Duration(v["TIMEOUT_SECONDS"])*time.Second, addUsage(table), shutOff(os.Getenv("AWS_LAMBDA_FUNCTION_NAME"))), nil
}
