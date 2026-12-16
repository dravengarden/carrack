package s3

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dravengarden/carrack/go/carrack-transfer/contract"
)

func TestDirectR2ClientDisablesAmbientProxyAndValidatesRange(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Range") != "bytes=2-4" {
			t.Errorf("unexpected range %q", request.Header.Get("Range"))
		}
		writer.Header().Set("Content-Length", "3")
		writer.Header().Set("Content-Range", "bytes 2-4/6")
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = io.WriteString(writer, "cde")
	}))
	defer server.Close()
	client, err := NewR2(Config{
		Endpoint: server.URL, Region: "auto",
		Credentials:        Credentials{AccessKeyID: "access", SecretAccessKey: "secret"},
		PayloadRoute:       contract.RouteDirectNoAmbientProxy,
		MaximumObjectBytes: 1024, MaximumConcurrency: 4,
		HTTPClient: server.Client(), Now: fixedNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	transport := client.httpClient.Transport.(*http.Transport)
	if transport.Proxy != nil {
		t.Fatal("direct R2 client inherited an ambient proxy")
	}
	response, err := client.GetRange(context.Background(), "bucket", "object", 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if string(body) != "cde" || response.TotalBytes != 6 {
		t.Fatalf("unexpected range result: %q %#v", body, response)
	}
	if err := client.Descriptor().ValidateActive(); err != nil {
		t.Fatalf("invalid R2 driver descriptor: %v", err)
	}
}

func TestRangeResponseFailsClosedOnDifferentTotal(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Length", "3")
		writer.Header().Set("Content-Range", "bytes 2-4/4")
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = fmt.Fprint(writer, "cde")
	}))
	defer server.Close()
	client, err := NewR2(Config{
		Endpoint: server.URL, Region: "auto",
		Credentials:        Credentials{AccessKeyID: "access", SecretAccessKey: "secret"},
		PayloadRoute:       contract.RouteDirectNoAmbientProxy,
		MaximumObjectBytes: 1024, MaximumConcurrency: 1,
		HTTPClient: server.Client(), Now: fixedNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetRange(context.Background(), "bucket", "object", 2, 3); err == nil {
		t.Fatal("invalid Content-Range total was accepted")
	}
}

func TestMaximumConcurrencyCoversOpenResponseBodies(t *testing.T) {
	entered := make(chan struct{}, 2)
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		entered <- struct{}{}
		writer.Header().Set("Content-Length", "1")
		writer.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(writer, "x")
	}))
	defer server.Close()
	client, err := NewR2(Config{
		Endpoint: server.URL, Region: "auto",
		Credentials:        Credentials{AccessKeyID: "access", SecretAccessKey: "secret"},
		PayloadRoute:       contract.RouteDirectNoAmbientProxy,
		MaximumObjectBytes: 1024, MaximumConcurrency: 1,
		HTTPClient: server.Client(), Now: fixedNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	first, err := client.Get(context.Background(), "bucket", "first")
	if err != nil {
		t.Fatal(err)
	}
	<-entered
	secondResult := make(chan *http.Response, 1)
	secondError := make(chan error, 1)
	go func() {
		response, getErr := client.Get(context.Background(), "bucket", "second")
		secondResult <- response
		secondError <- getErr
	}()
	select {
	case <-entered:
		t.Fatal("second request bypassed the configured concurrency limit")
	case <-time.After(50 * time.Millisecond):
	}
	if err := first.Body.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("second request did not start after the first body closed")
	}
	if err := <-secondError; err != nil {
		t.Fatal(err)
	}
	second := <-secondResult
	if err := second.Body.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSingleConcurrencyImmutableConflictReleasesBeforeReadback(t *testing.T) {
	body := []byte("immutable")
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.Method {
		case http.MethodPut:
			writer.WriteHeader(http.StatusPreconditionFailed)
		case http.MethodGet:
			writer.Header().Set("Content-Length", fmt.Sprint(len(body)))
			writer.WriteHeader(http.StatusOK)
			_, _ = writer.Write(body)
		default:
			writer.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	client, err := NewR2(Config{
		Endpoint: server.URL, Region: "auto",
		Credentials:        Credentials{AccessKeyID: "access", SecretAccessKey: "secret"},
		PayloadRoute:       contract.RouteDirectNoAmbientProxy,
		MaximumObjectBytes: 1024, MaximumConcurrency: 1,
		HTTPClient: server.Client(), Now: fixedNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := client.PutBytes(ctx, "bucket", "object", body, hex.EncodeToString(digest[:])); err != nil {
		t.Fatal(err)
	}
}

func TestEnvironmentR2ConstructorRejectsAnotherS3Provider(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "access")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
	if _, err := NewR2FromEnvironment("https://s3.amazonaws.com"); err == nil {
		t.Fatal("non-R2 endpoint was admitted as the Cloudflare R2 driver")
	}
}

func fixedNow() time.Time { return time.Unix(1_700_000_000, 0) }
