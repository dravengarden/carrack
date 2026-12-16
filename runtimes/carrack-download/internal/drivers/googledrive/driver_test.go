package googledrive

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dravengarden/carrack/runtimes/carrack-download/internal/download"
)

const testReference = "AbCdEfGhIjKlMnOp"

func TestOpenValidatesExactPartialResponse(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if got := request.Header.Get("Range"); got != "bytes=2-4" {
			t.Errorf("Range = %q, want bytes=2-4", got)
		}
		if request.URL.Query().Get("id") != testReference || request.URL.Query().Get("confirm") != "" {
			t.Errorf("unexpected query")
		}
		writer.Header().Set("Content-Type", "application/octet-stream")
		writer.Header().Set("Content-Range", "bytes 2-4/10")
		writer.Header().Set("Content-Length", "3")
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = io.WriteString(writer, "234")
	}))
	defer server.Close()

	driver := testDriver(server)
	response, err := driver.Open(context.Background(), testReference, download.ByteRange{Offset: 2, Length: 3})
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "234" || response.Offset != 2 || response.Length != 3 || response.Total != 10 {
		t.Fatalf("unexpected response: body=%q metadata=%+v", body, response)
	}
}

func TestOpenConfirmsLargeFileAndRefreshesSession(t *testing.T) {
	t.Parallel()
	var server *httptest.Server
	entryCalls := 0
	downloadCalls := 0
	server = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/uc":
			entryCalls++
			if request.URL.Query().Get("id") != testReference || request.URL.Query().Get("confirm") != "" {
				t.Errorf("unexpected entry query")
			}
			http.SetCookie(writer, &http.Cookie{Name: "download_warning", Value: "ready", Path: "/"})
			writer.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = fmt.Fprintf(writer, `<form action="%s/download" method="get">
				<input type="hidden" name="id" value="%s">
				<input type="hidden" name="export" value="download">
				<input type="hidden" name="confirm" value="t">
				<input type="hidden" name="uuid" value="session-token">
			</form>`, server.URL, testReference)
		case "/download":
			downloadCalls++
			query := request.URL.Query()
			if query.Get("id") != testReference || query.Get("confirm") != "t" {
				t.Errorf("unexpected confirmation query")
			}
			if downloadCalls == 2 {
				if query.Get("uuid") != "session-token" || request.Header.Get("Range") != "bytes=5-6" {
					t.Errorf("unexpected expired session request")
				}
				http.SetCookie(writer, &http.Cookie{Name: "download_warning", Value: "refreshed", Path: "/"})
				writer.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = fmt.Fprintf(writer, `<form action="%s/download" method="get">
					<input name="id" value="%s"><input name="export" value="download">
					<input name="confirm" value="t"><input name="uuid" value="refreshed-token">
				</form>`, server.URL, testReference)
				return
			}
			wantToken := "session-token"
			wantCookie := "ready"
			var start, end uint64
			var body string
			switch downloadCalls {
			case 1:
				start, end, body = 2, 4, "234"
			case 3:
				wantToken = "refreshed-token"
				wantCookie = "refreshed"
				start, end, body = 5, 6, "56"
			default:
				t.Errorf("unexpected download call %d", downloadCalls)
				http.Error(writer, "unexpected call", http.StatusInternalServerError)
				return
			}
			if query.Get("uuid") != wantToken {
				t.Errorf("uuid = %q, want %q", query.Get("uuid"), wantToken)
			}
			if cookie, err := request.Cookie("download_warning"); err != nil || cookie.Value != wantCookie {
				t.Errorf("confirmation cookie missing")
			}
			wantRange := fmt.Sprintf("bytes=%d-%d", start, end)
			if request.Header.Get("Range") != wantRange {
				t.Errorf("Range = %q, want %q", request.Header.Get("Range"), wantRange)
			}
			writer.Header().Set("Content-Type", "application/octet-stream")
			writer.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/10", start, end))
			writer.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
			writer.WriteHeader(http.StatusPartialContent)
			_, _ = io.WriteString(writer, body)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	driver := testDriverAt(server, server.URL+"/uc")
	for _, test := range []struct {
		requested download.ByteRange
		body      string
	}{
		{requested: download.ByteRange{Offset: 2, Length: 3}, body: "234"},
		{requested: download.ByteRange{Offset: 5, Length: 2}, body: "56"},
	} {
		response, err := driver.Open(context.Background(), testReference, test.requested)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if err := response.Body.Close(); err != nil {
			t.Fatal(err)
		}
		if string(body) != test.body {
			t.Fatalf("body = %q, want %q", body, test.body)
		}
	}
	if entryCalls != 1 || downloadCalls != 3 {
		t.Fatalf("calls = entry:%d download:%d, want entry:1 download:3", entryCalls, downloadCalls)
	}
}

func TestOpenRejectsUntrustedConfirmationAction(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(writer, `<form action="https://example.com/download" method="get">
			<input name="id" value="%s"><input name="export" value="download">
			<input name="confirm" value="t"><input name="uuid" value="session-token">
		</form>`, testReference)
	}))
	defer server.Close()

	_, err := testDriver(server).Open(context.Background(), testReference, download.ByteRange{Offset: 0, Length: 1})
	assertDriverError(t, err, download.ErrorProtocol, false)
}

func TestOpenClassifiesQuotaAfterConfirmation(t *testing.T) {
	t.Parallel()
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/download" {
			writer.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(writer, "<title>Google Drive - Quota exceeded</title>")
			return
		}
		writer.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(writer, `<form action="%s/download" method="get">
			<input name="id" value="%s"><input name="export" value="download">
			<input name="confirm" value="t"><input name="uuid" value="session-token">
		</form>`, server.URL, testReference)
	}))
	defer server.Close()

	_, err := testDriver(server).Open(context.Background(), testReference, download.ByteRange{Offset: 0, Length: 1})
	assertDriverError(t, err, download.ErrorQuotaExceeded, false)
	_, operation, _ := download.Classify(err)
	if operation != "google_drive.confirmed_quota" {
		t.Fatalf("operation = %q, want google_drive.confirmed_quota", operation)
	}
}

func TestInspectUsesOneByteRange(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if got := request.Header.Get("Range"); got != "bytes=0-0" {
			t.Errorf("Range = %q, want bytes=0-0", got)
		}
		writer.Header().Set("Content-Type", "application/zip")
		writer.Header().Set("Content-Range", "bytes 0-0/27599923259")
		writer.Header().Set("Content-Length", "1")
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = io.WriteString(writer, "P")
	}))
	defer server.Close()

	inspection, err := download.Inspect(context.Background(), testDriver(server), testReference)
	if err != nil {
		t.Fatal(err)
	}
	if inspection.Bytes != 27_599_923_259 || inspection.Driver != "google-drive" {
		t.Fatalf("unexpected inspection: %+v", inspection)
	}
}

func TestOpenClassifiesQuotaHTMLWithoutLeakingBody(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(writer, "<title>Google Drive - Quota exceeded</title><p>private marker</p>")
	}))
	defer server.Close()

	_, err := testDriver(server).Open(context.Background(), testReference, download.ByteRange{Offset: 0, Length: 1})
	assertDriverError(t, err, download.ErrorQuotaExceeded, false)
	if strings.Contains(err.Error(), "private marker") {
		t.Fatalf("error leaked response body: %v", err)
	}
}

func TestOpenClassifiesRetryableStatus(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		http.Error(writer, "upstream detail", http.StatusServiceUnavailable)
	}))
	defer server.Close()

	_, err := testDriver(server).Open(context.Background(), testReference, download.ByteRange{Offset: 0, Length: 1})
	assertDriverError(t, err, download.ErrorSourceUnavailable, true)
}

func TestOpenCancelsStalledErrorBody(t *testing.T) {
	t.Parallel()
	released := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusServiceUnavailable)
		writer.(http.Flusher).Flush()
		<-request.Context().Done()
		close(released)
	}))
	defer server.Close()

	driver := testDriver(server)
	driver.readIdleTimeout = 25 * time.Millisecond
	started := time.Now()
	_, err := driver.Open(context.Background(), testReference, download.ByteRange{Offset: 0, Length: 1})
	assertDriverError(t, err, download.ErrorSourceUnavailable, true)
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("stalled error body took %s", elapsed)
	}
	select {
	case <-released:
	case <-time.After(time.Second):
		t.Fatal("stalled request context was not canceled")
	}
}

func TestOpenRejectsMismatchedContentRange(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/octet-stream")
		writer.Header().Set("Content-Range", "bytes 3-5/10")
		writer.Header().Set("Content-Length", "3")
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = io.WriteString(writer, "345")
	}))
	defer server.Close()

	_, err := testDriver(server).Open(context.Background(), testReference, download.ByteRange{Offset: 2, Length: 3})
	assertDriverError(t, err, download.ErrorProtocol, false)
}

func TestOpenAcceptsExactFullResponseOnlyAtOffsetZero(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/octet-stream")
		writer.Header().Set("Content-Length", "3")
		_, _ = io.WriteString(writer, "all")
	}))
	defer server.Close()

	response, err := testDriver(server).Open(context.Background(), testReference, download.ByteRange{Offset: 0, Length: 3})
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.Total != 3 {
		t.Fatalf("total = %d, want 3", response.Total)
	}

	_, err = testDriver(server).Open(context.Background(), testReference, download.ByteRange{Offset: 1, Length: 3})
	assertDriverError(t, err, download.ErrorRangeUnsupported, false)
}

func TestValidateReferenceAndRedirectHosts(t *testing.T) {
	t.Parallel()
	driver := New()
	for _, reference := range []string{"short", "contains/slash", "contains space"} {
		if err := driver.ValidateReference(reference); err == nil {
			t.Fatalf("ValidateReference(%q) succeeded", reference)
		}
	}
	for _, host := range []string{"drive.google.com", "drive.usercontent.google.com", "googleusercontent.com"} {
		if !allowedGoogleHost(host) {
			t.Fatalf("allowedGoogleHost(%q) = false", host)
		}
	}
	for _, host := range []string{"google.com.attacker.example", "googleusercontent.com.attacker.example", "example.com"} {
		if allowedGoogleHost(host) {
			t.Fatalf("allowedGoogleHost(%q) = true", host)
		}
	}
}

func TestParseContentRange(t *testing.T) {
	t.Parallel()
	start, end, total, err := parseContentRange("bytes 10-19/100")
	if err != nil || start != 10 || end != 19 || total != 100 {
		t.Fatalf("parseContentRange() = %d %d %d %v", start, end, total, err)
	}
	for _, value := range []string{"", "items 0-1/2", "bytes */2", "bytes 2-1/2", "bytes 0-1/*"} {
		if start, end, total, err := parseContentRange(value); err == nil {
			t.Fatalf("parseContentRange(%q) unexpectedly succeeded: %d %d %d", value, start, end, total)
		}
	}
}

func testDriver(server *httptest.Server) *Driver {
	return testDriverAt(server, server.URL)
}

func testDriverAt(server *httptest.Server, endpoint string) *Driver {
	jar, err := cookiejar.New(nil)
	if err != nil {
		panic(err)
	}
	client := server.Client()
	client.Jar = jar
	return &Driver{
		endpoint:        endpoint,
		client:          client,
		readIdleTimeout: time.Second,
		sessions:        make(map[string]string),
	}
}

func assertDriverError(t *testing.T, err error, want download.ErrorCode, retryable bool) {
	t.Helper()
	if err == nil {
		t.Fatalf("error = nil, want %s", want)
	}
	code, operation, gotRetryable := download.Classify(err)
	if code != want || gotRetryable != retryable {
		t.Fatalf("classification = %s %s %v, want %s _ %v (%v)", code, operation, gotRetryable, want, retryable, err)
	}
}
