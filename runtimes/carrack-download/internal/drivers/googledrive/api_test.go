package googledrive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dravengarden/carrack/runtimes/carrack-download/internal/download"
)

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

type staticAccessToken string

func (token staticAccessToken) AccessToken(context.Context) (string, error) {
	return string(token), nil
}

func TestAPIDriverValidatesExactRange(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/drive/v3/files/"+testReference || request.URL.Query().Get("alt") != "media" ||
			request.URL.Query().Get("supportsAllDrives") != "true" {
			t.Errorf("unexpected request URL: %s", request.URL.RequestURI())
		}
		if request.Header.Get("Range") != "bytes=4-6" || request.Header.Get("Accept-Encoding") != "identity" {
			t.Errorf("unexpected request headers")
		}
		writer.Header().Set("Content-Type", "application/octet-stream")
		writer.Header().Set("Content-Range", "bytes 4-6/10")
		writer.Header().Set("Content-Length", "3")
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = io.WriteString(writer, "456")
	}))
	defer server.Close()
	endpoint, err := url.Parse(server.URL + "/drive/v3/files/")
	if err != nil {
		t.Fatal(err)
	}
	driver := &APIDriver{endpoint: endpoint, client: server.Client(), readIdleTimeout: time.Second}
	response, err := driver.Open(context.Background(), testReference, download.ByteRange{Offset: 4, Length: 3})
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "456" || response.Offset != 4 || response.Length != 3 || response.Total != 10 {
		t.Fatalf("unexpected response: body=%q metadata=%+v", body, response)
	}
}

func TestAPIDriverSupportsParallelRangeEngine(t *testing.T) {
	t.Parallel()
	const (
		rangeBytes       = 1024 * 1024
		rangeConcurrency = 3
	)
	pattern := []byte("google-drive-parallel-range-")
	data := bytes.Repeat(pattern, (4*rangeBytes+137)/len(pattern)+1)[:4*rangeBytes+137]
	gate := make(chan struct{})
	var gateOnce sync.Once
	var requestMu sync.Mutex
	activeRequests := 0
	maximumActive := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requestMu.Lock()
		activeRequests++
		if activeRequests > maximumActive {
			maximumActive = activeRequests
		}
		if activeRequests >= rangeConcurrency {
			gateOnce.Do(func() { close(gate) })
		}
		requestMu.Unlock()
		defer func() {
			requestMu.Lock()
			activeRequests--
			requestMu.Unlock()
		}()
		select {
		case <-gate:
		case <-request.Context().Done():
			return
		}
		http.ServeContent(writer, request, "object.bin", time.Time{}, bytes.NewReader(data))
	}))
	defer server.Close()
	endpoint, err := url.Parse(server.URL + "/drive/v3/files/")
	if err != nil {
		t.Fatal(err)
	}
	driver := &APIDriver{endpoint: endpoint, client: server.Client(), readIdleTimeout: time.Second}
	directory := t.TempDir()
	digest := sha256.Sum256(data)
	request := download.Request{
		Driver:                 driver,
		Reference:              testReference,
		Destination:            filepath.Join(directory, "data", "melt", "raw", "object.bin"),
		StateDirectory:         filepath.Join(directory, "state"),
		LogicalPath:            "/carrack/melt/raw/object.bin",
		ExpectedBytes:          uint64(len(data)),
		MaximumBytes:           uint64(len(data)),
		ExpectedSHA256:         hex.EncodeToString(digest[:]),
		MaximumAttempts:        3,
		InitialBackoff:         time.Millisecond,
		MaximumBackoff:         time.Millisecond,
		RangeConcurrency:       rangeConcurrency,
		RangeBytes:             rangeBytes,
		ParallelThresholdBytes: rangeBytes,
	}
	receipt, err := download.NewEngine().Fetch(context.Background(), request)
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}
	if receipt.Bytes != uint64(len(data)) || receipt.SHA256 != request.ExpectedSHA256 {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
	requestMu.Lock()
	observedMaximum := maximumActive
	requestMu.Unlock()
	if observedMaximum != rangeConcurrency {
		t.Fatalf("maximum active requests = %d, want %d", observedMaximum, rangeConcurrency)
	}
}

func TestOAuthRoundTripperPinsHostAndAddsBearer(t *testing.T) {
	t.Parallel()
	baseCalls := 0
	transport := &oauthRoundTripper{
		allowedHost: "www.googleapis.com",
		source:      staticAccessToken("access-token"),
		base: roundTripperFunc(func(request *http.Request) (*http.Response, error) {
			baseCalls++
			if request.Header.Get("Authorization") != "Bearer access-token" {
				t.Errorf("Authorization header missing")
			}
			return &http.Response{
				StatusCode: http.StatusPartialContent,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("x")),
				Request:    request,
			}, nil
		}),
	}
	request, err := http.NewRequest(http.MethodGet, "https://www.googleapis.com/drive/v3/files/id", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transport.RoundTrip(request); err != nil {
		t.Fatal(err)
	}
	untrusted, err := http.NewRequest(http.MethodGet, "https://example.com/file", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transport.RoundTrip(untrusted); err == nil {
		t.Fatal("untrusted host was accepted")
	}
	if baseCalls != 1 {
		t.Fatalf("base calls = %d, want 1", baseCalls)
	}
}

func TestAPIDriverClassifiesQuotaAndAccessWithoutBodyLeak(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name     string
		reason   string
		wantCode download.ErrorCode
	}{
		{name: "quota", reason: "downloadQuotaExceeded", wantCode: download.ErrorQuotaExceeded},
		{name: "access", reason: "appNotAuthorizedToFile", wantCode: download.ErrorSourceAccess},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				writer.Header().Set("Content-Type", "application/json")
				writer.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(writer, `{"error":{"code":403,"errors":[{"reason":"`+test.reason+`"}],"message":"private marker"}}`)
			}))
			defer server.Close()
			endpoint, err := url.Parse(server.URL + "/drive/v3/files/")
			if err != nil {
				t.Fatal(err)
			}
			driver := &APIDriver{endpoint: endpoint, client: server.Client(), readIdleTimeout: time.Second}
			_, err = driver.Open(context.Background(), testReference, download.ByteRange{Offset: 0, Length: 1})
			assertDriverError(t, err, test.wantCode, false)
			if strings.Contains(err.Error(), "private marker") {
				t.Fatalf("error leaked response body: %v", err)
			}
		})
	}
}

func TestOAuthTokenManagerRefreshesAndPersistsToken(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	clientFile := writeOAuthTestClient(t, directory)
	tokenFile := filepath.Join(directory, "token.json")
	expired := oauthToken{
		Schema:       oauthTokenSchema,
		AccessToken:  "expired-access",
		RefreshToken: "refresh-token",
		TokenType:    "Bearer",
		Scope:        driveFileScope,
		Expiry:       time.Now().Add(-time.Hour),
	}
	if err := writeOAuthToken(tokenFile, expired); err != nil {
		t.Fatal(err)
	}
	manager, err := newOAuthTokenManager(clientFile, tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	manager.client = &http.Client{Transport: roundTripperFunc(func(request *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Fatal(err)
		}
		values, err := url.ParseQuery(string(body))
		if err != nil {
			t.Fatal(err)
		}
		if values.Get("grant_type") != "refresh_token" || values.Get("refresh_token") != "refresh-token" {
			t.Errorf("unexpected refresh form")
		}
		return jsonResponse(request, `{"access_token":"fresh-access","expires_in":3600,"scope":"`+driveFileScope+`","token_type":"Bearer"}`), nil
	})}
	accessToken, err := manager.AccessToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if accessToken != "fresh-access" {
		t.Fatalf("access token = %q", accessToken)
	}
	persisted, err := loadOAuthToken(tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	if persisted.AccessToken != "fresh-access" || persisted.RefreshToken != "refresh-token" {
		t.Fatalf("unexpected persisted token")
	}
	info, err := os.Stat(tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("token mode = %o, want 600", info.Mode().Perm())
	}
}

func TestTokenResponseRejectsBroaderScope(t *testing.T) {
	t.Parallel()
	_, err := tokenFromResponse(oauthTokenResponse{
		AccessToken: "access-token",
		ExpiresIn:   3600,
		Scope:       driveFileScope + " openid",
		TokenType:   "Bearer",
	}, "refresh-token")
	assertDriverError(t, err, download.ErrorSourceAccess, false)
}

func TestAuthorizeUsesPickerPKCEAndWritesPrivateToken(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	clientFile := writeOAuthTestClient(t, directory)
	tokenFile := filepath.Join(directory, "token.json")
	var challenge string
	tokenClient := &http.Client{Transport: roundTripperFunc(func(request *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Fatal(err)
		}
		values, err := url.ParseQuery(string(body))
		if err != nil {
			t.Fatal(err)
		}
		verifier := values.Get("code_verifier")
		digest := sha256.Sum256([]byte(verifier))
		if verifier == "" || base64.RawURLEncoding.EncodeToString(digest[:]) != challenge ||
			values.Get("grant_type") != "authorization_code" || values.Get("code") != "authorization-code" {
			t.Errorf("invalid token exchange form")
		}
		return jsonResponse(request, `{"access_token":"access-token","expires_in":3600,"refresh_token":"refresh-token","scope":"`+driveFileScope+`","token_type":"Bearer"}`), nil
	})}
	callbackClient := &http.Client{Transport: &http.Transport{Proxy: nil}}
	receipt, err := Authorize(context.Background(), AuthorizationOptions{
		ClientFile:    clientFile,
		TokenFile:     tokenFile,
		PickFileIDs:   []string{testReference},
		ListenAddress: "127.0.0.1:0",
		tokenClient:   tokenClient,
		Prompt: func(raw string) error {
			authorization, err := url.Parse(raw)
			if err != nil {
				return err
			}
			query := authorization.Query()
			challenge = query.Get("code_challenge")
			if query.Get("scope") != driveFileScope || query.Get("trigger_onepick") != "true" ||
				query.Get("file_ids") != testReference || query.Get("code_challenge_method") != "S256" {
				t.Errorf("unexpected authorization query")
			}
			callback, err := url.Parse(query.Get("redirect_uri"))
			if err != nil {
				return err
			}
			callbackQuery := callback.Query()
			callbackQuery.Set("code", "authorization-code")
			callbackQuery.Set("picked_file_ids", testReference)
			callbackQuery.Set("state", query.Get("state"))
			callback.RawQuery = callbackQuery.Encode()
			go func() {
				response, requestErr := callbackClient.Get(callback.String())
				if requestErr == nil {
					_ = response.Body.Close()
				}
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if receipt.Schema != "carrack-google-drive-authorization/v1" || receipt.SelectedFiles != 1 || !receipt.TokenSaved {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
	if _, err := loadOAuthToken(tokenFile); err != nil {
		t.Fatal(err)
	}
}

func TestParsePickFileIDsDeduplicatesAndRejectsInvalid(t *testing.T) {
	t.Parallel()
	identifiers, err := ParsePickFileIDs(testReference + ", " + testReference)
	if err != nil {
		t.Fatal(err)
	}
	if len(identifiers) != 1 || identifiers[0] != testReference {
		t.Fatalf("unexpected identifiers: %v", identifiers)
	}
	if _, err := ParsePickFileIDs("contains/slash"); err == nil {
		t.Fatal("invalid file ID was accepted")
	}
}

func TestOAuthClientRejectsGroupReadableFile(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	clientFile := writeOAuthTestClient(t, directory)
	if err := os.Chmod(clientFile, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOAuthClient(clientFile); err == nil {
		t.Fatal("group-readable OAuth client file was accepted")
	}
}

func writeOAuthTestClient(t *testing.T, directory string) string {
	t.Helper()
	path := filepath.Join(directory, "client.json")
	document := `{"installed":{"client_id":"client.apps.googleusercontent.com","client_secret":"client-secret","auth_uri":"https://accounts.google.com/o/oauth2/auth","token_uri":"https://oauth2.googleapis.com/token","redirect_uris":["http://localhost"]}}`
	if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func jsonResponse(request *http.Request, body string) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    request,
	}
}
