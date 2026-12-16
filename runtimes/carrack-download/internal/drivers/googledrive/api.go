package googledrive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dravengarden/carrack/go/carrack-transfer/contract"
	"github.com/dravengarden/carrack/runtimes/carrack-download/internal/download"
)

const defaultAPIEndpoint = "https://www.googleapis.com/drive/v3/files/"

// APIDriver downloads one Google Picker-authorized file through the official
// Drive API. It never copies files into the user's Drive or lists adjacent
// content.
type APIDriver struct {
	endpoint        *url.URL
	client          *http.Client
	readIdleTimeout time.Duration
}

type accessTokenSource interface {
	AccessToken(context.Context) (string, error)
}

type oauthRoundTripper struct {
	base        http.RoundTripper
	source      accessTokenSource
	allowedHost string
}

type driveAPIErrorEnvelope struct {
	Error struct {
		Code   int `json:"code"`
		Errors []struct {
			Reason string `json:"reason"`
		} `json:"errors"`
		Status string `json:"status"`
	} `json:"error"`
}

// NewAPI creates an authenticated exact-range driver from owner-only OAuth
// client and token files.
func NewAPI(clientFile, tokenFile string) (*APIDriver, error) {
	tokens, err := newOAuthTokenManager(clientFile, tokenFile)
	if err != nil {
		return nil, err
	}
	endpoint, err := url.Parse(defaultAPIEndpoint)
	if err != nil {
		return nil, download.NewError(download.ErrorProtocol, "google_drive_api.endpoint", false, err)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyFromEnvironment
	transport.ResponseHeaderTimeout = 45 * time.Second
	transport.TLSHandshakeTimeout = 15 * time.Second
	transport.MaxResponseHeaderBytes = 1 << 20
	client := &http.Client{
		Transport: &oauthRoundTripper{
			base:        transport,
			source:      tokens,
			allowedHost: endpoint.Hostname(),
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("Drive API redirect rejected")
		},
	}
	return &APIDriver{
		endpoint:        endpoint,
		client:          client,
		readIdleTimeout: defaultReadIdleTimeout,
	}, nil
}

func (d *APIDriver) Name() string {
	return "google-drive-api"
}

func APIDescriptor() contract.DriverDescriptor {
	return download.ReadOnlyDriverDescriptor(
		"google-drive-api", "google-drive-api/v1", "google-drive-api",
		"drive-file-oauth/v1", contract.RouteReviewedProxyEnvironment,
		^uint64(0)>>1, download.MaximumRangeConcurrency, false,
	)
}

func (d *APIDriver) Descriptor() contract.DriverDescriptor {
	return APIDescriptor()
}

func (d *APIDriver) ValidateReference(reference string) error {
	return validateReference(reference, "google_drive_api.reference")
}

func (d *APIDriver) Open(
	ctx context.Context,
	reference string,
	requested download.ByteRange,
) (*download.OpenResponse, error) {
	if err := d.ValidateReference(reference); err != nil {
		return nil, err
	}
	if requested.Length == 0 || requested.Offset > ^uint64(0)-(requested.Length-1) {
		return nil, download.NewError(download.ErrorInvalidRequest, "google_drive_api.range", false, nil)
	}
	response, err := d.request(ctx, reference, requested)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusPartialContent {
		defer response.Body.Close()
		return nil, classifyDriveAPIError(response)
	}
	if isHTML(response.Header.Get("Content-Type")) {
		_ = response.Body.Close()
		return nil, download.NewError(download.ErrorProtocol, "google_drive_api.html", false, nil)
	}
	offset, length, total, err := responseRange(response, requested, "google_drive_api")
	if err != nil {
		_ = response.Body.Close()
		return nil, err
	}
	return &download.OpenResponse{
		Body:   response.Body,
		Offset: offset,
		Length: length,
		Total:  total,
	}, nil
}

func (d *APIDriver) request(
	ctx context.Context,
	reference string,
	requested download.ByteRange,
) (*http.Response, error) {
	endpoint := *d.endpoint
	endpoint.Path = strings.TrimSuffix(endpoint.Path, "/") + "/" + url.PathEscape(reference)
	query := endpoint.Query()
	query.Set("alt", "media")
	query.Set("supportsAllDrives", "true")
	endpoint.RawQuery = query.Encode()

	requestContext, cancel := context.WithCancel(ctx)
	request, err := http.NewRequestWithContext(requestContext, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		cancel()
		return nil, download.NewError(download.ErrorInvalidRequest, "google_drive_api.request", false, err)
	}
	end := requested.Offset + requested.Length - 1
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", requested.Offset, end))
	request.Header.Set("User-Agent", "carrack-download/1")
	response, err := d.client.Do(request)
	if err != nil {
		cancel()
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			return nil, download.NewError(download.ErrorCanceled, "google_drive_api.request", false, err)
		}
		code, operation, retryable := download.Classify(err)
		if code != download.ErrorLocalIO {
			return nil, download.NewError(code, operation, retryable, err)
		}
		return nil, download.NewError(download.ErrorSourceUnavailable, "google_drive_api.request", true, err)
	}
	response.Body = newIdleBody(response.Body, cancel, d.readIdleTimeout)
	return response, nil
}

func (t *oauthRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Scheme != "https" || !strings.EqualFold(request.URL.Hostname(), t.allowedHost) {
		return nil, download.NewError(download.ErrorProtocol, "google_drive_api.host", false, nil)
	}
	accessToken, err := t.source.AccessToken(request.Context())
	if err != nil {
		return nil, err
	}
	cloned := request.Clone(request.Context())
	cloned.Header = request.Header.Clone()
	cloned.Header.Set("Authorization", "Bearer "+accessToken)
	return t.base.RoundTrip(cloned)
}

func classifyDriveAPIError(response *http.Response) error {
	body, readErr := io.ReadAll(io.LimitReader(response.Body, maximumErrorBodyBytes+1))
	if readErr != nil || len(body) > maximumErrorBodyBytes {
		return download.NewError(download.ErrorSourceUnavailable, "google_drive_api.error_read", true, readErr)
	}
	var envelope driveAPIErrorEnvelope
	_ = json.Unmarshal(body, &envelope)
	reasons := make(map[string]struct{}, len(envelope.Error.Errors))
	for _, item := range envelope.Error.Errors {
		reasons[strings.ToLower(item.Reason)] = struct{}{}
	}
	if _, found := reasons["downloadquotaexceeded"]; found || quotaMessage(body) {
		return download.NewError(download.ErrorQuotaExceeded, "google_drive_api.quota", false, nil)
	}
	for _, reason := range []string{"dailylimitexceeded", "ratelimitexceeded", "userratelimitexceeded"} {
		if _, found := reasons[reason]; found {
			return download.NewError(download.ErrorSourceUnavailable, "google_drive_api.rate_limit", true, nil)
		}
	}
	for _, reason := range []string{"appnotauthorizedtofile", "autherror", "insufficientfilepermissions"} {
		if _, found := reasons[reason]; found {
			return download.NewError(download.ErrorSourceAccess, "google_drive_api.access", false, nil)
		}
	}
	if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
		return download.NewError(download.ErrorSourceAccess, "google_drive_api.access", false, nil)
	}
	retryable := response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500
	return download.NewError(download.ErrorSourceUnavailable, "google_drive_api.status", retryable, nil)
}
