// Package googledrive adapts public Google Drive file downloads to Carrack's
// exact finite byte-range contract.
package googledrive

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dravengarden/carrack/go/carrack-transfer/contract"
	"github.com/dravengarden/carrack/runtimes/carrack-download/internal/download"
)

const (
	defaultEndpoint        = "https://drive.google.com/uc"
	defaultReadIdleTimeout = 2 * time.Minute
	maximumErrorBodyBytes  = 64 * 1024
)

// Driver downloads one explicitly supplied public Google Drive file ID. It
// never lists folders or discovers adjacent files.
type Driver struct {
	endpoint        string
	client          *http.Client
	readIdleTimeout time.Duration
	sessionMu       sync.Mutex
	sessions        map[string]string
}

func New() *Driver {
	jar, _ := cookiejar.New(nil)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyFromEnvironment
	transport.ResponseHeaderTimeout = 45 * time.Second
	transport.TLSHandshakeTimeout = 15 * time.Second
	transport.MaxResponseHeaderBytes = 1 << 20
	client := &http.Client{
		Transport: transport,
		Jar:       jar,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if len(via) >= 10 || request.URL.Scheme != "https" || !allowedGoogleHost(request.URL.Hostname()) {
				return errors.New("redirect rejected")
			}
			return nil
		},
	}
	return &Driver{
		endpoint:        defaultEndpoint,
		client:          client,
		readIdleTimeout: defaultReadIdleTimeout,
		sessions:        make(map[string]string),
	}
}

func (d *Driver) Name() string {
	return "google-drive"
}

func PublicDescriptor() contract.DriverDescriptor {
	return download.ReadOnlyDriverDescriptor(
		"google-drive", "google-drive-browser/v1", "google-drive-download",
		"browser-confirmation/v1", contract.RouteReviewedProxyEnvironment,
		^uint64(0)>>1, 1, false,
	)
}

func (d *Driver) Descriptor() contract.DriverDescriptor {
	return PublicDescriptor()
}

func (d *Driver) ValidateReference(reference string) error {
	return validateReference(reference, "google_drive.reference")
}

func validateReference(reference, operation string) error {
	if len(reference) < 10 || len(reference) > 256 {
		return download.NewError(download.ErrorInvalidRequest, operation, false, nil)
	}
	for _, character := range reference {
		if (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || character == '-' || character == '_' {
			continue
		}
		return download.NewError(download.ErrorInvalidRequest, operation, false, nil)
	}
	return nil
}

func (d *Driver) Open(ctx context.Context, reference string, requested download.ByteRange) (*download.OpenResponse, error) {
	if err := d.ValidateReference(reference); err != nil {
		return nil, err
	}
	if requested.Length == 0 || requested.Offset > ^uint64(0)-(requested.Length-1) {
		return nil, download.NewError(download.ErrorInvalidRequest, "google_drive.range", false, nil)
	}

	endpoint, found := d.session(reference)
	quotaOperation := "google_drive.confirmed_quota"
	if !found {
		var err error
		endpoint, err = d.entrypoint(reference)
		if err != nil {
			return nil, err
		}
		quotaOperation = "google_drive.quota"
	}
	response, err := d.request(ctx, endpoint, requested)
	if err != nil {
		return nil, err
	}
	if !isHTML(response.Header.Get("Content-Type")) {
		opened, err := validateDownloadResponse(response, requested, quotaOperation)
		if err == nil {
			d.rememberSession(reference, response.Request.URL)
		}
		return opened, err
	}

	confirmation, err := d.confirmation(response, reference, quotaOperation)
	if err != nil {
		return nil, err
	}
	response, err = d.request(ctx, confirmation, requested)
	if err != nil {
		return nil, err
	}
	opened, err := validateDownloadResponse(response, requested, "google_drive.confirmed_quota")
	if err == nil {
		d.rememberSession(reference, response.Request.URL)
	}
	return opened, err
}

func (d *Driver) entrypoint(reference string) (*url.URL, error) {
	endpoint, err := url.Parse(d.endpoint)
	if err != nil {
		return nil, download.NewError(download.ErrorProtocol, "google_drive.endpoint", false, err)
	}
	query := endpoint.Query()
	query.Set("id", reference)
	query.Set("export", "download")
	endpoint.RawQuery = query.Encode()
	return endpoint, nil
}

func (d *Driver) request(
	ctx context.Context,
	endpoint *url.URL,
	requested download.ByteRange,
) (*http.Response, error) {
	requestContext, cancel := context.WithCancel(ctx)
	httpRequest, err := http.NewRequestWithContext(requestContext, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		cancel()
		return nil, download.NewError(download.ErrorInvalidRequest, "google_drive.request", false, err)
	}
	end := requested.Offset + requested.Length - 1
	httpRequest.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", requested.Offset, end))
	httpRequest.Header.Set("Accept-Encoding", "identity")
	httpRequest.Header.Set("User-Agent", "carrack-download/1")

	response, err := d.client.Do(httpRequest)
	if err != nil {
		cancel()
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			return nil, download.NewError(download.ErrorCanceled, "google_drive.request", false, err)
		}
		return nil, download.NewError(download.ErrorSourceUnavailable, "google_drive.request", true, err)
	}
	response.Body = newIdleBody(response.Body, cancel, d.readIdleTimeout)

	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusPartialContent {
		defer response.Body.Close()
		return nil, classifyHTTPError(response)
	}
	return response, nil
}

func validateDownloadResponse(
	response *http.Response,
	requested download.ByteRange,
	quotaOperation string,
) (*download.OpenResponse, error) {
	if isHTML(response.Header.Get("Content-Type")) {
		defer response.Body.Close()
		return nil, classifyHTMLResponse(response.Body, quotaOperation)
	}
	offset, length, total, err := responseRange(response, requested, "google_drive")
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

func (d *Driver) confirmation(
	response *http.Response,
	reference string,
	quotaOperation string,
) (*url.URL, error) {
	defer response.Body.Close()
	content, err := io.ReadAll(io.LimitReader(response.Body, maximumErrorBodyBytes+1))
	if err != nil {
		return nil, download.NewError(download.ErrorSourceUnavailable, "google_drive.confirmation_read", true, err)
	}
	if len(content) > maximumErrorBodyBytes {
		return nil, download.NewError(download.ErrorProtocol, "google_drive.confirmation_size", false, nil)
	}
	if quotaMessage(content) {
		return nil, download.NewError(download.ErrorQuotaExceeded, quotaOperation, false, nil)
	}
	confirmation, found, err := parseConfirmationForm(content, response.Request.URL, reference)
	if err != nil {
		return nil, download.NewError(download.ErrorProtocol, "google_drive.confirmation", false, err)
	}
	if !found || !d.allowedConfirmationURL(confirmation) {
		return nil, download.NewError(download.ErrorProtocol, "google_drive.confirmation", false, nil)
	}
	return confirmation, nil
}

func (d *Driver) allowedConfirmationURL(candidate *url.URL) bool {
	if candidate == nil {
		return false
	}
	configured, err := url.Parse(d.endpoint)
	if err == nil && candidate.Scheme == configured.Scheme &&
		strings.EqualFold(candidate.Host, configured.Host) {
		return true
	}
	return candidate.Scheme == "https" && allowedGoogleHost(candidate.Hostname())
}

func (d *Driver) session(reference string) (*url.URL, bool) {
	d.sessionMu.Lock()
	defer d.sessionMu.Unlock()
	encoded, found := d.sessions[reference]
	if !found {
		return nil, false
	}
	endpoint, err := url.Parse(encoded)
	if err != nil {
		delete(d.sessions, reference)
		return nil, false
	}
	return endpoint, true
}

func (d *Driver) rememberSession(reference string, endpoint *url.URL) {
	if endpoint == nil {
		return
	}
	d.sessionMu.Lock()
	defer d.sessionMu.Unlock()
	if d.sessions == nil {
		d.sessions = make(map[string]string)
	}
	d.sessions[reference] = endpoint.String()
}

func responseRange(
	response *http.Response,
	requested download.ByteRange,
	operationPrefix string,
) (uint64, uint64, uint64, error) {
	if response.StatusCode == http.StatusPartialContent {
		start, end, total, err := parseContentRange(response.Header.Get("Content-Range"))
		if err != nil || start != requested.Offset || end < start {
			return 0, 0, 0, download.NewError(download.ErrorProtocol, operationPrefix+".content_range", false, err)
		}
		length := end - start + 1
		if length != requested.Length || total < end+1 {
			return 0, 0, 0, download.NewError(download.ErrorProtocol, operationPrefix+".content_range", false, nil)
		}
		if response.ContentLength >= 0 && uint64(response.ContentLength) != length {
			return 0, 0, 0, download.NewError(download.ErrorProtocol, operationPrefix+".content_length", false, nil)
		}
		return start, length, total, nil
	}

	if requested.Offset != 0 || response.ContentLength < 0 || uint64(response.ContentLength) != requested.Length {
		return 0, 0, 0, download.NewError(download.ErrorRangeUnsupported, operationPrefix+".range", false, nil)
	}
	return 0, requested.Length, requested.Length, nil
}

func parseContentRange(value string) (uint64, uint64, uint64, error) {
	if !strings.HasPrefix(value, "bytes ") {
		return 0, 0, 0, errors.New("missing byte unit")
	}
	value = strings.TrimPrefix(value, "bytes ")
	parts := strings.Split(value, "/")
	if len(parts) != 2 || parts[1] == "*" {
		return 0, 0, 0, errors.New("invalid total")
	}
	bounds := strings.Split(parts[0], "-")
	if len(bounds) != 2 {
		return 0, 0, 0, errors.New("invalid bounds")
	}
	start, err := strconv.ParseUint(bounds[0], 10, 64)
	if err != nil {
		return 0, 0, 0, err
	}
	end, err := strconv.ParseUint(bounds[1], 10, 64)
	if err != nil {
		return 0, 0, 0, err
	}
	total, err := strconv.ParseUint(parts[1], 10, 64)
	if err != nil {
		return 0, 0, 0, err
	}
	if end < start || total == 0 || end >= total {
		return 0, 0, 0, errors.New("invalid range ordering")
	}
	return start, end, total, nil
}

func classifyHTTPError(response *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(response.Body, maximumErrorBodyBytes))
	if quotaMessage(body) {
		return download.NewError(download.ErrorQuotaExceeded, "google_drive.quota", false, nil)
	}
	retryable := response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500
	return download.NewError(download.ErrorSourceUnavailable, "google_drive.status", retryable, nil)
}

func classifyHTMLResponse(body io.Reader, quotaOperation string) error {
	content, _ := io.ReadAll(io.LimitReader(body, maximumErrorBodyBytes))
	if quotaMessage(content) {
		return download.NewError(download.ErrorQuotaExceeded, quotaOperation, false, nil)
	}
	return download.NewError(download.ErrorSourceUnavailable, "google_drive.html", false, nil)
}

func quotaMessage(body []byte) bool {
	lower := strings.ToLower(string(body))
	return strings.Contains(lower, "quota exceeded") ||
		strings.Contains(lower, "download quota") ||
		strings.Contains(lower, "too many users have viewed or downloaded")
}

func isHTML(contentType string) bool {
	mediaType := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	return mediaType == "text/html" || mediaType == "application/xhtml+xml"
}

func allowedGoogleHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host == "google.com" || strings.HasSuffix(host, ".google.com") ||
		host == "googleusercontent.com" || strings.HasSuffix(host, ".googleusercontent.com")
}

type idleBody struct {
	body    io.ReadCloser
	cancel  context.CancelFunc
	timer   *time.Timer
	timeout time.Duration
	mu      sync.Mutex
	closed  bool
}

func newIdleBody(body io.ReadCloser, cancel context.CancelFunc, timeout time.Duration) io.ReadCloser {
	wrapped := &idleBody{body: body, cancel: cancel, timeout: timeout}
	wrapped.timer = time.AfterFunc(timeout, cancel)
	return wrapped
}

func (b *idleBody) Read(buffer []byte) (int, error) {
	count, err := b.body.Read(buffer)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return count, err
	}
	if count > 0 {
		b.timer.Reset(b.timeout)
	}
	if err != nil {
		b.timer.Stop()
	}
	return count, err
}

func (b *idleBody) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	b.timer.Stop()
	b.cancel()
	b.mu.Unlock()
	return b.body.Close()
}
