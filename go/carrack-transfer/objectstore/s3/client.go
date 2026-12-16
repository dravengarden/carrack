// Package s3 implements bounded S3-compatible object I/O for Carrack Go
// runtimes. It owns protocol signing and route construction, not discovery,
// batching, acceptance, or retention.
package s3

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/dravengarden/carrack/go/carrack-transfer/contract"
)

const (
	R2DriverKind               = "cloudflare-r2"
	R2DriverVersion            = "carrack-go-s3/v1"
	R2CapabilityGeneration     = "r2-single-put/v1"
	R2MaximumSingleObjectBytes = uint64(5 * 1024 * 1024 * 1024)
)

type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

type Config struct {
	Endpoint           string
	Region             string
	Credentials        Credentials
	PayloadRoute       contract.PayloadRoute
	MaximumObjectBytes uint64
	MaximumConcurrency uint32
	HTTPClient         *http.Client
	Now                func() time.Time
}

type Client struct {
	endpoint           *url.URL
	region             string
	accessKeyID        string
	secretAccessKey    string
	sessionToken       string
	payloadRoute       contract.PayloadRoute
	maximumObjectBytes uint64
	maximumConcurrency uint32
	httpClient         *http.Client
	now                func() time.Time
	requests           chan struct{}
}

// NewR2 creates one exact Cloudflare R2 driver client. A future AWS S3 or GCS
// implementation gets its own admitted constructor and descriptor generation.
func NewR2(config Config) (*Client, error) {
	parsed, err := url.Parse(config.Endpoint)
	if err != nil || !validEndpoint(parsed) {
		return nil, errors.New("S3 endpoint must be an exact HTTPS origin")
	}
	if !validIdentity(config.Region) || !validCredential(config.Credentials.AccessKeyID, true) || !validCredential(config.Credentials.SecretAccessKey, true) || !validCredential(config.Credentials.SessionToken, false) || config.MaximumObjectBytes == 0 || config.MaximumObjectBytes > math.MaxInt64 || config.MaximumConcurrency == 0 {
		return nil, errors.New("S3 client configuration is incomplete or invalid")
	}
	if config.PayloadRoute != contract.RouteDirectNoAmbientProxy && config.PayloadRoute != contract.RouteReviewedProxyEnvironment {
		return nil, errors.New("S3 payload route is invalid")
	}
	httpClient, err := configuredHTTPClient(config.HTTPClient, config.PayloadRoute)
	if err != nil {
		return nil, err
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}
	return &Client{
		endpoint: parsed, region: config.Region,
		accessKeyID: config.Credentials.AccessKeyID, secretAccessKey: config.Credentials.SecretAccessKey,
		sessionToken: config.Credentials.SessionToken, payloadRoute: config.PayloadRoute,
		maximumObjectBytes: config.MaximumObjectBytes, maximumConcurrency: config.MaximumConcurrency,
		httpClient: httpClient, now: now, requests: make(chan struct{}, config.MaximumConcurrency),
	}, nil
}

func configuredHTTPClient(candidate *http.Client, route contract.PayloadRoute) (*http.Client, error) {
	configured := http.Client{Timeout: 0}
	if candidate != nil {
		configured = *candidate
	}
	transport := configured.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	httpTransport, isHTTPTransport := transport.(*http.Transport)
	if isHTTPTransport {
		cloned := httpTransport.Clone()
		if route == contract.RouteDirectNoAmbientProxy {
			cloned.Proxy = nil
		} else if candidate == nil {
			cloned.Proxy = http.ProxyFromEnvironment
		}
		configured.Transport = cloned
	} else if route == contract.RouteDirectNoAmbientProxy {
		return nil, errors.New("direct S3 route requires an inspectable HTTP transport")
	}
	configured.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("S3 redirect refused")
	}
	return &configured, nil
}

func NewR2FromEnvironment(endpoint string) (*Client, error) {
	parsed, err := url.Parse(endpoint)
	host := ""
	if parsed != nil {
		host = strings.ToLower(parsed.Hostname())
	}
	const suffix = ".r2.cloudflarestorage.com"
	if err != nil || !validEndpoint(parsed) || parsed.Port() != "" || len(host) <= len(suffix) || !strings.HasSuffix(host, suffix) {
		return nil, errors.New("R2 endpoint is not an official Cloudflare S3 origin")
	}
	return NewR2(Config{
		Endpoint: endpoint, Region: "auto",
		Credentials: Credentials{
			AccessKeyID: os.Getenv("AWS_ACCESS_KEY_ID"), SecretAccessKey: os.Getenv("AWS_SECRET_ACCESS_KEY"),
			SessionToken: os.Getenv("AWS_SESSION_TOKEN"),
		},
		PayloadRoute:       contract.RouteDirectNoAmbientProxy,
		MaximumObjectBytes: R2MaximumSingleObjectBytes, MaximumConcurrency: 128,
	})
}

func (client *Client) Descriptor() contract.DriverDescriptor {
	return contract.DriverDescriptor{
		Schema: contract.DriverDescriptorSchema, DriverKind: R2DriverKind,
		DriverVersion: R2DriverVersion, ProtocolFamily: "s3-compatible",
		CapabilityGeneration: R2CapabilityGeneration, Activation: contract.ActivationActive,
		PayloadRoute: client.payloadRoute,
		Capabilities: contract.DriverCapabilities{
			Stat: contract.CapabilitySupported, List: contract.CapabilityUnsupported,
			Read: contract.CapabilitySupported, ExactRangeRead: contract.CapabilitySupported,
			Write: contract.CapabilitySupported, ConditionalCreate: contract.CapabilitySupported,
			Delete:         contract.CapabilityUnsupported,
			MultipartWrite: contract.CapabilityUnsupported, ResumableMultipart: contract.CapabilityUnsupported,
			AuthoritativePartListing: contract.CapabilityUnsupported,
			StableVersionIdentity:    contract.CapabilityUnsupported, ServerSHA256: contract.CapabilityUnsupported,
		},
		Limits: contract.DriverLimits{
			MaximumObjectBytes: client.maximumObjectBytes, MaximumRangeBytes: client.maximumObjectBytes,
			MaximumConcurrency: client.maximumConcurrency,
		},
	}
}

type ObjectMetadata struct {
	Bytes uint64
	ETag  string
}

type RangeResponse struct {
	Body       io.ReadCloser
	Offset     uint64
	Length     uint64
	TotalBytes uint64
	ETag       string
}

func (client *Client) HeadObject(ctx context.Context, bucket, key string) (*ObjectMetadata, error) {
	request, err := client.request(ctx, http.MethodHead, bucket, key, nil, 0, emptyPayloadHash())
	if err != nil {
		return nil, err
	}
	response, err := client.do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, boundedHTTPError("head S3 object", response)
	}
	etag := response.Header.Get("ETag")
	if response.ContentLength <= 0 || uint64(response.ContentLength) > client.maximumObjectBytes || !validETag(etag) {
		return nil, errors.New("S3 object metadata is outside the bounded contract")
	}
	return &ObjectMetadata{Bytes: uint64(response.ContentLength), ETag: etag}, nil
}

func (client *Client) PutFile(ctx context.Context, bucket, key, filePath, digest string, size uint64) error {
	if err := client.validateBody(size, digest); err != nil {
		return err
	}
	file, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer file.Close()
	metadata, err := file.Stat()
	if err != nil || !metadata.Mode().IsRegular() || metadata.Size() != int64(size) {
		return errors.New("S3 upload source is not the declared regular file")
	}
	request, err := client.request(ctx, http.MethodPut, bucket, key, file, int64(size), digest)
	if err != nil {
		return err
	}
	request.Header.Set("If-None-Match", "*")
	response, err := client.do(request)
	if err != nil {
		return err
	}
	if response.StatusCode == http.StatusPreconditionFailed {
		if err := response.Body.Close(); err != nil {
			return err
		}
		return client.VerifyObject(ctx, bucket, key, size, digest)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return boundedHTTPError("put S3 object", response)
	}
	return nil
}

func (client *Client) PutBytes(ctx context.Context, bucket, key string, body []byte, digest string) error {
	size := uint64(len(body))
	if err := client.validateBody(size, digest); err != nil {
		return err
	}
	bodyDigest := sha256.Sum256(body)
	if hex.EncodeToString(bodyDigest[:]) != digest {
		return errors.New("S3 object body does not match the declared SHA-256")
	}
	request, err := client.request(ctx, http.MethodPut, bucket, key, bytes.NewReader(body), int64(size), digest)
	if err != nil {
		return err
	}
	request.Header.Set("If-None-Match", "*")
	request.Header.Set("Content-Type", "application/json")
	response, err := client.do(request)
	if err != nil {
		return err
	}
	if response.StatusCode == http.StatusPreconditionFailed {
		if err := response.Body.Close(); err != nil {
			return err
		}
		existing, err := client.GetBytes(ctx, bucket, key, size)
		if err != nil {
			return err
		}
		if !bytes.Equal(existing, body) {
			return errors.New("existing immutable S3 object conflicts with candidate")
		}
		return nil
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return boundedHTTPError("put S3 object", response)
	}
	return nil
}

func (client *Client) Get(ctx context.Context, bucket, key string) (*http.Response, error) {
	request, err := client.request(ctx, http.MethodGet, bucket, key, nil, 0, emptyPayloadHash())
	if err != nil {
		return nil, err
	}
	response, err := client.do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		defer response.Body.Close()
		return nil, boundedHTTPError("get S3 object", response)
	}
	if response.ContentLength <= 0 || uint64(response.ContentLength) > client.maximumObjectBytes {
		response.Body.Close()
		return nil, errors.New("S3 response length is outside the bounded contract")
	}
	return response, nil
}

func (client *Client) GetRange(ctx context.Context, bucket, key string, offset, length uint64) (*RangeResponse, error) {
	if length == 0 || length > client.maximumObjectBytes || offset > math.MaxInt64 || length-1 > math.MaxUint64-offset {
		return nil, errors.New("S3 range is outside the bounded contract")
	}
	request, err := client.request(ctx, http.MethodGet, bucket, key, nil, 0, emptyPayloadHash())
	if err != nil {
		return nil, err
	}
	request.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", offset, offset+length-1))
	response, err := client.do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusPartialContent {
		defer response.Body.Close()
		return nil, boundedHTTPError("get S3 object range", response)
	}
	responseOffset, responseLength, total, err := parseContentRange(response.Header.Get("Content-Range"))
	if err != nil || responseOffset != offset || responseLength != length || total == 0 || total > client.maximumObjectBytes || response.ContentLength != int64(length) {
		response.Body.Close()
		return nil, errors.New("S3 range response disagrees with the exact request")
	}
	return &RangeResponse{
		Body: response.Body, Offset: responseOffset, Length: responseLength,
		TotalBytes: total, ETag: response.Header.Get("ETag"),
	}, nil
}

func (client *Client) GetBytes(ctx context.Context, bucket, key string, maximum uint64) ([]byte, error) {
	if maximum == 0 || maximum > client.maximumObjectBytes || maximum > math.MaxInt64 {
		return nil, errors.New("S3 read limit is outside the bounded contract")
	}
	response, err := client.Get(ctx, bucket, key)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if uint64(response.ContentLength) > maximum {
		return nil, errors.New("S3 response length is outside the caller bound")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(maximum)+1))
	if err != nil {
		return nil, err
	}
	if uint64(len(body)) > maximum || int64(len(body)) != response.ContentLength {
		return nil, errors.New("S3 response length changed while reading")
	}
	return body, nil
}

func (client *Client) GetOptionalBytes(ctx context.Context, bucket, key string, maximum uint64) ([]byte, bool, error) {
	if maximum == 0 || maximum > client.maximumObjectBytes || maximum > math.MaxInt64 {
		return nil, false, errors.New("S3 optional read limit is outside the bounded contract")
	}
	request, err := client.request(ctx, http.MethodGet, bucket, key, nil, 0, emptyPayloadHash())
	if err != nil {
		return nil, false, err
	}
	response, err := client.do(request)
	if err != nil {
		return nil, false, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return nil, false, nil
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, false, boundedHTTPError("get optional S3 object", response)
	}
	if response.ContentLength <= 0 || uint64(response.ContentLength) > maximum {
		return nil, false, errors.New("optional S3 response length is outside the bounded contract")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(maximum)+1))
	if err != nil {
		return nil, false, err
	}
	if uint64(len(body)) > maximum || int64(len(body)) != response.ContentLength {
		return nil, false, errors.New("optional S3 response length changed while reading")
	}
	return body, true, nil
}

func (client *Client) VerifyObject(ctx context.Context, bucket, key string, expectedBytes uint64, expectedSHA string) error {
	if err := client.validateBody(expectedBytes, expectedSHA); err != nil {
		return err
	}
	response, err := client.Get(ctx, bucket, key)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if uint64(response.ContentLength) != expectedBytes {
		return errors.New("existing S3 object does not match the immutable byte count")
	}
	hash := sha256.New()
	written, err := io.Copy(hash, io.LimitReader(response.Body, int64(expectedBytes)+1))
	if err != nil || uint64(written) != expectedBytes || hex.EncodeToString(hash.Sum(nil)) != expectedSHA {
		return errors.New("existing S3 object does not match the immutable SHA-256")
	}
	var extra [1]byte
	if count, err := response.Body.Read(extra[:]); err != io.EOF || count != 0 {
		return errors.New("existing S3 object exceeds the immutable byte count")
	}
	return nil
}

func (client *Client) request(ctx context.Context, method, bucket, key string, body io.Reader, contentLength int64, payloadHash string) (*http.Request, error) {
	if client == nil || client.endpoint == nil || client.httpClient == nil || client.now == nil || client.requests == nil || !validObjectIdentity(bucket, key) || !validDigest(payloadHash) {
		return nil, errors.New("invalid S3 request configuration")
	}
	objectURL := *client.endpoint
	objectURL.Path = "/" + bucket + "/" + key
	request, err := http.NewRequestWithContext(ctx, method, objectURL.String(), body)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept-Encoding", "identity")
	if body != nil {
		request.ContentLength = contentLength
	}
	now := client.now().UTC()
	amzDate := now.Format("20060102T150405Z")
	date := now.Format("20060102")
	request.Header.Set("x-amz-content-sha256", payloadHash)
	request.Header.Set("x-amz-date", amzDate)
	if client.sessionToken != "" {
		request.Header.Set("x-amz-security-token", client.sessionToken)
	}
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonicalHeaders := "host:" + request.URL.Host + "\n" +
		"x-amz-content-sha256:" + payloadHash + "\n" +
		"x-amz-date:" + amzDate + "\n"
	if client.sessionToken != "" {
		signedHeaders += ";x-amz-security-token"
		canonicalHeaders += "x-amz-security-token:" + client.sessionToken + "\n"
	}
	canonicalRequest := strings.Join([]string{
		method, request.URL.EscapedPath(), request.URL.Query().Encode(),
		canonicalHeaders, signedHeaders, payloadHash,
	}, "\n")
	region := client.region
	scope := date + "/" + region + "/s3/aws4_request"
	requestHash := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(requestHash[:])
	dateKey := hmacSHA256([]byte("AWS4"+client.secretAccessKey), date)
	regionKey := hmacSHA256(dateKey, region)
	serviceKey := hmacSHA256(regionKey, "s3")
	signingKey := hmacSHA256(serviceKey, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))
	request.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+client.accessKeyID+"/"+scope+", SignedHeaders="+signedHeaders+", Signature="+signature)
	return request, nil
}

func (client *Client) do(request *http.Request) (*http.Response, error) {
	select {
	case client.requests <- struct{}{}:
	case <-request.Context().Done():
		return nil, request.Context().Err()
	}
	response, err := client.httpClient.Do(request)
	if err != nil {
		<-client.requests
		return nil, err
	}
	response.Body = &limitedResponseBody{
		ReadCloser: response.Body,
		release:    func() { <-client.requests },
	}
	return response, nil
}

type limitedResponseBody struct {
	io.ReadCloser
	release func()
	once    sync.Once
}

func (body *limitedResponseBody) Close() error {
	error := body.ReadCloser.Close()
	body.once.Do(body.release)
	return error
}

func (client *Client) validateBody(size uint64, digest string) error {
	if size == 0 || size > client.maximumObjectBytes || size > math.MaxInt64 || !validDigest(digest) {
		return errors.New("S3 object body is outside the bounded contract")
	}
	return nil
}

func parseContentRange(value string) (uint64, uint64, uint64, error) {
	if !strings.HasPrefix(value, "bytes ") {
		return 0, 0, 0, errors.New("missing byte Content-Range")
	}
	rangeAndTotal := strings.Split(strings.TrimPrefix(value, "bytes "), "/")
	if len(rangeAndTotal) != 2 {
		return 0, 0, 0, errors.New("invalid Content-Range")
	}
	bounds := strings.Split(rangeAndTotal[0], "-")
	if len(bounds) != 2 {
		return 0, 0, 0, errors.New("invalid Content-Range bounds")
	}
	start, errStart := strconv.ParseUint(bounds[0], 10, 64)
	end, errEnd := strconv.ParseUint(bounds[1], 10, 64)
	total, errTotal := strconv.ParseUint(rangeAndTotal[1], 10, 64)
	if errStart != nil || errEnd != nil || errTotal != nil || end < start || total == 0 || end >= total {
		return 0, 0, 0, errors.New("invalid Content-Range values")
	}
	return start, end - start + 1, total, nil
}

func emptyPayloadHash() string {
	digest := sha256.Sum256(nil)
	return hex.EncodeToString(digest[:])
}

func validEndpoint(endpoint *url.URL) bool {
	return endpoint != nil && endpoint.Scheme == "https" && endpoint.Host != "" && endpoint.User == nil && endpoint.Opaque == "" && (endpoint.Path == "" || endpoint.Path == "/") && endpoint.RawPath == "" && endpoint.RawQuery == "" && !endpoint.ForceQuery && endpoint.Fragment == ""
}

func validCredential(value string, required bool) bool {
	if value == "" {
		return !required
	}
	if len(value) > 4096 {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) || unicode.IsSpace(character) {
			return false
		}
	}
	return true
}

func validObjectIdentity(bucket, key string) bool {
	if bucket == "" || len(bucket) > 255 || key == "" || len(key) > 1024 || strings.HasPrefix(key, "/") || strings.Contains(key, "//") {
		return false
	}
	for _, character := range bucket {
		if unicode.IsControl(character) || unicode.IsSpace(character) || strings.ContainsRune("/\\?#", character) {
			return false
		}
	}
	for _, character := range key {
		if unicode.IsControl(character) || character == '\\' {
			return false
		}
	}
	for _, segment := range strings.Split(key, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

func validIdentity(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '-' || character == '_' {
			continue
		}
		return false
	}
	return true
}

func validDigest(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validETag(value string) bool {
	return len(value) >= 2 && len(value) <= 1024 && strings.HasPrefix(value, "\"") && strings.HasSuffix(value, "\"")
}

func hmacSHA256(key []byte, value string) []byte {
	hash := hmac.New(sha256.New, key)
	_, _ = hash.Write([]byte(value))
	return hash.Sum(nil)
}

func boundedHTTPError(operation string, response *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
	detail := strings.Map(func(character rune) rune {
		if character < 0x20 || character == 0x7f {
			return ' '
		}
		return character
	}, strings.TrimSpace(string(body)))
	return fmt.Errorf("%s failed with HTTP %d: %s", operation, response.StatusCode, detail)
}
