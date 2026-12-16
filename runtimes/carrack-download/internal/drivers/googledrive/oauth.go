package googledrive

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/dravengarden/carrack/runtimes/carrack-download/internal/download"
)

const (
	OAuthClientFileEnvironment  = "CARRACK_GOOGLE_DRIVE_OAUTH_CLIENT_FILE"
	OAuthTokenFileEnvironment   = "CARRACK_GOOGLE_DRIVE_OAUTH_TOKEN_FILE"
	OAuthPickFileIDsEnvironment = "CARRACK_GOOGLE_DRIVE_PICK_FILE_IDS"

	driveFileScope        = "https://www.googleapis.com/auth/drive.file"
	oauthTokenSchema      = "carrack-google-drive-oauth-token/v1"
	oauthCallbackPath     = "/oauth2/callback"
	maximumOAuthBodyBytes = 64 * 1024
	minimumTokenValidity  = time.Minute
	defaultOAuthListen    = "127.0.0.1:0"
)

type oauthClientDocument struct {
	Installed *oauthClientConfig `json:"installed"`
}

type oauthClientConfig struct {
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret"`
	AuthURI      string   `json:"auth_uri"`
	TokenURI     string   `json:"token_uri"`
	RedirectURIs []string `json:"redirect_uris"`
}

type oauthToken struct {
	Schema       string    `json:"schema"`
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	TokenType    string    `json:"token_type"`
	Scope        string    `json:"scope"`
	Expiry       time.Time `json:"expiry"`
}

type oauthTokenResponse struct {
	AccessToken  string `json:"access_token"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
	TokenType    string `json:"token_type"`
	Error        string `json:"error"`
}

// AuthorizationOptions configures one explicit interactive Google Picker
// authorization. Credentials and selected file IDs never enter command
// arguments or the resulting receipt.
type AuthorizationOptions struct {
	ClientFile    string
	TokenFile     string
	PickFileIDs   []string
	ListenAddress string
	Prompt        func(string) error
	tokenClient   *http.Client
}

// AuthorizationReceipt confirms that a private refresh token was persisted.
type AuthorizationReceipt struct {
	Schema        string `json:"schema"`
	Scope         string `json:"scope"`
	SelectedFiles int    `json:"selected_files"`
	TokenSaved    bool   `json:"token_saved"`
}

type oauthCallback struct {
	code      string
	fileCount int
	err       error
}

// ParsePickFileIDs validates a finite comma-separated list supplied through a
// private environment binding.
func ParsePickFileIDs(value string) ([]string, error) {
	parts := strings.Split(value, ",")
	identifiers := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		identifier := strings.TrimSpace(part)
		if identifier == "" {
			continue
		}
		if err := validateReference(identifier, "google_drive_oauth.pick_file_id"); err != nil {
			return nil, err
		}
		if _, found := seen[identifier]; found {
			continue
		}
		seen[identifier] = struct{}{}
		identifiers = append(identifiers, identifier)
	}
	if len(identifiers) == 0 || len(identifiers) > 100 {
		return nil, download.NewError(download.ErrorInvalidRequest, "google_drive_oauth.pick_file_ids", false, nil)
	}
	return identifiers, nil
}

// Authorize obtains one drive.file refresh token through Google Picker and
// stores it atomically with owner-only permissions.
func Authorize(ctx context.Context, options AuthorizationOptions) (AuthorizationReceipt, error) {
	if options.ListenAddress == "" {
		options.ListenAddress = defaultOAuthListen
	}
	if options.Prompt == nil || len(options.PickFileIDs) == 0 {
		return AuthorizationReceipt{}, download.NewError(download.ErrorInvalidRequest, "google_drive_oauth.options", false, nil)
	}
	for _, identifier := range options.PickFileIDs {
		if err := validateReference(identifier, "google_drive_oauth.pick_file_id"); err != nil {
			return AuthorizationReceipt{}, err
		}
	}
	clientConfig, err := loadOAuthClient(options.ClientFile)
	if err != nil {
		return AuthorizationReceipt{}, err
	}
	listener, redirectURI, err := listenOAuth(options.ListenAddress)
	if err != nil {
		return AuthorizationReceipt{}, err
	}
	defer listener.Close()

	state, err := randomURLSafe(32)
	if err != nil {
		return AuthorizationReceipt{}, download.NewError(download.ErrorLocalIO, "google_drive_oauth.state", false, err)
	}
	verifier, err := randomURLSafe(64)
	if err != nil {
		return AuthorizationReceipt{}, download.NewError(download.ErrorLocalIO, "google_drive_oauth.verifier", false, err)
	}
	authorizationURL, err := buildAuthorizationURL(clientConfig, redirectURI, state, verifier, options.PickFileIDs)
	if err != nil {
		return AuthorizationReceipt{}, err
	}

	callbackChannel := make(chan oauthCallback, 1)
	serverErrors := make(chan error, 1)
	server := &http.Server{
		Handler:           oauthCallbackHandler(state, options.PickFileIDs, callbackChannel),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       10 * time.Second,
	}
	go func() {
		serveErr := server.Serve(listener)
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			serverErrors <- serveErr
		}
	}()

	if err := options.Prompt(authorizationURL); err != nil {
		_ = shutdownOAuthServer(server)
		return AuthorizationReceipt{}, download.NewError(download.ErrorLocalIO, "google_drive_oauth.prompt", false, err)
	}

	var callback oauthCallback
	select {
	case <-ctx.Done():
		_ = shutdownOAuthServer(server)
		return AuthorizationReceipt{}, download.NewError(download.ErrorCanceled, "google_drive_oauth.wait", false, ctx.Err())
	case serveErr := <-serverErrors:
		return AuthorizationReceipt{}, download.NewError(download.ErrorLocalIO, "google_drive_oauth.serve", false, serveErr)
	case callback = <-callbackChannel:
	}
	_ = shutdownOAuthServer(server)
	if callback.err != nil {
		return AuthorizationReceipt{}, callback.err
	}

	tokenClient := options.tokenClient
	if tokenClient == nil {
		tokenClient = oauthHTTPClient()
	}
	token, err := exchangeAuthorizationCode(ctx, tokenClient, clientConfig, redirectURI, callback.code, verifier)
	if err != nil {
		return AuthorizationReceipt{}, err
	}
	if err := writeOAuthToken(options.TokenFile, token); err != nil {
		return AuthorizationReceipt{}, err
	}
	return AuthorizationReceipt{
		Schema:        "carrack-google-drive-authorization/v1",
		Scope:         driveFileScope,
		SelectedFiles: callback.fileCount,
		TokenSaved:    true,
	}, nil
}

func listenOAuth(address string) (net.Listener, string, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil || (host != "127.0.0.1" && host != "::1") {
		return nil, "", download.NewError(download.ErrorInvalidRequest, "google_drive_oauth.listen_address", false, err)
	}
	network := "tcp4"
	redirectHost := "127.0.0.1"
	if host == "::1" {
		network = "tcp6"
		redirectHost = "[::1]"
	}
	listener, err := net.Listen(network, address)
	if err != nil {
		return nil, "", download.NewError(download.ErrorLocalIO, "google_drive_oauth.listen", false, err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	return listener, fmt.Sprintf("http://%s:%d%s", redirectHost, port, oauthCallbackPath), nil
}

func buildAuthorizationURL(
	config oauthClientConfig,
	redirectURI string,
	state string,
	verifier string,
	fileIDs []string,
) (string, error) {
	authorization, err := url.Parse(config.AuthURI)
	if err != nil {
		return "", download.NewError(download.ErrorInvalidRequest, "google_drive_oauth.auth_uri", false, err)
	}
	challenge := sha256.Sum256([]byte(verifier))
	query := authorization.Query()
	query.Set("access_type", "offline")
	query.Set("client_id", config.ClientID)
	query.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
	query.Set("code_challenge_method", "S256")
	query.Set("file_ids", strings.Join(fileIDs, ","))
	query.Set("prompt", "consent")
	query.Set("redirect_uri", redirectURI)
	query.Set("response_type", "code")
	query.Set("scope", driveFileScope)
	query.Set("state", state)
	query.Set("trigger_onepick", "true")
	if len(fileIDs) > 1 {
		query.Set("allow_multiple", "true")
	}
	authorization.RawQuery = query.Encode()
	return authorization.String(), nil
}

func oauthCallbackHandler(
	state string,
	allowedFileIDs []string,
	result chan<- oauthCallback,
) http.Handler {
	allowed := make(map[string]struct{}, len(allowedFileIDs))
	for _, identifier := range allowedFileIDs {
		allowed[identifier] = struct{}{}
	}
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		writer.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		writer.Header().Set("X-Content-Type-Options", "nosniff")
		if request.Method != http.MethodGet || request.URL.Path != oauthCallbackPath {
			http.NotFound(writer, request)
			return
		}
		query := request.URL.Query()
		if query.Get("state") != state {
			http.Error(writer, "Invalid authorization state.", http.StatusBadRequest)
			return
		}
		if query.Get("error") != "" {
			sendOAuthCallback(result, oauthCallback{err: download.NewError(download.ErrorSourceAccess, "google_drive_oauth.denied", false, nil)})
			http.Error(writer, "Authorization was denied.", http.StatusForbidden)
			return
		}
		code := strings.TrimSpace(query.Get("code"))
		picked, err := ParsePickFileIDs(query.Get("picked_file_ids"))
		if err != nil || code == "" {
			sendOAuthCallback(result, oauthCallback{err: download.NewError(download.ErrorSourceAccess, "google_drive_oauth.callback", false, err)})
			http.Error(writer, "No authorized file was selected.", http.StatusBadRequest)
			return
		}
		for _, identifier := range picked {
			if _, found := allowed[identifier]; !found {
				sendOAuthCallback(result, oauthCallback{err: download.NewError(download.ErrorSourceAccess, "google_drive_oauth.picked_file", false, nil)})
				http.Error(writer, "An unexpected file was selected.", http.StatusBadRequest)
				return
			}
		}
		sendOAuthCallback(result, oauthCallback{code: code, fileCount: len(picked)})
		writer.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(writer, "<!doctype html><title>Carrack authorization received</title><p>Authorization received. You may close this tab.</p>")
	})
}

func sendOAuthCallback(result chan<- oauthCallback, callback oauthCallback) {
	select {
	case result <- callback:
	default:
	}
}

func shutdownOAuthServer(server *http.Server) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return server.Shutdown(ctx)
}

func exchangeAuthorizationCode(
	ctx context.Context,
	tokenClient *http.Client,
	config oauthClientConfig,
	redirectURI string,
	code string,
	verifier string,
) (oauthToken, error) {
	values := url.Values{
		"client_id":     {config.ClientID},
		"client_secret": {config.ClientSecret},
		"code":          {code},
		"code_verifier": {verifier},
		"grant_type":    {"authorization_code"},
		"redirect_uri":  {redirectURI},
	}
	response, err := requestOAuthToken(ctx, tokenClient, config.TokenURI, values)
	if err != nil {
		return oauthToken{}, err
	}
	if response.RefreshToken == "" {
		return oauthToken{}, download.NewError(download.ErrorSourceAccess, "google_drive_oauth.refresh_token", false, nil)
	}
	return tokenFromResponse(response, response.RefreshToken)
}

func tokenFromResponse(response oauthTokenResponse, refreshToken string) (oauthToken, error) {
	if response.AccessToken == "" || refreshToken == "" || response.ExpiresIn <= 0 ||
		!strings.EqualFold(response.TokenType, "Bearer") {
		return oauthToken{}, download.NewError(download.ErrorSourceAccess, "google_drive_oauth.token_response", false, nil)
	}
	scope := strings.TrimSpace(response.Scope)
	if scope == "" {
		scope = driveFileScope
	}
	if fields := strings.Fields(scope); len(fields) != 1 || fields[0] != driveFileScope {
		return oauthToken{}, download.NewError(download.ErrorSourceAccess, "google_drive_oauth.scope", false, nil)
	}
	return oauthToken{
		Schema:       oauthTokenSchema,
		AccessToken:  response.AccessToken,
		RefreshToken: refreshToken,
		TokenType:    "Bearer",
		Scope:        driveFileScope,
		Expiry:       time.Now().UTC().Add(time.Duration(response.ExpiresIn) * time.Second),
	}, nil
}

func requestOAuthToken(
	ctx context.Context,
	client *http.Client,
	endpoint string,
	values url.Values,
) (oauthTokenResponse, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(values.Encode()))
	if err != nil {
		return oauthTokenResponse{}, download.NewError(download.ErrorInvalidRequest, "google_drive_oauth.token_request", false, err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("User-Agent", "carrack-download/1")
	response, err := client.Do(request)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			return oauthTokenResponse{}, download.NewError(download.ErrorCanceled, "google_drive_oauth.token_request", false, err)
		}
		return oauthTokenResponse{}, download.NewError(download.ErrorSourceUnavailable, "google_drive_oauth.token_request", true, err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maximumOAuthBodyBytes+1))
	if err != nil || len(body) > maximumOAuthBodyBytes {
		return oauthTokenResponse{}, download.NewError(download.ErrorSourceUnavailable, "google_drive_oauth.token_read", true, err)
	}
	if response.StatusCode != http.StatusOK {
		retryable := response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500
		if retryable {
			return oauthTokenResponse{}, download.NewError(download.ErrorSourceUnavailable, "google_drive_oauth.token_status", true, nil)
		}
		return oauthTokenResponse{}, download.NewError(download.ErrorSourceAccess, "google_drive_oauth.token_status", false, nil)
	}
	var decoded oauthTokenResponse
	if err := json.Unmarshal(body, &decoded); err != nil {
		return oauthTokenResponse{}, download.NewError(download.ErrorProtocol, "google_drive_oauth.token_decode", false, err)
	}
	if decoded.Error != "" {
		return oauthTokenResponse{}, download.NewError(download.ErrorSourceAccess, "google_drive_oauth.token_status", false, nil)
	}
	return decoded, nil
}

func oauthHTTPClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyFromEnvironment
	transport.ResponseHeaderTimeout = 30 * time.Second
	transport.TLSHandshakeTimeout = 15 * time.Second
	transport.MaxResponseHeaderBytes = 1 << 20
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("oauth redirect rejected")
		},
	}
}

type oauthTokenManager struct {
	mu        sync.Mutex
	config    oauthClientConfig
	tokenFile string
	token     oauthToken
	now       func() time.Time
	client    *http.Client
}

func newOAuthTokenManager(clientFile, tokenFile string) (*oauthTokenManager, error) {
	config, err := loadOAuthClient(clientFile)
	if err != nil {
		return nil, err
	}
	token, err := loadOAuthToken(tokenFile)
	if err != nil {
		return nil, err
	}
	return &oauthTokenManager{
		config:    config,
		tokenFile: tokenFile,
		token:     token,
		now:       time.Now,
		client:    oauthHTTPClient(),
	}, nil
}

func (m *oauthTokenManager) AccessToken(ctx context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.token.AccessToken != "" && m.now().Add(minimumTokenValidity).Before(m.token.Expiry) {
		return m.token.AccessToken, nil
	}
	values := url.Values{
		"client_id":     {m.config.ClientID},
		"client_secret": {m.config.ClientSecret},
		"grant_type":    {"refresh_token"},
		"refresh_token": {m.token.RefreshToken},
	}
	response, err := requestOAuthToken(ctx, m.client, m.config.TokenURI, values)
	if err != nil {
		return "", err
	}
	refreshed, err := tokenFromResponse(response, m.token.RefreshToken)
	if err != nil {
		return "", err
	}
	if err := writeOAuthToken(m.tokenFile, refreshed); err != nil {
		return "", err
	}
	m.token = refreshed
	return refreshed.AccessToken, nil
}

func loadOAuthClient(path string) (oauthClientConfig, error) {
	var document oauthClientDocument
	if err := readPrivateJSON(path, "google_drive_oauth.client_file", &document); err != nil {
		return oauthClientConfig{}, err
	}
	if document.Installed == nil || !validOAuthClient(*document.Installed) {
		return oauthClientConfig{}, download.NewError(download.ErrorInvalidRequest, "google_drive_oauth.client_config", false, nil)
	}
	return *document.Installed, nil
}

func validOAuthClient(config oauthClientConfig) bool {
	if config.ClientID == "" || !strings.HasSuffix(config.ClientID, ".apps.googleusercontent.com") ||
		config.ClientSecret == "" || len(config.RedirectURIs) == 0 {
		return false
	}
	return validOAuthEndpoint(config.AuthURI, "accounts.google.com", "/o/oauth2/auth", "/o/oauth2/v2/auth") &&
		validOAuthEndpoint(config.TokenURI, "oauth2.googleapis.com", "/token")
}

func validOAuthEndpoint(raw, host string, paths ...string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || !strings.EqualFold(parsed.Host, host) ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	for _, path := range paths {
		if parsed.Path == path {
			return true
		}
	}
	return false
}

func loadOAuthToken(path string) (oauthToken, error) {
	var token oauthToken
	if err := readPrivateJSON(path, "google_drive_oauth.token_file", &token); err != nil {
		return oauthToken{}, err
	}
	if token.Schema != oauthTokenSchema || token.AccessToken == "" || token.RefreshToken == "" ||
		!strings.EqualFold(token.TokenType, "Bearer") || token.Scope != driveFileScope || token.Expiry.IsZero() {
		return oauthToken{}, download.NewError(download.ErrorInvalidRequest, "google_drive_oauth.token_config", false, nil)
	}
	return token, nil
}

func readPrivateJSON(path, operation string, target any) error {
	if !filepath.IsAbs(path) {
		return download.NewError(download.ErrorInvalidRequest, operation, false, nil)
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > maximumOAuthBodyBytes {
		return download.NewError(download.ErrorInvalidRequest, operation, false, err)
	}
	file, err := os.Open(path)
	if err != nil {
		return download.NewError(download.ErrorInvalidRequest, operation, false, err)
	}
	defer file.Close()
	decoder := json.NewDecoder(io.LimitReader(file, maximumOAuthBodyBytes+1))
	if err := decoder.Decode(target); err != nil {
		return download.NewError(download.ErrorInvalidRequest, operation, false, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return download.NewError(download.ErrorInvalidRequest, operation, false, err)
	}
	return nil
}

func writeOAuthToken(path string, token oauthToken) error {
	if !filepath.IsAbs(path) {
		return download.NewError(download.ErrorInvalidRequest, "google_drive_oauth.token_path", false, nil)
	}
	directory := filepath.Dir(filepath.Clean(path))
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return download.NewError(download.ErrorLocalIO, "google_drive_oauth.token_directory", false, err)
	}
	if info, err := os.Lstat(path); err == nil && (!info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0) {
		return download.NewError(download.ErrorInvalidRequest, "google_drive_oauth.token_path", false, nil)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return download.NewError(download.ErrorLocalIO, "google_drive_oauth.token_path", false, err)
	}
	temporary, err := os.CreateTemp(directory, ".google-drive-token-*")
	if err != nil {
		return download.NewError(download.ErrorLocalIO, "google_drive_oauth.token_create", false, err)
	}
	temporaryPath := temporary.Name()
	closed := false
	defer func() {
		if !closed {
			_ = temporary.Close()
		}
		_ = os.Remove(temporaryPath)
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return download.NewError(download.ErrorLocalIO, "google_drive_oauth.token_mode", false, err)
	}
	if err := json.NewEncoder(temporary).Encode(token); err != nil {
		return download.NewError(download.ErrorLocalIO, "google_drive_oauth.token_encode", false, err)
	}
	if err := temporary.Sync(); err != nil {
		return download.NewError(download.ErrorLocalIO, "google_drive_oauth.token_sync", false, err)
	}
	if err := temporary.Close(); err != nil {
		return download.NewError(download.ErrorLocalIO, "google_drive_oauth.token_close", false, err)
	}
	closed = true
	if err := os.Rename(temporaryPath, filepath.Clean(path)); err != nil {
		return download.NewError(download.ErrorLocalIO, "google_drive_oauth.token_publish", false, err)
	}
	directoryFile, err := os.Open(directory)
	if err != nil {
		return download.NewError(download.ErrorLocalIO, "google_drive_oauth.token_directory_open", false, err)
	}
	defer directoryFile.Close()
	if err := directoryFile.Sync(); err != nil {
		return download.NewError(download.ErrorLocalIO, "google_drive_oauth.token_directory_sync", false, err)
	}
	return nil
}

func randomURLSafe(byteCount int) (string, error) {
	value := make([]byte, byteCount)
	if _, err := io.ReadFull(rand.Reader, value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}
