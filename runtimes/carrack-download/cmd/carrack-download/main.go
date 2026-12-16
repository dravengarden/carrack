package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/dravengarden/carrack/go/carrack-transfer/contract"
	"github.com/dravengarden/carrack/runtimes/carrack-download/internal/download"
	"github.com/dravengarden/carrack/runtimes/carrack-download/internal/drivers"
	"github.com/dravengarden/carrack/runtimes/carrack-download/internal/drivers/googledrive"
)

var version = "dev"

type environment func(string) string

type errorOutput struct {
	Schema    string             `json:"schema"`
	Code      download.ErrorCode `json:"code"`
	Operation string             `json:"operation"`
	Retryable bool               `json:"retryable"`
}

type authorizationPrompt struct {
	Schema           string `json:"schema"`
	AuthorizationURL string `json:"authorization_url"`
}

type driverCatalog struct {
	Schema  string                      `json:"schema"`
	Drivers []contract.DriverDescriptor `json:"drivers"`
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Getenv); err != nil {
		code, operation, retryable := download.Classify(err)
		_ = json.NewEncoder(os.Stderr).Encode(errorOutput{
			Schema:    "carrack-download-error/v1",
			Code:      code,
			Operation: operation,
			Retryable: retryable,
		})
		os.Exit(exitCode(code))
	}
}

func run(ctx context.Context, arguments []string, output io.Writer, getenv environment) error {
	if len(arguments) == 0 {
		return download.NewError(download.ErrorInvalidRequest, "cli.command", false, nil)
	}
	switch arguments[0] {
	case "version", "--version":
		_, err := fmt.Fprintln(output, version)
		return err
	case "inspect":
		return runInspect(ctx, arguments[1:], output, getenv)
	case "fetch":
		return runFetch(ctx, arguments[1:], output, getenv)
	case "authorize":
		return runAuthorize(ctx, arguments[1:], output, getenv)
	case "drivers":
		if len(arguments) != 1 {
			return download.NewError(download.ErrorInvalidRequest, "drivers.arguments", false, nil)
		}
		return json.NewEncoder(output).Encode(driverCatalog{
			Schema: "carrack-download-driver-catalog/v1", Drivers: drivers.Descriptors(),
		})
	default:
		return download.NewError(download.ErrorInvalidRequest, "cli.command", false, nil)
	}
}

func runAuthorize(ctx context.Context, arguments []string, output io.Writer, getenv environment) error {
	if len(arguments) < 1 || arguments[0] != "google-drive-api" {
		return download.NewError(download.ErrorInvalidRequest, "authorize.driver", false, nil)
	}
	flags := flag.NewFlagSet("authorize", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	listenAddress := flags.String("listen-address", "127.0.0.1:0", "loopback OAuth callback listener")
	if err := flags.Parse(arguments[1:]); err != nil || flags.NArg() != 0 {
		return download.NewError(download.ErrorInvalidRequest, "authorize.flags", false, err)
	}
	pickFileIDs := strings.TrimSpace(getenv(googledrive.OAuthPickFileIDsEnvironment))
	if pickFileIDs == "" {
		pickFileIDs = strings.TrimSpace(getenv("CARRACK_GOOGLE_DRIVE_FILE_ID"))
	}
	identifiers, err := googledrive.ParsePickFileIDs(pickFileIDs)
	if err != nil {
		return err
	}
	receipt, err := googledrive.Authorize(ctx, googledrive.AuthorizationOptions{
		ClientFile:    strings.TrimSpace(getenv(googledrive.OAuthClientFileEnvironment)),
		TokenFile:     strings.TrimSpace(getenv(googledrive.OAuthTokenFileEnvironment)),
		PickFileIDs:   identifiers,
		ListenAddress: *listenAddress,
		Prompt: func(authorizationURL string) error {
			return json.NewEncoder(output).Encode(authorizationPrompt{
				Schema:           "carrack-google-drive-authorization-prompt/v1",
				AuthorizationURL: authorizationURL,
			})
		},
	})
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(receipt)
}

func runInspect(ctx context.Context, arguments []string, output io.Writer, getenv environment) error {
	if len(arguments) != 1 {
		return download.NewError(download.ErrorInvalidRequest, "inspect.arguments", false, nil)
	}
	driver, reference, err := resolveDriver(arguments[0], getenv)
	if err != nil {
		return err
	}
	inspection, err := download.Inspect(ctx, driver, reference)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(inspection)
}

func runFetch(ctx context.Context, arguments []string, output io.Writer, getenv environment) error {
	if len(arguments) < 1 {
		return download.NewError(download.ErrorInvalidRequest, "fetch.arguments", false, nil)
	}
	driver, reference, err := resolveDriver(arguments[0], getenv)
	if err != nil {
		return err
	}

	flags := flag.NewFlagSet("fetch", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	logicalPath := flags.String("logical-path", "", "Carrack logical destination path")
	expectedBytes := flags.Uint64("expected-bytes", 0, "expected full object size")
	maximumBytes := flags.Uint64("maximum-bytes", 0, "hard object-size limit")
	expectedSHA256 := flags.String("expected-sha256", "", "optional expected full-body SHA-256")
	maximumAttempts := flags.Int("maximum-attempts", 5, "finite source attempts")
	initialBackoff := flags.Duration("initial-backoff", time.Second, "initial retry delay")
	maximumBackoff := flags.Duration("maximum-backoff", 30*time.Second, "maximum retry delay")
	rangeConcurrency := flags.Int(
		"range-concurrency",
		download.DefaultRangeConcurrencyFor(driver),
		"maximum concurrent ranges for large objects",
	)
	rangeBytes := flags.Uint64("range-bytes", download.DefaultRangeBytes, "bytes per large-object range")
	parallelBytes := flags.Uint64(
		"parallel-threshold-bytes",
		download.DefaultParallelThresholdBytes,
		"minimum object size for parallel ranges",
	)
	if err := flags.Parse(arguments[1:]); err != nil || flags.NArg() != 0 {
		return download.NewError(download.ErrorInvalidRequest, "fetch.flags", false, err)
	}
	if *maximumBytes == 0 {
		*maximumBytes = *expectedBytes
	}

	root := strings.TrimSpace(getenv("CARRACK_DOWNLOAD_ROOT"))
	if root == "" {
		return download.NewError(download.ErrorInvalidRequest, "fetch.root_environment", false, nil)
	}
	destination, err := download.ResolveDestination(root, *logicalPath)
	if err != nil {
		return err
	}
	stateDirectory, err := resolveStateDirectory(getenv)
	if err != nil {
		return err
	}

	receipt, err := download.NewEngine().Fetch(ctx, download.Request{
		Driver:                 driver,
		Reference:              reference,
		Destination:            destination,
		StateDirectory:         stateDirectory,
		LogicalPath:            *logicalPath,
		ExpectedBytes:          *expectedBytes,
		MaximumBytes:           *maximumBytes,
		ExpectedSHA256:         *expectedSHA256,
		MaximumAttempts:        *maximumAttempts,
		InitialBackoff:         *initialBackoff,
		MaximumBackoff:         *maximumBackoff,
		RangeConcurrency:       *rangeConcurrency,
		RangeBytes:             *rangeBytes,
		ParallelThresholdBytes: *parallelBytes,
	})
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(receipt)
}

func resolveDriver(name string, getenv environment) (download.Driver, string, error) {
	registration, found := drivers.Lookup(name)
	if !found {
		return nil, "", download.NewError(download.ErrorInvalidRequest, "driver.lookup", false, nil)
	}
	reference := strings.TrimSpace(getenv(registration.ReferenceEnvironment))
	if reference == "" {
		return nil, "", download.NewError(download.ErrorInvalidRequest, "driver.reference_environment", false, nil)
	}
	driver, err := registration.New(func(name string) string {
		return strings.TrimSpace(getenv(name))
	})
	if err != nil {
		return nil, "", err
	}
	if driver.Descriptor() != registration.Descriptor {
		return nil, "", download.NewError(download.ErrorProtocol, "driver.registry_descriptor", false, nil)
	}
	return driver, reference, nil
}

func resolveStateDirectory(getenv environment) (string, error) {
	if configured := strings.TrimSpace(getenv("CARRACK_DOWNLOAD_STATE_DIRECTORY")); configured != "" {
		if !filepath.IsAbs(configured) {
			return "", download.NewError(download.ErrorInvalidRequest, "state_directory.validate", false, nil)
		}
		return filepath.Clean(configured), nil
	}
	if xdgState := strings.TrimSpace(getenv("XDG_STATE_HOME")); xdgState != "" {
		if !filepath.IsAbs(xdgState) {
			return "", download.NewError(download.ErrorInvalidRequest, "state_directory.validate", false, nil)
		}
		return filepath.Join(xdgState, "carrack", "download"), nil
	}
	home := strings.TrimSpace(getenv("HOME"))
	if !filepath.IsAbs(home) {
		return "", download.NewError(download.ErrorInvalidRequest, "state_directory.environment", false, nil)
	}
	return filepath.Join(home, ".local", "state", "carrack", "download"), nil
}

func exitCode(code download.ErrorCode) int {
	switch code {
	case download.ErrorInvalidRequest:
		return 2
	case download.ErrorQuotaExceeded:
		return 20
	case download.ErrorSourceUnavailable, download.ErrorRangeUnsupported, download.ErrorProtocol:
		return 21
	case download.ErrorIntegrity, download.ErrorLimitExceeded:
		return 22
	case download.ErrorDestinationConflict:
		return 23
	case download.ErrorSourceAccess:
		return 24
	case download.ErrorCanceled:
		return 130
	default:
		return 1
	}
}
