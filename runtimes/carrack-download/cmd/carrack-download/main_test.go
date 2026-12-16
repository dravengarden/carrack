package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/dravengarden/carrack/go/carrack-transfer/contract"
	"github.com/dravengarden/carrack/runtimes/carrack-download/internal/download"
)

func TestRunVersion(t *testing.T) {
	t.Parallel()
	var output bytes.Buffer
	if err := run(context.Background(), []string{"version"}, &output, func(string) string { return "" }); err != nil {
		t.Fatal(err)
	}
	if output.String() != version+"\n" {
		t.Fatalf("output = %q", output.String())
	}
}

func TestRunDriversEmitsValidatedCompiledCatalog(t *testing.T) {
	t.Parallel()
	var output bytes.Buffer
	if err := run(context.Background(), []string{"drivers"}, &output, func(string) string { return "" }); err != nil {
		t.Fatal(err)
	}
	var catalog struct {
		Schema  string                      `json:"schema"`
		Drivers []contract.DriverDescriptor `json:"drivers"`
	}
	decoder := json.NewDecoder(&output)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&catalog); err != nil {
		t.Fatal(err)
	}
	if catalog.Schema != "carrack-download-driver-catalog/v1" || len(catalog.Drivers) != 2 {
		t.Fatalf("unexpected driver catalog: %#v", catalog)
	}
	for _, descriptor := range catalog.Drivers {
		if err := descriptor.ValidateActive(); err != nil {
			t.Fatalf("invalid compiled driver %s: %v", descriptor.DriverKind, err)
		}
	}
}

func TestRunRejectsSourceReferenceOnArguments(t *testing.T) {
	t.Parallel()
	var output bytes.Buffer
	err := run(context.Background(), []string{"inspect", "google-drive", "physical-id"}, &output, func(string) string { return "" })
	code, _, _ := download.Classify(err)
	if code != download.ErrorInvalidRequest {
		t.Fatalf("error code = %s, want invalid_request", code)
	}
}

func TestResolveStateDirectory(t *testing.T) {
	t.Parallel()
	state, err := resolveStateDirectory(func(name string) string {
		switch name {
		case "XDG_STATE_HOME":
			return filepath.Join(string(filepath.Separator), "state")
		default:
			return ""
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(string(filepath.Separator), "state", "carrack", "download")
	if state != want {
		t.Fatalf("state = %q, want %q", state, want)
	}
}

func TestResolveAuthenticatedDriverRequiresPrivateCredentials(t *testing.T) {
	t.Parallel()
	_, _, err := resolveDriver("google-drive-api", func(name string) string {
		if name == "CARRACK_GOOGLE_DRIVE_FILE_ID" {
			return "AbCdEfGhIjKlMnOp"
		}
		return ""
	})
	code, _, _ := download.Classify(err)
	if code != download.ErrorInvalidRequest {
		t.Fatalf("error code = %s, want invalid_request", code)
	}
}

func TestRunFetchRejectsOutOfBoundsRangeConcurrency(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	values := map[string]string{
		"CARRACK_GOOGLE_DRIVE_FILE_ID":     "AbCdEfGhIjKlMnOp",
		"CARRACK_DOWNLOAD_ROOT":            filepath.Join(directory, "data"),
		"CARRACK_DOWNLOAD_STATE_DIRECTORY": filepath.Join(directory, "state"),
	}
	var output bytes.Buffer
	err := run(context.Background(), []string{
		"fetch",
		"google-drive",
		"--logical-path", "/carrack/melt/raw/object.bin",
		"--expected-bytes", "2",
		"--maximum-bytes", "2",
		"--range-concurrency", "9",
	}, &output, func(name string) string { return values[name] })
	code, operation, _ := download.Classify(err)
	if code != download.ErrorInvalidRequest || operation != "request.parallel" {
		t.Fatalf("classification = %s %s, want invalid_request request.parallel", code, operation)
	}
}

func TestExitCodeSourceAccess(t *testing.T) {
	t.Parallel()
	if got := exitCode(download.ErrorSourceAccess); got != 24 {
		t.Fatalf("exit code = %d, want 24", got)
	}
}
