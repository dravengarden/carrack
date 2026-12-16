package download

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/dravengarden/carrack/go/carrack-transfer/contract"
)

type memoryDriver struct {
	data             []byte
	opens            []ByteRange
	shortFirstBy     uint64
	wrongTotal       bool
	openFailuresLeft int
	nilResponse      bool
}

func (d *memoryDriver) Name() string {
	return "memory"
}

func (d *memoryDriver) Descriptor() contract.DriverDescriptor {
	return ReadOnlyDriverDescriptor(
		"memory", "memory/v1", "memory", "fixture/v1",
		contract.RouteDirectNoAmbientProxy, ^uint64(0)>>1, 1, false,
	)
}

func (d *memoryDriver) ValidateReference(reference string) error {
	if reference != "private-reference" && reference != "other-private-reference" {
		return NewError(ErrorInvalidRequest, "memory.reference", false, nil)
	}
	return nil
}

func (d *memoryDriver) Open(_ context.Context, _ string, requested ByteRange) (*OpenResponse, error) {
	d.opens = append(d.opens, requested)
	if d.openFailuresLeft > 0 {
		d.openFailuresLeft--
		return nil, NewError(ErrorSourceUnavailable, "memory.open", true, io.ErrUnexpectedEOF)
	}
	if d.nilResponse {
		return nil, nil
	}
	end := requested.Offset + requested.Length
	if end > uint64(len(d.data)) {
		return nil, NewError(ErrorProtocol, "memory.range", false, nil)
	}
	bodyEnd := end
	if len(d.opens) == 1 && d.shortFirstBy > 0 && d.shortFirstBy < requested.Length {
		bodyEnd = requested.Offset + d.shortFirstBy
	}
	total := uint64(len(d.data))
	if d.wrongTotal {
		total++
	}
	return &OpenResponse{
		Body:   io.NopCloser(bytes.NewReader(d.data[requested.Offset:bodyEnd])),
		Offset: requested.Offset,
		Length: requested.Length,
		Total:  total,
	}, nil
}

func TestEngineFetchAndAdopt(t *testing.T) {
	t.Parallel()
	data := []byte("the finite source body")
	driver := &memoryDriver{data: data}
	request := testRequest(t, driver, data)
	engine := testEngine()

	receipt, err := engine.Fetch(context.Background(), request)
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}
	if receipt.Action != "downloaded" || receipt.Attempts != 1 || receipt.ResumedBytes != 0 {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
	wantHash := sha256Hex(data)
	if receipt.SHA256 != wantHash || receipt.SourceIdentitySHA256 == "" {
		t.Fatalf("unexpected receipt identity: %+v", receipt)
	}
	content, err := os.ReadFile(request.Destination)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(content, data) {
		t.Fatalf("destination = %q, want %q", content, data)
	}
	if _, err := os.Stat(request.Destination + ".part"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial still exists: %v", err)
	}
	info, err := os.Stat(request.Destination)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("destination mode = %o, want 600", info.Mode().Perm())
	}

	encoded, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte(request.Reference)) || bytes.Contains(encoded, []byte(filepath.Dir(request.Destination))) {
		t.Fatalf("receipt leaked a physical identity: %s", encoded)
	}
	stateContent, err := os.ReadFile(transferStatePath(request.StateDirectory, request.LogicalPath))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(stateContent, []byte(request.Reference)) || bytes.Contains(stateContent, []byte(filepath.Dir(request.Destination))) {
		t.Fatalf("state leaked a physical identity: %s", stateContent)
	}

	driver.opens = nil
	adopted, err := engine.Fetch(context.Background(), request)
	if err != nil {
		t.Fatalf("adopt Fetch() error = %v", err)
	}
	if adopted.Action != "adopted" || len(driver.opens) != 0 {
		t.Fatalf("adoption did source I/O: receipt=%+v opens=%+v", adopted, driver.opens)
	}
}

func TestEngineResumesPartial(t *testing.T) {
	t.Parallel()
	data := []byte("resume this exact body")
	driver := &memoryDriver{data: data}
	request := testRequest(t, driver, data)
	if err := os.MkdirAll(filepath.Dir(request.Destination), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := writeTransferState(
		request.StateDirectory,
		request.LogicalPath,
		newTransferState(request, request.ExpectedSHA256, ""),
	); err != nil {
		t.Fatal(err)
	}
	const resumed = 7
	if err := os.WriteFile(request.Destination+".part", data[:resumed], 0o600); err != nil {
		t.Fatal(err)
	}

	receipt, err := testEngine().Fetch(context.Background(), request)
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}
	if receipt.Action != "resumed" || receipt.ResumedBytes != resumed {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
	wantOpen := ByteRange{Offset: resumed, Length: uint64(len(data) - resumed)}
	if !slices.Equal(driver.opens, []ByteRange{wantOpen}) {
		t.Fatalf("opens = %+v, want %+v", driver.opens, wantOpen)
	}
}

func TestEngineRetriesFromDurableProgress(t *testing.T) {
	t.Parallel()
	data := []byte("a source body that is interrupted once")
	driver := &memoryDriver{data: data, shortFirstBy: 9}
	request := testRequest(t, driver, data)

	receipt, err := testEngine().Fetch(context.Background(), request)
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}
	if receipt.Attempts != 2 || receipt.SHA256 != sha256Hex(data) {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
	if len(driver.opens) != 2 || driver.opens[1].Offset != 9 {
		t.Fatalf("retry did not resume: %+v", driver.opens)
	}
}

func TestEngineRejectsChangedSourceBeforeWriting(t *testing.T) {
	t.Parallel()
	data := []byte("source")
	driver := &memoryDriver{data: data, wrongTotal: true}
	request := testRequest(t, driver, data)

	_, err := testEngine().Fetch(context.Background(), request)
	assertErrorCode(t, err, ErrorIntegrity)
	info, statErr := os.Stat(request.Destination + ".part")
	if statErr != nil {
		t.Fatal(statErr)
	}
	if info.Size() != 0 {
		t.Fatalf("partial size = %d, want 0", info.Size())
	}
}

func TestEngineRemovesFullPartialWithWrongExpectedHash(t *testing.T) {
	t.Parallel()
	data := []byte("wrong hash source")
	driver := &memoryDriver{data: data}
	request := testRequest(t, driver, data)
	request.ExpectedSHA256 = sha256Hex([]byte("different"))
	if err := os.MkdirAll(filepath.Dir(request.Destination), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := writeTransferState(
		request.StateDirectory,
		request.LogicalPath,
		newTransferState(request, request.ExpectedSHA256, ""),
	); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(request.Destination+".part", data, 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := testEngine().Fetch(context.Background(), request)
	assertErrorCode(t, err, ErrorIntegrity)
	if _, statErr := os.Stat(request.Destination + ".part"); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("invalid partial was retained: %v", statErr)
	}
}

func TestEngineRejectsPartialBoundToDifferentSource(t *testing.T) {
	t.Parallel()
	data := []byte("source-bound partial")
	driver := &memoryDriver{data: data}
	request := testRequest(t, driver, data)
	if err := os.MkdirAll(filepath.Dir(request.Destination), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := writeTransferState(
		request.StateDirectory,
		request.LogicalPath,
		newTransferState(request, request.ExpectedSHA256, ""),
	); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(request.Destination+".part", data[:5], 0o600); err != nil {
		t.Fatal(err)
	}
	request.Reference = "other-private-reference"

	_, err := testEngine().Fetch(context.Background(), request)
	assertErrorCode(t, err, ErrorDestinationConflict)
	if len(driver.opens) != 0 {
		t.Fatalf("mismatched partial caused source I/O: %+v", driver.opens)
	}
}

func TestEngineRequiresStateToAdoptWithoutUpstreamHash(t *testing.T) {
	t.Parallel()
	data := []byte("same-size identity matters")
	driver := &memoryDriver{data: data}
	request := testRequest(t, driver, data)
	request.ExpectedSHA256 = ""
	if err := os.MkdirAll(filepath.Dir(request.Destination), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(request.Destination, data, 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := testEngine().Fetch(context.Background(), request)
	assertErrorCode(t, err, ErrorDestinationConflict)
	if len(driver.opens) != 0 {
		t.Fatalf("unbound final caused source I/O: %+v", driver.opens)
	}
}

func TestEngineNeverOverwritesConflictingFinal(t *testing.T) {
	t.Parallel()
	data := []byte("expected")
	driver := &memoryDriver{data: data}
	request := testRequest(t, driver, data)
	if err := os.MkdirAll(filepath.Dir(request.Destination), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(request.Destination, []byte("conflict"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := testEngine().Fetch(context.Background(), request)
	assertErrorCode(t, err, ErrorDestinationConflict)
	content, readErr := os.ReadFile(request.Destination)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(content) != "conflict" {
		t.Fatalf("conflicting final was overwritten: %q", content)
	}
}

func TestEngineRetriesClassifiedOpenFailure(t *testing.T) {
	t.Parallel()
	data := []byte("retry")
	driver := &memoryDriver{data: data, openFailuresLeft: 1}
	request := testRequest(t, driver, data)
	receipt, err := testEngine().Fetch(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.Attempts != 2 {
		t.Fatalf("attempts = %d, want 2", receipt.Attempts)
	}
}

func TestEngineRejectsNilDriverResponse(t *testing.T) {
	t.Parallel()
	data := []byte("invalid response")
	driver := &memoryDriver{data: data, nilResponse: true}
	request := testRequest(t, driver, data)

	_, err := testEngine().Fetch(context.Background(), request)
	assertErrorCode(t, err, ErrorProtocol)
}

func testRequest(t *testing.T, driver Driver, data []byte) Request {
	t.Helper()
	root := t.TempDir()
	return Request{
		Driver:                 driver,
		Reference:              "private-reference",
		Destination:            filepath.Join(root, "data", "melt", "raw", "object.zip"),
		StateDirectory:         filepath.Join(root, "state"),
		LogicalPath:            "/carrack/melt/raw/object.zip",
		ExpectedBytes:          uint64(len(data)),
		MaximumBytes:           uint64(len(data)),
		ExpectedSHA256:         sha256Hex(data),
		MaximumAttempts:        3,
		InitialBackoff:         time.Nanosecond,
		MaximumBackoff:         time.Nanosecond,
		RangeConcurrency:       DefaultRangeConcurrency,
		RangeBytes:             DefaultRangeBytes,
		ParallelThresholdBytes: DefaultParallelThresholdBytes,
	}
}

func testEngine() *Engine {
	engine := NewEngine()
	engine.sleep = func(context.Context, time.Duration) error { return nil }
	return engine
}

func sha256Hex(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func assertErrorCode(t *testing.T, err error, want ErrorCode) {
	t.Helper()
	if err == nil {
		t.Fatalf("error = nil, want %s", want)
	}
	code, _, _ := Classify(err)
	if code != want {
		t.Fatalf("error code = %s, want %s (error %v)", code, want, err)
	}
}
