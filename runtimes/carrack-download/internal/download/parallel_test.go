package download

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/dravengarden/carrack/go/carrack-transfer/contract"
)

type concurrentMemoryDriver struct {
	data           []byte
	requiredActive int
	gate           chan struct{}
	gateOnce       sync.Once

	mu        sync.Mutex
	opens     []ByteRange
	active    int
	maxActive int
}

type gatedBody struct {
	reader  *bytes.Reader
	context context.Context
	gate    <-chan struct{}
	closed  func()

	waitOnce  sync.Once
	waitError error
	closeOnce sync.Once
}

func newConcurrentMemoryDriver(data []byte, requiredActive int) *concurrentMemoryDriver {
	return &concurrentMemoryDriver{
		data:           data,
		requiredActive: requiredActive,
		gate:           make(chan struct{}),
	}
}

func (d *concurrentMemoryDriver) Name() string {
	return "memory"
}

func (d *concurrentMemoryDriver) Descriptor() contract.DriverDescriptor {
	return ReadOnlyDriverDescriptor(
		"memory", "memory/v1", "memory", "fixture/v1",
		contract.RouteDirectNoAmbientProxy, ^uint64(0)>>1, MaximumRangeConcurrency, false,
	)
}

func (d *concurrentMemoryDriver) ValidateReference(reference string) error {
	if reference != "private-reference" {
		return NewError(ErrorInvalidRequest, "memory.reference", false, nil)
	}
	return nil
}

func (d *concurrentMemoryDriver) Open(
	ctx context.Context,
	_ string,
	requested ByteRange,
) (*OpenResponse, error) {
	end := requested.Offset + requested.Length
	if end > uint64(len(d.data)) {
		return nil, NewError(ErrorProtocol, "memory.range", false, nil)
	}
	d.mu.Lock()
	d.opens = append(d.opens, requested)
	d.active++
	if d.active > d.maxActive {
		d.maxActive = d.active
	}
	if d.active >= d.requiredActive {
		d.gateOnce.Do(func() { close(d.gate) })
	}
	d.mu.Unlock()

	body := &gatedBody{
		reader:  bytes.NewReader(d.data[requested.Offset:end]),
		context: ctx,
		gate:    d.gate,
		closed: func() {
			d.mu.Lock()
			d.active--
			d.mu.Unlock()
		},
	}
	return &OpenResponse{
		Body:   body,
		Offset: requested.Offset,
		Length: requested.Length,
		Total:  uint64(len(d.data)),
	}, nil
}

func (d *concurrentMemoryDriver) snapshot() ([]ByteRange, int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.opens), d.maxActive
}

func (b *gatedBody) Read(buffer []byte) (int, error) {
	b.waitOnce.Do(func() {
		select {
		case <-b.gate:
		case <-b.context.Done():
			b.waitError = b.context.Err()
		}
	})
	if b.waitError != nil {
		return 0, b.waitError
	}
	return b.reader.Read(buffer)
}

func (b *gatedBody) Close() error {
	b.closeOnce.Do(b.closed)
	return nil
}

func TestEngineFetchesBoundedParallelRanges(t *testing.T) {
	data := repeatedData(4*int(minimumRangeBytes) + 137)
	driver := newConcurrentMemoryDriver(data, 3)
	request := parallelTestRequest(t, driver, data)
	request.RangeConcurrency = 3

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	receipt, err := testEngine().Fetch(ctx, request)
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}
	if receipt.Action != "downloaded" || receipt.ResumedBytes != 0 || receipt.Attempts != 5 {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
	opens, maxActive := driver.snapshot()
	if maxActive != 3 {
		t.Fatalf("maximum active ranges = %d, want 3", maxActive)
	}
	assertPlannedRanges(t, opens, 0, uint64(len(data)), minimumRangeBytes)
	assertDownloadedBody(t, request, data)
	if _, err := os.Stat(rangeStateDirectory(request.StateDirectory, request.LogicalPath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("range state still exists: %v", err)
	}
}

func TestDriverMustOptIntoConcurrentRanges(t *testing.T) {
	t.Parallel()
	if got := DefaultRangeConcurrencyFor(&memoryDriver{}); got != 1 {
		t.Fatalf("serial driver default = %d, want 1", got)
	}
	if got := DefaultRangeConcurrencyFor(newConcurrentMemoryDriver([]byte("body"), 1)); got != MaximumRangeConcurrency {
		t.Fatalf("concurrent driver default = %d, want %d", got, MaximumRangeConcurrency)
	}
}

func TestEngineResumesVerifiedParallelRange(t *testing.T) {
	data := repeatedData(4*int(minimumRangeBytes) + 137)
	driver := newConcurrentMemoryDriver(data, 2)
	request := parallelTestRequest(t, driver, data)
	completed := plannedRange{Offset: 0, Length: minimumRangeBytes}
	stageParallelRange(t, request, data, completed)

	receipt, err := testEngine().Fetch(context.Background(), request)
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}
	if receipt.Action != "resumed" || receipt.ResumedBytes != minimumRangeBytes || receipt.Attempts != 4 {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
	opens, _ := driver.snapshot()
	for _, opened := range opens {
		if opened.Offset == completed.Offset {
			t.Fatalf("verified range was downloaded again: %+v", opens)
		}
	}
	assertDownloadedBody(t, request, data)
}

func TestEngineRedownloadsCorruptParallelRange(t *testing.T) {
	data := repeatedData(3*int(minimumRangeBytes) + 137)
	driver := newConcurrentMemoryDriver(data, 3)
	request := parallelTestRequest(t, driver, data)
	completed := plannedRange{Offset: 0, Length: minimumRangeBytes}
	stageParallelRange(t, request, data, completed)
	part, err := os.OpenFile(request.Destination+".part", os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.WriteAt([]byte{data[0] ^ 0xff}, 0); err != nil {
		_ = part.Close()
		t.Fatal(err)
	}
	if err := part.Close(); err != nil {
		t.Fatal(err)
	}

	receipt, err := testEngine().Fetch(context.Background(), request)
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}
	if receipt.ResumedBytes != 0 || receipt.Attempts != 4 {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
	opens, _ := driver.snapshot()
	found := false
	for _, opened := range opens {
		if opened.Offset == completed.Offset && opened.Length == completed.Length {
			found = true
		}
	}
	if !found {
		t.Fatalf("corrupt range was not downloaded again: %+v", opens)
	}
	assertDownloadedBody(t, request, data)
}

func TestEngineMigratesSequentialPrefixToParallelRanges(t *testing.T) {
	data := repeatedData(3*int(minimumRangeBytes) + 137)
	driver := newConcurrentMemoryDriver(data, 2)
	request := parallelTestRequest(t, driver, data)
	const prefixBytes = 512 * 1024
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
	if err := os.WriteFile(request.Destination+".part", data[:prefixBytes], 0o600); err != nil {
		t.Fatal(err)
	}

	receipt, err := testEngine().Fetch(context.Background(), request)
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}
	if receipt.Action != "resumed" || receipt.ResumedBytes != prefixBytes {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
	opens, _ := driver.snapshot()
	if len(opens) == 0 {
		t.Fatal("parallel migration performed no source reads")
	}
	for _, opened := range opens {
		if opened.Offset < prefixBytes {
			t.Fatalf("sequential prefix was downloaded again: %+v", opens)
		}
	}
	assertDownloadedBody(t, request, data)
}

func parallelTestRequest(t *testing.T, driver Driver, data []byte) Request {
	t.Helper()
	request := testRequest(t, driver, data)
	request.RangeConcurrency = 3
	request.RangeBytes = minimumRangeBytes
	request.ParallelThresholdBytes = minimumRangeBytes
	return request
}

func stageParallelRange(t *testing.T, request Request, data []byte, completed plannedRange) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(request.Destination), 0o750); err != nil {
		t.Fatal(err)
	}
	state := newParallelTransferState(request, request.ExpectedSHA256, request.RangeBytes, 0, "")
	if err := writeTransferState(request.StateDirectory, request.LogicalPath, state); err != nil {
		t.Fatal(err)
	}
	part, err := openParallelPartial(request.Destination+".part", request.ExpectedBytes, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureRangeStateDirectory(request.StateDirectory, request.LogicalPath); err != nil {
		_ = part.Close()
		t.Fatal(err)
	}
	end := completed.Offset + completed.Length
	if _, err := part.WriteAt(data[completed.Offset:end], int64(completed.Offset)); err != nil {
		_ = part.Close()
		t.Fatal(err)
	}
	if err := part.Sync(); err != nil {
		_ = part.Close()
		t.Fatal(err)
	}
	if err := writeRangeReceipt(
		request,
		completed,
		sha256Hex(data[completed.Offset:end]),
	); err != nil {
		_ = part.Close()
		t.Fatal(err)
	}
	if err := part.Close(); err != nil {
		t.Fatal(err)
	}
}

func assertPlannedRanges(t *testing.T, opens []ByteRange, start, total, rangeBytes uint64) {
	t.Helper()
	slices.SortFunc(opens, func(left, right ByteRange) int {
		if left.Offset < right.Offset {
			return -1
		}
		if left.Offset > right.Offset {
			return 1
		}
		return 0
	})
	planned, err := planRanges(start, total, rangeBytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(opens) != len(planned) {
		t.Fatalf("opened ranges = %+v, want %+v", opens, planned)
	}
	for index, expected := range planned {
		if opens[index].Offset != expected.Offset || opens[index].Length != expected.Length {
			t.Fatalf("opened ranges = %+v, want %+v", opens, planned)
		}
	}
}

func assertDownloadedBody(t *testing.T, request Request, expected []byte) {
	t.Helper()
	content, err := os.ReadFile(request.Destination)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(content, expected) {
		t.Fatal("downloaded body does not match source")
	}
}

func repeatedData(size int) []byte {
	pattern := []byte("carrack-parallel-range-test-")
	return bytes.Repeat(pattern, size/len(pattern)+1)[:size]
}
