package download

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dravengarden/carrack/go/carrack-transfer/contract"
)

const (
	copyBufferSize                       = 1024 * 1024
	DefaultRangeConcurrency              = 8
	MaximumRangeConcurrency              = 8
	DefaultRangeBytes             uint64 = 32 * 1024 * 1024
	DefaultParallelThresholdBytes uint64 = 64 * 1024 * 1024
	minimumRangeBytes             uint64 = 1024 * 1024
	maximumRangeBytes             uint64 = 1024 * 1024 * 1024
)

// Request is one finite, explicitly bounded object transfer.
type Request struct {
	Driver                 Driver
	Reference              string
	Destination            string
	StateDirectory         string
	LogicalPath            string
	ExpectedBytes          uint64
	MaximumBytes           uint64
	ExpectedSHA256         string
	MaximumAttempts        int
	InitialBackoff         time.Duration
	MaximumBackoff         time.Duration
	RangeConcurrency       int
	RangeBytes             uint64
	ParallelThresholdBytes uint64
}

// Receipt contains no source locator or physical destination path.
type Receipt struct {
	Schema                 string `json:"schema"`
	Driver                 string `json:"driver"`
	DriverVersion          string `json:"driver_version"`
	CapabilityGeneration   string `json:"capability_generation"`
	DriverDescriptorSHA256 string `json:"driver_descriptor_sha256"`
	SourceIdentitySHA256   string `json:"source_identity_sha256"`
	LogicalPath            string `json:"logical_path"`
	Action                 string `json:"action"`
	Bytes                  uint64 `json:"bytes"`
	SHA256                 string `json:"sha256"`
	ResumedBytes           uint64 `json:"resumed_bytes"`
	Attempts               int    `json:"attempts"`
	StartedAt              string `json:"started_at"`
	CompletedAt            string `json:"completed_at"`
}

// Engine owns resume, limits, full-body hashing, and atomic promotion.
type Engine struct {
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}

func NewEngine() *Engine {
	return &Engine{
		now: time.Now,
		sleep: func(ctx context.Context, delay time.Duration) error {
			timer := time.NewTimer(delay)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-timer.C:
				return nil
			}
		},
	}
}

func (e *Engine) Fetch(ctx context.Context, request Request) (Receipt, error) {
	startedAt := e.now().UTC()
	expectedHash, err := validateRequest(request)
	if err != nil {
		return Receipt{}, err
	}
	if err := request.Driver.ValidateReference(request.Reference); err != nil {
		return Receipt{}, err
	}
	lock, err := acquireFileLock(request.StateDirectory, request.LogicalPath)
	if err != nil {
		return Receipt{}, err
	}
	defer lock.close()

	if err := os.MkdirAll(filepath.Dir(request.Destination), 0o750); err != nil {
		return Receipt{}, NewError(ErrorLocalIO, "destination.mkdir", false, err)
	}

	expectedState := newTransferState(request, expectedHash, "")
	state, stateFound, err := readTransferState(request.StateDirectory, request.LogicalPath)
	if err != nil {
		return Receipt{}, err
	}
	partPath := request.Destination + ".part"
	if finalHash, found, err := validateFinal(
		request.Destination,
		request.ExpectedBytes,
		expectedHash,
		state,
		stateFound && state.matches(expectedState),
	); err != nil {
		return Receipt{}, err
	} else if found {
		if err := writeTransferState(
			request.StateDirectory,
			request.LogicalPath,
			newTransferState(request, expectedHash, finalHash),
		); err != nil {
			return Receipt{}, err
		}
		if err := removeStalePart(partPath); err != nil {
			return Receipt{}, err
		}
		if err := removeRangeState(request.StateDirectory, request.LogicalPath); err != nil {
			return Receipt{}, err
		}
		return e.receipt(request, "adopted", finalHash, 0, 0, startedAt), nil
	}
	partialFound, err := partialExists(partPath)
	if err != nil {
		return Receipt{}, err
	}
	if partialFound && (!stateFound || !state.matchesIdentity(expectedState)) {
		return Receipt{}, NewError(ErrorDestinationConflict, "partial.identity", false, nil)
	}
	if stateFound && state.isParallel() && !state.matchesIdentity(expectedState) {
		return Receipt{}, NewError(ErrorDestinationConflict, "partial.identity", false, nil)
	}
	if (stateFound && state.isParallel()) || shouldFetchParallel(request, partPath, partialFound) {
		return e.fetchParallel(ctx, request, expectedHash, state, stateFound, partialFound, startedAt)
	}
	if !partialFound {
		if err := writeTransferState(request.StateDirectory, request.LogicalPath, expectedState); err != nil {
			return Receipt{}, err
		}
	}

	part, resumedBytes, hasher, err := openPartial(partPath, request.ExpectedBytes)
	if err != nil {
		return Receipt{}, err
	}
	partOpen := true
	defer func() {
		if partOpen {
			_ = part.Close()
		}
	}()

	if resumedBytes == request.ExpectedBytes {
		digest := hex.EncodeToString(hasher.Sum(nil))
		stateHash := state.CompletedSHA256
		if (expectedHash != "" && digest != expectedHash) ||
			(expectedHash == "" && stateHash != "" && digest != stateHash) {
			_ = part.Close()
			partOpen = false
			_ = os.Remove(partPath)
			_ = removeTransferState(request.StateDirectory, request.LogicalPath)
			return Receipt{}, NewError(ErrorIntegrity, "partial.hash", false, nil)
		}
		if err := writeTransferState(
			request.StateDirectory,
			request.LogicalPath,
			newTransferState(request, expectedHash, digest),
		); err != nil {
			return Receipt{}, err
		}
		if err := removeRangeState(request.StateDirectory, request.LogicalPath); err != nil {
			return Receipt{}, err
		}
		if err := publishPartial(part, partPath, request.Destination); err != nil {
			return Receipt{}, err
		}
		partOpen = false
		return e.receipt(request, "resumed", digest, resumedBytes, 0, startedAt), nil
	}

	current := resumedBytes
	attempts := 0
	backoff := request.InitialBackoff
	buffer := make([]byte, copyBufferSize)
	for current < request.ExpectedBytes {
		if err := ctx.Err(); err != nil {
			return Receipt{}, NewError(ErrorCanceled, "fetch.context", false, err)
		}
		attempts++
		remaining := request.ExpectedBytes - current
		response, openErr := request.Driver.Open(ctx, request.Reference, ByteRange{
			Offset: current,
			Length: remaining,
		})
		if openErr != nil {
			if attempts < request.MaximumAttempts && isRetryable(openErr) {
				if err := e.sleep(ctx, backoff); err != nil {
					return Receipt{}, NewError(ErrorCanceled, "fetch.backoff", false, err)
				}
				backoff = nextBackoff(backoff, request.MaximumBackoff)
				continue
			}
			return Receipt{}, openErr
		}
		if response == nil || response.Body == nil {
			return Receipt{}, NewError(ErrorProtocol, "source.response", false, nil)
		}

		if response.Offset != current || response.Length != remaining || response.Total != request.ExpectedBytes {
			_ = response.Body.Close()
			return Receipt{}, NewError(ErrorIntegrity, "source.identity", false, nil)
		}

		written, sourceErr, localErr, overrun := copyExact(part, hasher, response.Body, remaining, buffer)
		closeErr := response.Body.Close()
		current += written
		if localErr != nil {
			return Receipt{}, NewError(ErrorLocalIO, "partial.write", false, localErr)
		}
		if overrun {
			return Receipt{}, NewError(ErrorLimitExceeded, "source.length", false, nil)
		}
		if sourceErr == nil && closeErr != nil {
			sourceErr = closeErr
		}
		if sourceErr != nil {
			if err := part.Sync(); err != nil {
				return Receipt{}, NewError(ErrorLocalIO, "partial.sync", false, err)
			}
			if attempts < request.MaximumAttempts {
				if err := e.sleep(ctx, backoff); err != nil {
					return Receipt{}, NewError(ErrorCanceled, "fetch.backoff", false, err)
				}
				backoff = nextBackoff(backoff, request.MaximumBackoff)
				continue
			}
			return Receipt{}, NewError(ErrorSourceUnavailable, "source.read", true, sourceErr)
		}
	}

	digest := hex.EncodeToString(hasher.Sum(nil))
	if expectedHash != "" && digest != expectedHash {
		_ = part.Close()
		partOpen = false
		_ = os.Remove(partPath)
		_ = removeTransferState(request.StateDirectory, request.LogicalPath)
		return Receipt{}, NewError(ErrorIntegrity, "download.hash", false, nil)
	}
	if err := writeTransferState(
		request.StateDirectory,
		request.LogicalPath,
		newTransferState(request, expectedHash, digest),
	); err != nil {
		return Receipt{}, err
	}
	if err := publishPartial(part, partPath, request.Destination); err != nil {
		return Receipt{}, err
	}
	partOpen = false
	action := "downloaded"
	if resumedBytes > 0 {
		action = "resumed"
	}
	return e.receipt(request, action, digest, resumedBytes, attempts, startedAt), nil
}

func validateRequest(request Request) (string, error) {
	if request.Driver == nil || request.Reference == "" || request.LogicalPath == "" ||
		!filepath.IsAbs(request.Destination) || !filepath.IsAbs(request.StateDirectory) {
		return "", NewError(ErrorInvalidRequest, "request.validate", false, nil)
	}
	if request.ExpectedBytes == 0 || request.ExpectedBytes > math.MaxInt64 ||
		request.MaximumBytes < request.ExpectedBytes {
		return "", NewError(ErrorInvalidRequest, "request.bounds", false, nil)
	}
	descriptor := request.Driver.Descriptor()
	if err := descriptor.ValidateActive(); err != nil || descriptor.DriverKind != request.Driver.Name() ||
		!descriptor.Supports([]contract.DriverOperation{contract.OperationRead, contract.OperationExactRangeRead}) ||
		request.MaximumBytes > descriptor.Limits.MaximumObjectBytes {
		return "", NewError(ErrorInvalidRequest, "request.driver_descriptor", false, err)
	}
	if request.MaximumAttempts < 1 || request.MaximumAttempts > 20 ||
		request.InitialBackoff <= 0 || request.MaximumBackoff < request.InitialBackoff {
		return "", NewError(ErrorInvalidRequest, "request.retry", false, nil)
	}
	if request.RangeConcurrency < 1 || request.RangeConcurrency > MaximumRangeConcurrency ||
		request.RangeBytes < minimumRangeBytes || request.RangeBytes > maximumRangeBytes ||
		request.RangeBytes > descriptor.Limits.MaximumRangeBytes || request.ParallelThresholdBytes == 0 {
		return "", NewError(ErrorInvalidRequest, "request.parallel", false, nil)
	}
	if request.RangeConcurrency > 1 && request.ExpectedBytes >= request.ParallelThresholdBytes &&
		request.ExpectedBytes > request.RangeBytes &&
		request.RangeConcurrency > DefaultRangeConcurrencyFor(request.Driver) {
		return "", NewError(ErrorInvalidRequest, "request.driver_concurrency", false, nil)
	}
	if request.RangeConcurrency > 1 && request.ExpectedBytes >= request.ParallelThresholdBytes &&
		request.ExpectedBytes > request.RangeBytes &&
		((request.ExpectedBytes-1)/request.RangeBytes)+1 > maximumPlannedRanges {
		return "", NewError(ErrorInvalidRequest, "request.parallel_ranges", false, nil)
	}
	expectedHash := strings.ToLower(strings.TrimSpace(request.ExpectedSHA256))
	if expectedHash != "" {
		decoded, err := hex.DecodeString(expectedHash)
		if err != nil || len(decoded) != sha256.Size {
			return "", NewError(ErrorInvalidRequest, "request.sha256", false, err)
		}
	}
	return expectedHash, nil
}

func validateFinal(
	destination string,
	expectedBytes uint64,
	expectedHash string,
	state transferState,
	stateMatches bool,
) (string, bool, error) {
	info, err := os.Lstat(destination)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, NewError(ErrorLocalIO, "destination.stat", false, err)
	}
	if !info.Mode().IsRegular() || uint64(info.Size()) != expectedBytes {
		return "", false, NewError(ErrorDestinationConflict, "destination.validate", false, nil)
	}
	digest, err := hashFile(destination)
	if err != nil {
		return "", false, err
	}
	if expectedHash != "" && digest != expectedHash {
		return "", false, NewError(ErrorDestinationConflict, "destination.hash", false, nil)
	}
	if expectedHash == "" && (!stateMatches || state.CompletedSHA256 == "" || digest != state.CompletedSHA256) {
		return "", false, NewError(ErrorDestinationConflict, "destination.identity", false, nil)
	}
	return digest, true, nil
}

func partialExists(partPath string) (bool, error) {
	info, err := os.Lstat(partPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, NewError(ErrorLocalIO, "partial.stat", false, err)
	}
	if !info.Mode().IsRegular() {
		return false, NewError(ErrorDestinationConflict, "partial.validate", false, nil)
	}
	return true, nil
}

func removeStalePart(partPath string) error {
	info, err := os.Lstat(partPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return NewError(ErrorLocalIO, "partial.stat", false, err)
	}
	if !info.Mode().IsRegular() {
		return NewError(ErrorDestinationConflict, "partial.validate", false, nil)
	}
	if err := os.Remove(partPath); err != nil {
		return NewError(ErrorLocalIO, "partial.remove", false, err)
	}
	return syncDirectory(filepath.Dir(partPath))
}

func openPartial(partPath string, expectedBytes uint64) (*os.File, uint64, hash.Hash, error) {
	if info, err := os.Lstat(partPath); err == nil && !info.Mode().IsRegular() {
		return nil, 0, nil, NewError(ErrorDestinationConflict, "partial.validate", false, nil)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil, NewError(ErrorLocalIO, "partial.stat", false, err)
	}
	file, err := os.OpenFile(partPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, 0, nil, NewError(ErrorLocalIO, "partial.open", false, err)
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return nil, 0, nil, NewError(ErrorLocalIO, "partial.mode", false, err)
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, 0, nil, NewError(ErrorLocalIO, "partial.stat", false, err)
	}
	if info.Size() < 0 || uint64(info.Size()) > expectedBytes {
		_ = file.Close()
		return nil, 0, nil, NewError(ErrorIntegrity, "partial.size", false, nil)
	}
	hasher := sha256.New()
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		_ = file.Close()
		return nil, 0, nil, NewError(ErrorLocalIO, "partial.seek", false, err)
	}
	if _, err := io.CopyN(hasher, file, info.Size()); err != nil {
		_ = file.Close()
		return nil, 0, nil, NewError(ErrorLocalIO, "partial.hash", false, err)
	}
	if _, err := file.Seek(0, io.SeekEnd); err != nil {
		_ = file.Close()
		return nil, 0, nil, NewError(ErrorLocalIO, "partial.seek", false, err)
	}
	return file, uint64(info.Size()), hasher, nil
}

func copyExact(destination *os.File, hasher hash.Hash, source io.Reader, length uint64, buffer []byte) (uint64, error, error, bool) {
	remaining := length
	var written uint64
	emptyReads := 0
	for remaining > 0 {
		chunk := uint64(len(buffer))
		if remaining < chunk {
			chunk = remaining
		}
		count, readErr := source.Read(buffer[:int(chunk)])
		if count > 0 {
			emptyReads = 0
			fileCount, writeErr := destination.Write(buffer[:count])
			if writeErr != nil || fileCount != count {
				if writeErr == nil {
					writeErr = io.ErrShortWrite
				}
				return written + uint64(fileCount), nil, writeErr, false
			}
			_, _ = hasher.Write(buffer[:count])
			written += uint64(count)
			remaining -= uint64(count)
		} else if readErr == nil {
			emptyReads++
			if emptyReads >= 100 {
				return written, io.ErrNoProgress, nil, false
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) && remaining == 0 {
				return written, nil, nil, false
			}
			return written, readErr, nil, false
		}
	}

	var extra [1]byte
	count, err := source.Read(extra[:])
	if count > 0 {
		return written, nil, nil, true
	}
	if err == nil || errors.Is(err, io.EOF) {
		return written, nil, nil, false
	}
	return written, err, nil, false
}

func hashFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", NewError(ErrorLocalIO, "file.open", false, err)
	}
	defer file.Close()
	hasher := sha256.New()
	if _, err := io.CopyBuffer(hasher, file, make([]byte, copyBufferSize)); err != nil {
		return "", NewError(ErrorLocalIO, "file.hash", false, err)
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func publishPartial(file *os.File, partPath, destination string) error {
	if err := file.Sync(); err != nil {
		return NewError(ErrorLocalIO, "partial.sync", false, err)
	}
	if err := os.Link(partPath, destination); err != nil {
		if errors.Is(err, os.ErrExist) {
			return NewError(ErrorDestinationConflict, "destination.publish", false, err)
		}
		return NewError(ErrorLocalIO, "destination.publish", false, err)
	}
	if err := syncDirectory(filepath.Dir(destination)); err != nil {
		return err
	}
	if err := os.Remove(partPath); err != nil {
		return NewError(ErrorLocalIO, "partial.remove", false, err)
	}
	if err := syncDirectory(filepath.Dir(destination)); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return NewError(ErrorLocalIO, "partial.close", false, err)
	}
	return nil
}

func syncDirectory(directory string) error {
	file, err := os.Open(directory)
	if err != nil {
		return NewError(ErrorLocalIO, "directory.open", false, err)
	}
	defer file.Close()
	if err := file.Sync(); err != nil {
		return NewError(ErrorLocalIO, "directory.sync", false, err)
	}
	return nil
}

func nextBackoff(current, maximum time.Duration) time.Duration {
	if current >= maximum/2 {
		return maximum
	}
	return current * 2
}

func (e *Engine) receipt(request Request, action, digest string, resumedBytes uint64, attempts int, startedAt time.Time) Receipt {
	descriptor := request.Driver.Descriptor()
	descriptorDigest, _ := descriptor.Digest()
	return Receipt{
		Schema:                 "carrack-download-receipt/v2",
		Driver:                 request.Driver.Name(),
		DriverVersion:          descriptor.DriverVersion,
		CapabilityGeneration:   descriptor.CapabilityGeneration,
		DriverDescriptorSHA256: descriptorDigest,
		SourceIdentitySHA256:   SourceIdentity(request.Driver.Name(), request.Reference),
		LogicalPath:            request.LogicalPath,
		Action:                 action,
		Bytes:                  request.ExpectedBytes,
		SHA256:                 digest,
		ResumedBytes:           resumedBytes,
		Attempts:               attempts,
		StartedAt:              startedAt.Format(time.RFC3339Nano),
		CompletedAt:            e.now().UTC().Format(time.RFC3339Nano),
	}
}
