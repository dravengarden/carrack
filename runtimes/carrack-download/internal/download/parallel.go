package download

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	rangeReceiptSchema                 = "carrack-download-range-receipt/v1"
	maximumRangeReceiptBytes           = 4 * 1024
	rangeReceiptTemporaryPrefix        = ".range-receipt-"
	maximumPlannedRanges        uint64 = 1024 * 1024
)

type plannedRange struct {
	Offset uint64
	Length uint64
}

type rangeReceipt struct {
	Schema               string `json:"schema"`
	Driver               string `json:"driver"`
	SourceIdentitySHA256 string `json:"source_identity_sha256"`
	LogicalPath          string `json:"logical_path"`
	Offset               uint64 `json:"offset"`
	Length               uint64 `json:"length"`
	SHA256               string `json:"sha256"`
}

type rangeResult struct {
	Range    plannedRange
	SHA256   string
	Attempts int
	Err      error
}

func shouldFetchParallel(request Request, partPath string, partialFound bool) bool {
	if request.RangeConcurrency <= 1 || request.ExpectedBytes < request.ParallelThresholdBytes ||
		request.ExpectedBytes <= request.RangeBytes {
		return false
	}
	if !partialFound {
		return true
	}
	info, err := os.Lstat(partPath)
	return err != nil || info.Size() < 0 || uint64(info.Size()) != request.ExpectedBytes
}

func (e *Engine) fetchParallel(
	ctx context.Context,
	request Request,
	expectedHash string,
	state transferState,
	stateFound bool,
	partialFound bool,
	startedAt time.Time,
) (Receipt, error) {
	partPath := request.Destination + ".part"
	part, ranges, resumedBytes, err := prepareParallelTransfer(
		request,
		expectedHash,
		state,
		stateFound,
		partialFound,
	)
	if err != nil {
		return Receipt{}, err
	}
	partOpen := true
	defer func() {
		if partOpen {
			_ = part.Close()
		}
	}()

	attempts, err := e.fetchRanges(ctx, request, part, ranges)
	if err != nil {
		return Receipt{}, err
	}
	if err := part.Sync(); err != nil {
		return Receipt{}, NewError(ErrorLocalIO, "partial.sync", false, err)
	}
	info, err := part.Stat()
	if err != nil {
		return Receipt{}, NewError(ErrorLocalIO, "partial.stat", false, err)
	}
	if info.Size() < 0 || uint64(info.Size()) != request.ExpectedBytes {
		return Receipt{}, NewError(ErrorIntegrity, "partial.size", false, nil)
	}
	digest, err := hashFile(partPath)
	if err != nil {
		return Receipt{}, err
	}
	if expectedHash != "" && digest != expectedHash {
		_ = part.Close()
		partOpen = false
		_ = os.Remove(partPath)
		_ = removeRangeState(request.StateDirectory, request.LogicalPath)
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
	if err := removeRangeState(request.StateDirectory, request.LogicalPath); err != nil {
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

func prepareParallelTransfer(
	request Request,
	expectedHash string,
	state transferState,
	stateFound bool,
	partialFound bool,
) (*os.File, []plannedRange, uint64, error) {
	partPath := request.Destination + ".part"
	parallelState := state
	if !stateFound || !state.isParallel() {
		if err := requireRangeStateAbsent(request.StateDirectory, request.LogicalPath); err != nil {
			return nil, nil, 0, err
		}
		prefixBytes, prefixHash, err := sequentialPrefix(partPath, request.ExpectedBytes, partialFound)
		if err != nil {
			return nil, nil, 0, err
		}
		parallelState = newParallelTransferState(
			request,
			expectedHash,
			request.RangeBytes,
			prefixBytes,
			prefixHash,
		)
		if err := writeTransferState(request.StateDirectory, request.LogicalPath, parallelState); err != nil {
			return nil, nil, 0, err
		}
	}

	part, err := openParallelPartial(partPath, request.ExpectedBytes, parallelState.PrefixBytes)
	if err != nil {
		return nil, nil, 0, err
	}
	if err := ensureRangeStateDirectory(request.StateDirectory, request.LogicalPath); err != nil {
		_ = part.Close()
		return nil, nil, 0, err
	}
	if parallelState.PrefixBytes > 0 {
		digest, hashErr := hashFileRange(part, 0, parallelState.PrefixBytes)
		if hashErr != nil {
			_ = part.Close()
			return nil, nil, 0, hashErr
		}
		if digest != parallelState.PrefixSHA256 {
			_ = part.Close()
			return nil, nil, 0, NewError(ErrorIntegrity, "partial.prefix_hash", false, nil)
		}
	}

	planned, err := planRanges(parallelState.PrefixBytes, request.ExpectedBytes, parallelState.RangeBytes)
	if err != nil {
		_ = part.Close()
		return nil, nil, 0, err
	}
	pending, resumedRangeBytes, err := pendingRanges(request, part, planned)
	if err != nil {
		_ = part.Close()
		return nil, nil, 0, err
	}
	return part, pending, parallelState.PrefixBytes + resumedRangeBytes, nil
}

func sequentialPrefix(partPath string, expectedBytes uint64, partialFound bool) (uint64, string, error) {
	if !partialFound {
		return 0, "", nil
	}
	info, err := os.Lstat(partPath)
	if err != nil {
		return 0, "", NewError(ErrorLocalIO, "partial.stat", false, err)
	}
	if !info.Mode().IsRegular() || info.Size() < 0 || uint64(info.Size()) >= expectedBytes {
		return 0, "", NewError(ErrorIntegrity, "partial.size", false, nil)
	}
	if info.Size() == 0 {
		return 0, "", nil
	}
	digest, err := hashFile(partPath)
	if err != nil {
		return 0, "", err
	}
	return uint64(info.Size()), digest, nil
}

func openParallelPartial(partPath string, expectedBytes, prefixBytes uint64) (*os.File, error) {
	if info, err := os.Lstat(partPath); err == nil && !info.Mode().IsRegular() {
		return nil, NewError(ErrorDestinationConflict, "partial.validate", false, nil)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, NewError(ErrorLocalIO, "partial.stat", false, err)
	}
	file, err := os.OpenFile(partPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, NewError(ErrorLocalIO, "partial.open", false, err)
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return nil, NewError(ErrorLocalIO, "partial.mode", false, err)
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, NewError(ErrorLocalIO, "partial.stat", false, err)
	}
	if info.Size() < 0 || (uint64(info.Size()) != prefixBytes && uint64(info.Size()) != expectedBytes) {
		_ = file.Close()
		return nil, NewError(ErrorIntegrity, "partial.size", false, nil)
	}
	if uint64(info.Size()) == prefixBytes {
		if err := file.Truncate(int64(expectedBytes)); err != nil {
			_ = file.Close()
			return nil, NewError(ErrorLocalIO, "partial.preallocate", false, err)
		}
	}
	return file, nil
}

func planRanges(start, total, rangeBytes uint64) ([]plannedRange, error) {
	remaining := total - start
	rangeCount := (remaining-1)/rangeBytes + 1
	if rangeCount > maximumPlannedRanges {
		return nil, NewError(ErrorInvalidRequest, "request.parallel_ranges", false, nil)
	}
	ranges := make([]plannedRange, 0, int(rangeCount))
	for offset := start; offset < total; offset += rangeBytes {
		length := rangeBytes
		if total-offset < length {
			length = total - offset
		}
		ranges = append(ranges, plannedRange{Offset: offset, Length: length})
	}
	return ranges, nil
}

func pendingRanges(
	request Request,
	part *os.File,
	planned []plannedRange,
) ([]plannedRange, uint64, error) {
	pending := make([]plannedRange, 0, len(planned))
	var resumed uint64
	for _, candidate := range planned {
		receipt, found, err := readRangeReceipt(request, candidate)
		if err != nil {
			return nil, 0, err
		}
		if !found {
			pending = append(pending, candidate)
			continue
		}
		digest, err := hashFileRange(part, candidate.Offset, candidate.Length)
		if err != nil {
			return nil, 0, err
		}
		if digest != receipt.SHA256 {
			if err := removeRangeReceipt(request, candidate); err != nil {
				return nil, 0, err
			}
			pending = append(pending, candidate)
			continue
		}
		resumed += candidate.Length
	}
	return pending, resumed, nil
}

func (e *Engine) fetchRanges(
	ctx context.Context,
	request Request,
	part *os.File,
	ranges []plannedRange,
) (int, error) {
	if len(ranges) == 0 {
		return 0, nil
	}
	workerCount := min(request.RangeConcurrency, len(ranges))
	runContext, cancel := context.WithCancel(ctx)
	defer cancel()
	tasks := make(chan plannedRange)
	results := make(chan rangeResult, workerCount)

	var workers sync.WaitGroup
	workers.Add(workerCount)
	for range workerCount {
		go func() {
			defer workers.Done()
			for candidate := range tasks {
				result := e.fetchRange(runContext, request, part, candidate)
				results <- result
				if result.Err != nil {
					return
				}
			}
		}()
	}
	go func() {
		defer close(tasks)
		for _, candidate := range ranges {
			select {
			case tasks <- candidate:
			case <-runContext.Done():
				return
			}
		}
	}()
	go func() {
		workers.Wait()
		close(results)
	}()

	attempts := 0
	var firstError error
	for result := range results {
		attempts += result.Attempts
		if result.Err != nil {
			firstError = preferParallelError(firstError, result.Err)
			cancel()
			continue
		}
		if err := part.Sync(); err != nil {
			firstError = preferParallelError(firstError, NewError(ErrorLocalIO, "partial.sync", false, err))
			cancel()
			continue
		}
		if err := writeRangeReceipt(request, result.Range, result.SHA256); err != nil {
			firstError = preferParallelError(firstError, err)
			cancel()
		}
	}
	if firstError != nil {
		return attempts, firstError
	}
	return attempts, nil
}

func (e *Engine) fetchRange(
	ctx context.Context,
	request Request,
	part *os.File,
	candidate plannedRange,
) rangeResult {
	current := candidate.Offset
	remaining := candidate.Length
	attempts := 0
	backoff := request.InitialBackoff
	hasher := sha256.New()
	buffer := make([]byte, copyBufferSize)

	for remaining > 0 {
		if err := ctx.Err(); err != nil {
			return failedRange(candidate, attempts, ErrorCanceled, "fetch.context", false, err)
		}
		attempts++
		response, openErr := request.Driver.Open(ctx, request.Reference, ByteRange{
			Offset: current,
			Length: remaining,
		})
		if openErr != nil {
			if attempts < request.MaximumAttempts && isRetryable(openErr) {
				if err := e.sleep(ctx, backoff); err != nil {
					return failedRange(candidate, attempts, ErrorCanceled, "fetch.backoff", false, err)
				}
				backoff = nextBackoff(backoff, request.MaximumBackoff)
				continue
			}
			return rangeResult{Range: candidate, Attempts: attempts, Err: openErr}
		}
		if response == nil || response.Body == nil {
			return failedRange(candidate, attempts, ErrorProtocol, "source.response", false, nil)
		}
		if response.Offset != current || response.Length != remaining || response.Total != request.ExpectedBytes {
			_ = response.Body.Close()
			return failedRange(candidate, attempts, ErrorIntegrity, "source.identity", false, nil)
		}

		written, sourceErr, localErr, overrun := copyExactAt(part, current, hasher, response.Body, remaining, buffer)
		closeErr := response.Body.Close()
		current += written
		remaining -= written
		if localErr != nil {
			return failedRange(candidate, attempts, ErrorLocalIO, "partial.write", false, localErr)
		}
		if overrun {
			return failedRange(candidate, attempts, ErrorLimitExceeded, "source.length", false, nil)
		}
		if sourceErr == nil && closeErr != nil {
			sourceErr = closeErr
		}
		if sourceErr != nil {
			if err := ctx.Err(); err != nil {
				return failedRange(candidate, attempts, ErrorCanceled, "fetch.context", false, err)
			}
			if attempts < request.MaximumAttempts {
				if err := e.sleep(ctx, backoff); err != nil {
					return failedRange(candidate, attempts, ErrorCanceled, "fetch.backoff", false, err)
				}
				backoff = nextBackoff(backoff, request.MaximumBackoff)
				continue
			}
			return failedRange(candidate, attempts, ErrorSourceUnavailable, "source.read", true, sourceErr)
		}
	}

	return rangeResult{
		Range:    candidate,
		SHA256:   hex.EncodeToString(hasher.Sum(nil)),
		Attempts: attempts,
	}
}

func failedRange(
	candidate plannedRange,
	attempts int,
	code ErrorCode,
	operation string,
	retryable bool,
	err error,
) rangeResult {
	return rangeResult{
		Range:    candidate,
		Attempts: attempts,
		Err:      NewError(code, operation, retryable, err),
	}
}

func copyExactAt(
	destination io.WriterAt,
	offset uint64,
	hasher hash.Hash,
	source io.Reader,
	length uint64,
	buffer []byte,
) (uint64, error, error, bool) {
	remaining := length
	var written uint64
	emptyReads := 0
	for remaining > 0 {
		chunk := min(uint64(len(buffer)), remaining)
		count, readErr := source.Read(buffer[:int(chunk)])
		if count > 0 {
			emptyReads = 0
			fileCount, writeErr := destination.WriteAt(buffer[:count], int64(offset+written))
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

func preferParallelError(current, candidate error) error {
	if current == nil {
		return candidate
	}
	currentCode, _, _ := Classify(current)
	candidateCode, _, _ := Classify(candidate)
	if currentCode == ErrorCanceled && candidateCode != ErrorCanceled {
		return candidate
	}
	return current
}

func planRangeReceipt(request Request, candidate plannedRange, digest string) rangeReceipt {
	return rangeReceipt{
		Schema:               rangeReceiptSchema,
		Driver:               request.Driver.Name(),
		SourceIdentitySHA256: SourceIdentity(request.Driver.Name(), request.Reference),
		LogicalPath:          request.LogicalPath,
		Offset:               candidate.Offset,
		Length:               candidate.Length,
		SHA256:               digest,
	}
}

func writeRangeReceipt(request Request, candidate plannedRange, digest string) error {
	directory := rangeStateDirectory(request.StateDirectory, request.LogicalPath)
	temporary, err := os.CreateTemp(directory, rangeReceiptTemporaryPrefix)
	if err != nil {
		return NewError(ErrorLocalIO, "range_state.create", false, err)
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
		return NewError(ErrorLocalIO, "range_state.mode", false, err)
	}
	if err := json.NewEncoder(temporary).Encode(planRangeReceipt(request, candidate, digest)); err != nil {
		return NewError(ErrorLocalIO, "range_state.encode", false, err)
	}
	if err := temporary.Sync(); err != nil {
		return NewError(ErrorLocalIO, "range_state.sync", false, err)
	}
	if err := temporary.Close(); err != nil {
		return NewError(ErrorLocalIO, "range_state.close", false, err)
	}
	closed = true
	target := rangeReceiptPath(request.StateDirectory, request.LogicalPath, candidate)
	if err := os.Link(temporaryPath, target); err != nil {
		if errors.Is(err, os.ErrExist) {
			return NewError(ErrorDestinationConflict, "range_state.publish", false, err)
		}
		return NewError(ErrorLocalIO, "range_state.publish", false, err)
	}
	if err := os.Remove(temporaryPath); err != nil {
		return NewError(ErrorLocalIO, "range_state.remove_temporary", false, err)
	}
	if err := syncDirectory(directory); err != nil {
		return err
	}
	return nil
}

func readRangeReceipt(request Request, candidate plannedRange) (rangeReceipt, bool, error) {
	path := rangeReceiptPath(request.StateDirectory, request.LogicalPath, candidate)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return rangeReceipt{}, false, nil
	}
	if err != nil {
		return rangeReceipt{}, false, NewError(ErrorLocalIO, "range_state.stat", false, err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() < 0 ||
		info.Size() > maximumRangeReceiptBytes {
		return rangeReceipt{}, false, NewError(ErrorDestinationConflict, "range_state.validate", false, nil)
	}
	file, err := os.Open(path)
	if err != nil {
		return rangeReceipt{}, false, NewError(ErrorLocalIO, "range_state.open", false, err)
	}
	defer file.Close()
	decoder := json.NewDecoder(io.LimitReader(file, maximumRangeReceiptBytes))
	decoder.DisallowUnknownFields()
	var receipt rangeReceipt
	if err := decoder.Decode(&receipt); err != nil {
		return rangeReceipt{}, false, NewError(ErrorDestinationConflict, "range_state.decode", false, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return rangeReceipt{}, false, NewError(ErrorDestinationConflict, "range_state.trailing", false, err)
	}
	expected := planRangeReceipt(request, candidate, receipt.SHA256)
	if receipt.Schema != expected.Schema || receipt.Driver != expected.Driver ||
		receipt.SourceIdentitySHA256 != expected.SourceIdentitySHA256 ||
		receipt.LogicalPath != expected.LogicalPath || receipt.Offset != expected.Offset ||
		receipt.Length != expected.Length || !validSHA256(receipt.SHA256) {
		return rangeReceipt{}, false, NewError(ErrorDestinationConflict, "range_state.identity", false, nil)
	}
	return receipt, true, nil
}

func removeRangeReceipt(request Request, candidate plannedRange) error {
	path := rangeReceiptPath(request.StateDirectory, request.LogicalPath, candidate)
	if err := os.Remove(path); err != nil {
		return NewError(ErrorLocalIO, "range_state.remove", false, err)
	}
	return syncDirectory(rangeStateDirectory(request.StateDirectory, request.LogicalPath))
}

func ensureRangeStateDirectory(stateDirectory, logicalPath string) error {
	directory := rangeStateDirectory(stateDirectory, logicalPath)
	info, err := os.Lstat(directory)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(directory, 0o700); err != nil {
			return NewError(ErrorLocalIO, "range_state.mkdir", false, err)
		}
		return syncDirectory(stateDirectory)
	}
	if err != nil {
		return NewError(ErrorLocalIO, "range_state.stat", false, err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return NewError(ErrorDestinationConflict, "range_state.validate", false, nil)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return NewError(ErrorLocalIO, "range_state.mode", false, err)
	}
	return nil
}

func requireRangeStateAbsent(stateDirectory, logicalPath string) error {
	_, err := os.Lstat(rangeStateDirectory(stateDirectory, logicalPath))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return NewError(ErrorLocalIO, "range_state.stat", false, err)
	}
	return NewError(ErrorDestinationConflict, "range_state.identity", false, nil)
}

func removeRangeState(stateDirectory, logicalPath string) error {
	directory := rangeStateDirectory(stateDirectory, logicalPath)
	info, err := os.Lstat(directory)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return NewError(ErrorLocalIO, "range_state.stat", false, err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return NewError(ErrorDestinationConflict, "range_state.validate", false, nil)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return NewError(ErrorLocalIO, "range_state.read_directory", false, err)
	}
	for _, entry := range entries {
		entryInfo, err := entry.Info()
		if err != nil {
			return NewError(ErrorLocalIO, "range_state.entry_stat", false, err)
		}
		if !entryInfo.Mode().IsRegular() {
			return NewError(ErrorDestinationConflict, "range_state.entry_validate", false, nil)
		}
		if err := os.Remove(filepath.Join(directory, entry.Name())); err != nil {
			return NewError(ErrorLocalIO, "range_state.entry_remove", false, err)
		}
	}
	if err := os.Remove(directory); err != nil {
		return NewError(ErrorLocalIO, "range_state.remove", false, err)
	}
	return syncDirectory(stateDirectory)
}

func rangeStateDirectory(stateDirectory, logicalPath string) string {
	return filepath.Join(stateDirectory, logicalPathDigest(logicalPath)+".ranges")
}

func rangeReceiptPath(stateDirectory, logicalPath string, candidate plannedRange) string {
	name := fmt.Sprintf("%020d-%020d.json", candidate.Offset, candidate.Length)
	return filepath.Join(rangeStateDirectory(stateDirectory, logicalPath), name)
}

func hashFileRange(file *os.File, offset, length uint64) (string, error) {
	hasher := sha256.New()
	reader := io.NewSectionReader(file, int64(offset), int64(length))
	written, err := io.CopyBuffer(hasher, io.LimitReader(reader, int64(length)), make([]byte, copyBufferSize))
	if err != nil {
		return "", NewError(ErrorLocalIO, "partial.range_hash", false, err)
	}
	if written < 0 || uint64(written) != length {
		return "", NewError(ErrorIntegrity, "partial.range_size", false, nil)
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}
