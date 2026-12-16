package download

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	legacyTransferStateSchema         = "carrack-download-state/v1"
	legacyParallelTransferStateSchema = "carrack-download-state/v2"
	transferStateSchema               = "carrack-download-state/v3"
	parallelTransferStateSchema       = "carrack-download-state/v4"
	parallelTransferMode              = "parallel-ranges"
)

type transferState struct {
	Schema                 string `json:"schema"`
	Driver                 string `json:"driver"`
	DriverVersion          string `json:"driver_version,omitempty"`
	CapabilityGeneration   string `json:"capability_generation,omitempty"`
	DriverDescriptorSHA256 string `json:"driver_descriptor_sha256,omitempty"`
	SourceIdentitySHA256   string `json:"source_identity_sha256"`
	LogicalPath            string `json:"logical_path"`
	ExpectedBytes          uint64 `json:"expected_bytes"`
	ExpectedSHA256         string `json:"expected_sha256,omitempty"`
	CompletedSHA256        string `json:"completed_sha256,omitempty"`
	Mode                   string `json:"mode,omitempty"`
	RangeBytes             uint64 `json:"range_bytes,omitempty"`
	PrefixBytes            uint64 `json:"prefix_bytes,omitempty"`
	PrefixSHA256           string `json:"prefix_sha256,omitempty"`
}

func newTransferState(request Request, expectedHash, completedHash string) transferState {
	descriptor := request.Driver.Descriptor()
	descriptorDigest, _ := descriptor.Digest()
	return transferState{
		Schema:                 transferStateSchema,
		Driver:                 request.Driver.Name(),
		DriverVersion:          descriptor.DriverVersion,
		CapabilityGeneration:   descriptor.CapabilityGeneration,
		DriverDescriptorSHA256: descriptorDigest,
		SourceIdentitySHA256:   SourceIdentity(request.Driver.Name(), request.Reference),
		LogicalPath:            request.LogicalPath,
		ExpectedBytes:          request.ExpectedBytes,
		ExpectedSHA256:         expectedHash,
		CompletedSHA256:        completedHash,
	}
}

func newParallelTransferState(request Request, expectedHash string, rangeBytes, prefixBytes uint64, prefixHash string) transferState {
	descriptor := request.Driver.Descriptor()
	descriptorDigest, _ := descriptor.Digest()
	return transferState{
		Schema:                 parallelTransferStateSchema,
		Driver:                 request.Driver.Name(),
		DriverVersion:          descriptor.DriverVersion,
		CapabilityGeneration:   descriptor.CapabilityGeneration,
		DriverDescriptorSHA256: descriptorDigest,
		SourceIdentitySHA256:   SourceIdentity(request.Driver.Name(), request.Reference),
		LogicalPath:            request.LogicalPath,
		ExpectedBytes:          request.ExpectedBytes,
		ExpectedSHA256:         expectedHash,
		Mode:                   parallelTransferMode,
		RangeBytes:             rangeBytes,
		PrefixBytes:            prefixBytes,
		PrefixSHA256:           prefixHash,
	}
}

func (s transferState) matches(other transferState) bool {
	return s.Schema == transferStateSchema &&
		s.matchesIdentity(other) &&
		s.Mode == "" && s.RangeBytes == 0 && s.PrefixBytes == 0 && s.PrefixSHA256 == ""
}

func (s transferState) matchesIdentity(other transferState) bool {
	return (s.Schema == transferStateSchema || s.Schema == parallelTransferStateSchema) &&
		s.Driver == other.Driver &&
		s.DriverVersion == other.DriverVersion &&
		s.CapabilityGeneration == other.CapabilityGeneration &&
		s.DriverDescriptorSHA256 == other.DriverDescriptorSHA256 &&
		s.SourceIdentitySHA256 == other.SourceIdentitySHA256 &&
		s.LogicalPath == other.LogicalPath &&
		s.ExpectedBytes == other.ExpectedBytes &&
		s.ExpectedSHA256 == other.ExpectedSHA256
}

func (s transferState) isParallel() bool {
	return s.Schema == parallelTransferStateSchema && s.Mode == parallelTransferMode
}

func logicalPathDigest(logicalPath string) string {
	digest := sha256.Sum256([]byte(logicalPath))
	return hex.EncodeToString(digest[:])
}

func transferStatePath(stateDirectory, logicalPath string) string {
	return filepath.Join(stateDirectory, logicalPathDigest(logicalPath)+".json")
}

func readTransferState(stateDirectory, logicalPath string) (transferState, bool, error) {
	statePath := transferStatePath(stateDirectory, logicalPath)
	info, err := os.Lstat(statePath)
	if errors.Is(err, os.ErrNotExist) {
		return transferState{}, false, nil
	}
	if err != nil {
		return transferState{}, false, NewError(ErrorLocalIO, "state.stat", false, err)
	}
	if !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > 16*1024 {
		return transferState{}, false, NewError(ErrorDestinationConflict, "state.validate", false, nil)
	}
	file, err := os.Open(statePath)
	if err != nil {
		return transferState{}, false, NewError(ErrorLocalIO, "state.open", false, err)
	}
	defer file.Close()
	decoder := json.NewDecoder(io.LimitReader(file, 16*1024))
	decoder.DisallowUnknownFields()
	var state transferState
	if err := decoder.Decode(&state); err != nil {
		return transferState{}, false, NewError(ErrorDestinationConflict, "state.decode", false, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return transferState{}, false, NewError(ErrorDestinationConflict, "state.trailing", false, err)
	}
	if !validTransferState(state) {
		return transferState{}, false, NewError(ErrorDestinationConflict, "state.validate", false, nil)
	}
	return state, true, nil
}

func validTransferState(state transferState) bool {
	if state.Driver == "" || state.LogicalPath == "" || state.ExpectedBytes == 0 ||
		!validSHA256(state.SourceIdentitySHA256) ||
		(state.ExpectedSHA256 != "" && !validSHA256(state.ExpectedSHA256)) {
		return false
	}
	switch state.Schema {
	case legacyTransferStateSchema:
		return state.DriverVersion == "" && state.CapabilityGeneration == "" && state.DriverDescriptorSHA256 == "" &&
			state.Mode == "" && state.RangeBytes == 0 && state.PrefixBytes == 0 && state.PrefixSHA256 == "" &&
			(state.CompletedSHA256 == "" || validSHA256(state.CompletedSHA256))
	case legacyParallelTransferStateSchema:
		return state.DriverVersion == "" && state.CapabilityGeneration == "" && state.DriverDescriptorSHA256 == "" &&
			validParallelTransferState(state)
	case transferStateSchema:
		return validDriverBinding(state) && state.Mode == "" && state.RangeBytes == 0 && state.PrefixBytes == 0 &&
			state.PrefixSHA256 == "" &&
			(state.CompletedSHA256 == "" || validSHA256(state.CompletedSHA256))
	case parallelTransferStateSchema:
		return validDriverBinding(state) && validParallelTransferState(state)
	default:
		return false
	}
}

func validDriverBinding(state transferState) bool {
	return state.DriverVersion != "" && state.CapabilityGeneration != "" && validSHA256(state.DriverDescriptorSHA256)
}

func validParallelTransferState(state transferState) bool {
	return state.Mode == parallelTransferMode && state.CompletedSHA256 == "" &&
		state.RangeBytes >= minimumRangeBytes && state.RangeBytes <= maximumRangeBytes &&
		state.PrefixBytes < state.ExpectedBytes &&
		((state.ExpectedBytes-state.PrefixBytes-1)/state.RangeBytes)+1 <= maximumPlannedRanges &&
		((state.PrefixBytes == 0 && state.PrefixSHA256 == "") ||
			(state.PrefixBytes > 0 && validSHA256(state.PrefixSHA256)))
}

func validSHA256(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && value == strings.ToLower(value)
}

func writeTransferState(stateDirectory, logicalPath string, state transferState) error {
	if err := os.MkdirAll(stateDirectory, 0o700); err != nil {
		return NewError(ErrorLocalIO, "state.mkdir", false, err)
	}
	temporary, err := os.CreateTemp(stateDirectory, ".download-state-*")
	if err != nil {
		return NewError(ErrorLocalIO, "state.create", false, err)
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
		return NewError(ErrorLocalIO, "state.mode", false, err)
	}
	if err := json.NewEncoder(temporary).Encode(state); err != nil {
		return NewError(ErrorLocalIO, "state.encode", false, err)
	}
	if err := temporary.Sync(); err != nil {
		return NewError(ErrorLocalIO, "state.sync", false, err)
	}
	if err := temporary.Close(); err != nil {
		return NewError(ErrorLocalIO, "state.close", false, err)
	}
	closed = true
	if err := os.Rename(temporaryPath, transferStatePath(stateDirectory, logicalPath)); err != nil {
		return NewError(ErrorLocalIO, "state.publish", false, err)
	}
	return syncDirectory(stateDirectory)
}

func removeTransferState(stateDirectory, logicalPath string) error {
	err := os.Remove(transferStatePath(stateDirectory, logicalPath))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return NewError(ErrorLocalIO, "state.remove", false, err)
	}
	return syncDirectory(stateDirectory)
}
