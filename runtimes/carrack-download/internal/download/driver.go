package download

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"math"

	"github.com/dravengarden/carrack/go/carrack-transfer/contract"
)

// ByteRange is an exact finite range. Length must be positive.
type ByteRange struct {
	Offset uint64
	Length uint64
}

// OpenResponse describes the exact bytes exposed by Body and the full source
// object size. Drivers must validate provider-specific response metadata before
// returning it.
type OpenResponse struct {
	Body   io.ReadCloser
	Offset uint64
	Length uint64
	Total  uint64
}

// Driver adapts one remote object protocol to Carrack's finite byte-range
// contract. Discovery, scheduling, and lifecycle decisions remain outside this
// interface.
type Driver interface {
	Name() string
	Descriptor() contract.DriverDescriptor
	ValidateReference(reference string) error
	Open(context.Context, string, ByteRange) (*OpenResponse, error)
}

// DefaultRangeConcurrencyFor returns the bounded default for one driver.
func DefaultRangeConcurrencyFor(driver Driver) int {
	if driver == nil {
		return 1
	}
	descriptor := driver.Descriptor()
	if descriptor.ValidateActive() != nil || descriptor.Capabilities.ExactRangeRead != contract.CapabilitySupported {
		return 1
	}
	limit := int(descriptor.Limits.MaximumConcurrency)
	if limit < 2 {
		return 1
	}
	return min(DefaultRangeConcurrency, limit)
}

// ReadOnlyDriverDescriptor builds the complete active contract for one exact-
// range download driver. Drivers still own their protocol and route choices.
func ReadOnlyDriverDescriptor(kind, version, protocol, generation string, route contract.PayloadRoute, maximumBytes uint64, maximumConcurrency uint32, stableVersion bool) contract.DriverDescriptor {
	versionSupport := contract.CapabilityUnsupported
	if stableVersion {
		versionSupport = contract.CapabilitySupported
	}
	if maximumBytes == 0 || maximumBytes > math.MaxInt64 {
		maximumBytes = math.MaxInt64
	}
	return contract.DriverDescriptor{
		Schema: contract.DriverDescriptorSchema, DriverKind: kind,
		DriverVersion: version, ProtocolFamily: protocol,
		CapabilityGeneration: generation, Activation: contract.ActivationActive,
		PayloadRoute: route,
		Capabilities: contract.DriverCapabilities{
			Stat: contract.CapabilitySupported, List: contract.CapabilityUnsupported,
			Read: contract.CapabilitySupported, ExactRangeRead: contract.CapabilitySupported,
			Write: contract.CapabilityUnsupported, ConditionalCreate: contract.CapabilityUnsupported,
			Delete:         contract.CapabilityUnsupported,
			MultipartWrite: contract.CapabilityUnsupported, ResumableMultipart: contract.CapabilityUnsupported,
			AuthoritativePartListing: contract.CapabilityUnsupported,
			StableVersionIdentity:    versionSupport, ServerSHA256: contract.CapabilityUnsupported,
		},
		Limits: contract.DriverLimits{
			MaximumObjectBytes: maximumBytes, MaximumRangeBytes: maximumBytes,
			MaximumConcurrency: maximumConcurrency,
		},
	}
}

// SourceIdentity returns a non-reversible receipt identity. The physical
// locator itself must never enter receipts, logs, or command arguments.
func SourceIdentity(driverName, reference string) string {
	hash := sha256.New()
	_, _ = io.WriteString(hash, driverName)
	_, _ = hash.Write([]byte{0})
	_, _ = io.WriteString(hash, reference)
	return hex.EncodeToString(hash.Sum(nil))
}

// Inspection is the bounded source metadata emitted by Inspect.
type Inspection struct {
	Schema                 string `json:"schema"`
	Driver                 string `json:"driver"`
	DriverVersion          string `json:"driver_version"`
	CapabilityGeneration   string `json:"capability_generation"`
	DriverDescriptorSHA256 string `json:"driver_descriptor_sha256"`
	SourceIdentitySHA256   string `json:"source_identity_sha256"`
	Bytes                  uint64 `json:"bytes"`
}

// Inspect reads at most one source byte and returns the source's declared total
// size. It is metadata discovery, not acceptance evidence for the body.
func Inspect(ctx context.Context, driver Driver, reference string) (Inspection, error) {
	if driver == nil || reference == "" {
		return Inspection{}, NewError(ErrorInvalidRequest, "inspect.validate", false, nil)
	}
	if err := driver.ValidateReference(reference); err != nil {
		return Inspection{}, err
	}
	descriptor := driver.Descriptor()
	if err := descriptor.ValidateActive(); err != nil || descriptor.DriverKind != driver.Name() || !descriptor.Supports([]contract.DriverOperation{contract.OperationRead, contract.OperationExactRangeRead}) {
		return Inspection{}, NewError(ErrorInvalidRequest, "inspect.driver_descriptor", false, err)
	}
	descriptorDigest, err := descriptor.Digest()
	if err != nil {
		return Inspection{}, NewError(ErrorInvalidRequest, "inspect.driver_descriptor", false, err)
	}
	response, err := driver.Open(ctx, reference, ByteRange{Offset: 0, Length: 1})
	if err != nil {
		return Inspection{}, err
	}
	defer response.Body.Close()
	if response.Offset != 0 || response.Length != 1 || response.Total == 0 {
		return Inspection{}, NewError(ErrorProtocol, "inspect.response", false, nil)
	}
	return Inspection{
		Schema:                 "carrack-download-inspection/v2",
		Driver:                 driver.Name(),
		DriverVersion:          descriptor.DriverVersion,
		CapabilityGeneration:   descriptor.CapabilityGeneration,
		DriverDescriptorSHA256: descriptorDigest,
		SourceIdentitySHA256:   SourceIdentity(driver.Name(), reference),
		Bytes:                  response.Total,
	}, nil
}
