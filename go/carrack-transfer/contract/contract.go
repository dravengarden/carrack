// Package contract defines the source-neutral contracts shared by Carrack Go
// data-plane runtimes. Provider discovery and payload semantics do not belong
// in this package.
package contract

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

const (
	DriverDescriptorSchema        = "carrack-transfer-driver/v1"
	ConnectorDescriptorSchema     = "carrack-transfer-connector/v1"
	StoragePoolBindingSchema      = "carrack-storage-pool-binding/v1"
	TransferEndpointBindingSchema = "carrack-transfer-endpoint-binding/v1"
	TransferCompositionSchema     = "carrack-transfer-composition/v1"
	TransferBindingSchema         = "carrack-transfer-binding/v1"
)

type ActivationState string

const (
	ActivationActive         ActivationState = "active"
	ActivationRequiresCanary ActivationState = "requires_canary"
	ActivationDisabled       ActivationState = "disabled"
)

type CapabilitySupport string

const (
	CapabilityUnknown     CapabilitySupport = "unknown"
	CapabilityUnsupported CapabilitySupport = "unsupported"
	CapabilitySupported   CapabilitySupport = "supported"
)

type PayloadRoute string

const (
	RouteLocalOnly                PayloadRoute = "local_only"
	RouteDirectNoAmbientProxy     PayloadRoute = "direct_no_ambient_proxy"
	RouteReviewedProxyEnvironment PayloadRoute = "reviewed_proxy_environment"
)

type DriverOperation string

const (
	OperationStat                     DriverOperation = "stat"
	OperationList                     DriverOperation = "list"
	OperationRead                     DriverOperation = "read"
	OperationExactRangeRead           DriverOperation = "exact_range_read"
	OperationWrite                    DriverOperation = "write"
	OperationConditionalCreate        DriverOperation = "conditional_create"
	OperationDelete                   DriverOperation = "delete"
	OperationMultipartWrite           DriverOperation = "multipart_write"
	OperationResumableMultipart       DriverOperation = "resumable_multipart"
	OperationAuthoritativePartListing DriverOperation = "authoritative_part_listing"
	OperationStableVersionIdentity    DriverOperation = "stable_version_identity"
	OperationServerSHA256             DriverOperation = "server_sha256"
)

var allOperations = []DriverOperation{
	OperationStat,
	OperationList,
	OperationRead,
	OperationExactRangeRead,
	OperationWrite,
	OperationConditionalCreate,
	OperationDelete,
	OperationMultipartWrite,
	OperationResumableMultipart,
	OperationAuthoritativePartListing,
	OperationStableVersionIdentity,
	OperationServerSHA256,
}

type DriverCapabilities struct {
	Stat                     CapabilitySupport `json:"stat"`
	List                     CapabilitySupport `json:"list"`
	Read                     CapabilitySupport `json:"read"`
	ExactRangeRead           CapabilitySupport `json:"exact_range_read"`
	Write                    CapabilitySupport `json:"write"`
	ConditionalCreate        CapabilitySupport `json:"conditional_create"`
	Delete                   CapabilitySupport `json:"delete"`
	MultipartWrite           CapabilitySupport `json:"multipart_write"`
	ResumableMultipart       CapabilitySupport `json:"resumable_multipart"`
	AuthoritativePartListing CapabilitySupport `json:"authoritative_part_listing"`
	StableVersionIdentity    CapabilitySupport `json:"stable_version_identity"`
	ServerSHA256             CapabilitySupport `json:"server_sha256"`
}

func (c DriverCapabilities) Support(operation DriverOperation) CapabilitySupport {
	switch operation {
	case OperationStat:
		return c.Stat
	case OperationList:
		return c.List
	case OperationRead:
		return c.Read
	case OperationExactRangeRead:
		return c.ExactRangeRead
	case OperationWrite:
		return c.Write
	case OperationConditionalCreate:
		return c.ConditionalCreate
	case OperationDelete:
		return c.Delete
	case OperationMultipartWrite:
		return c.MultipartWrite
	case OperationResumableMultipart:
		return c.ResumableMultipart
	case OperationAuthoritativePartListing:
		return c.AuthoritativePartListing
	case OperationStableVersionIdentity:
		return c.StableVersionIdentity
	case OperationServerSHA256:
		return c.ServerSHA256
	default:
		return CapabilityUnknown
	}
}

type DriverLimits struct {
	MaximumObjectBytes uint64 `json:"maximum_object_bytes"`
	MaximumRangeBytes  uint64 `json:"maximum_range_bytes"`
	MinimumPartBytes   uint64 `json:"minimum_part_bytes"`
	MaximumPartBytes   uint64 `json:"maximum_part_bytes"`
	MaximumParts       uint32 `json:"maximum_parts"`
	MaximumConcurrency uint32 `json:"maximum_concurrency"`
}

type DriverDescriptor struct {
	Schema               string             `json:"schema"`
	DriverKind           string             `json:"driver_kind"`
	DriverVersion        string             `json:"driver_version"`
	ProtocolFamily       string             `json:"protocol_family"`
	CapabilityGeneration string             `json:"capability_generation"`
	Activation           ActivationState    `json:"activation"`
	PayloadRoute         PayloadRoute       `json:"payload_route"`
	Capabilities         DriverCapabilities `json:"capabilities"`
	Limits               DriverLimits       `json:"limits"`
}

func (d DriverDescriptor) Validate() error {
	if d.Schema != DriverDescriptorSchema {
		return errors.New("unsupported transfer-driver schema")
	}
	for name, value := range map[string]string{
		"driver kind": d.DriverKind, "driver version": d.DriverVersion,
		"protocol family": d.ProtocolFamily, "capability generation": d.CapabilityGeneration,
	} {
		if !validIdentity(value) {
			return fmt.Errorf("invalid %s", name)
		}
	}
	if d.Activation != ActivationActive && d.Activation != ActivationRequiresCanary && d.Activation != ActivationDisabled {
		return errors.New("invalid driver activation state")
	}
	if d.PayloadRoute != RouteLocalOnly && d.PayloadRoute != RouteDirectNoAmbientProxy && d.PayloadRoute != RouteReviewedProxyEnvironment {
		return errors.New("invalid payload route")
	}
	for _, operation := range allOperations {
		support := d.Capabilities.Support(operation)
		if support != CapabilityUnknown && support != CapabilityUnsupported && support != CapabilitySupported {
			return fmt.Errorf("invalid %s capability", operation)
		}
		if d.Activation == ActivationActive && support == CapabilityUnknown {
			return fmt.Errorf("active driver has unknown %s capability", operation)
		}
	}
	if d.Limits.MaximumConcurrency == 0 {
		return errors.New("driver maximum concurrency must be positive")
	}
	if d.Capabilities.Read == CapabilitySupported && d.Limits.MaximumObjectBytes == 0 {
		return errors.New("read support requires a positive object limit")
	}
	if d.Capabilities.ExactRangeRead == CapabilitySupported {
		if d.Capabilities.Read != CapabilitySupported || d.Limits.MaximumRangeBytes == 0 || d.Limits.MaximumRangeBytes > d.Limits.MaximumObjectBytes {
			return errors.New("exact range capability is contradictory")
		}
	} else if d.Limits.MaximumRangeBytes != 0 {
		return errors.New("range limit requires exact range support")
	}
	if d.Capabilities.Write == CapabilitySupported && d.Limits.MaximumObjectBytes == 0 {
		return errors.New("write support requires a positive object limit")
	}
	if d.Capabilities.ConditionalCreate == CapabilitySupported && d.Capabilities.Write != CapabilitySupported {
		return errors.New("conditional create requires write support")
	}
	if d.Capabilities.MultipartWrite == CapabilitySupported {
		if d.Capabilities.Write != CapabilitySupported || d.Limits.MinimumPartBytes == 0 || d.Limits.MaximumPartBytes < d.Limits.MinimumPartBytes || d.Limits.MaximumParts == 0 {
			return errors.New("multipart capability is contradictory")
		}
	} else if d.Limits.MinimumPartBytes != 0 || d.Limits.MaximumPartBytes != 0 || d.Limits.MaximumParts != 0 {
		return errors.New("part limits require multipart support")
	}
	if d.Capabilities.ResumableMultipart == CapabilitySupported && d.Capabilities.MultipartWrite != CapabilitySupported {
		return errors.New("resumable multipart requires multipart write")
	}
	if d.Capabilities.AuthoritativePartListing == CapabilitySupported && d.Capabilities.MultipartWrite != CapabilitySupported {
		return errors.New("part listing requires multipart write")
	}
	return nil
}

func (d DriverDescriptor) ValidateActive() error {
	if err := d.Validate(); err != nil {
		return err
	}
	if d.Activation != ActivationActive {
		return errors.New("driver is not active")
	}
	return nil
}

func (d DriverDescriptor) Digest() (string, error) {
	if err := d.Validate(); err != nil {
		return "", err
	}
	body, err := json.Marshal(d)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(body)
	return hex.EncodeToString(digest[:]), nil
}

func (d DriverDescriptor) Supports(operations []DriverOperation) bool {
	for _, operation := range operations {
		if d.Capabilities.Support(operation) != CapabilitySupported {
			return false
		}
	}
	return true
}

type AcquisitionMode string

const (
	AcquisitionFiniteObjects   AcquisitionMode = "finite_objects"
	AcquisitionOrderedSequence AcquisitionMode = "ordered_sequence"
	AcquisitionAppendLog       AcquisitionMode = "append_log"
	AcquisitionRealtimeStream  AcquisitionMode = "realtime_stream"
)

type PackingMode string

const (
	PackingPreserveObjects PackingMode = "preserve_objects"
	PackingAggregate       PackingMode = "aggregate"
)

type BatchBoundary string

const (
	BoundaryObject          BatchBoundary = "object"
	BoundaryOrderedSequence BatchBoundary = "ordered_sequence"
	BoundarySegment         BatchBoundary = "segment"
	BoundaryUTCHour         BatchBoundary = "utc_hour"
	BoundaryUTCDay          BatchBoundary = "utc_day"
)

type BatchPolicy struct {
	TargetMembers     uint64        `json:"target_members"`
	MaximumMembers    uint64        `json:"maximum_members"`
	TargetBytes       uint64        `json:"target_bytes"`
	MaximumBytes      uint64        `json:"maximum_bytes"`
	MaximumDurationMS uint64        `json:"maximum_duration_ms"`
	Boundary          BatchBoundary `json:"boundary"`
	Packing           PackingMode   `json:"packing"`
}

func (p BatchPolicy) Validate() error {
	if p.TargetMembers == 0 || p.TargetMembers > p.MaximumMembers || p.TargetBytes == 0 || p.TargetBytes > p.MaximumBytes || p.MaximumDurationMS == 0 {
		return errors.New("batch policy bounds are invalid")
	}
	if p.Boundary != BoundaryObject && p.Boundary != BoundaryOrderedSequence && p.Boundary != BoundarySegment && p.Boundary != BoundaryUTCHour && p.Boundary != BoundaryUTCDay {
		return errors.New("batch boundary is invalid")
	}
	if p.Packing != PackingPreserveObjects && p.Packing != PackingAggregate {
		return errors.New("packing mode is invalid")
	}
	return nil
}

type ConnectorDescriptor struct {
	Schema             string            `json:"schema"`
	ConnectorKind      string            `json:"connector_kind"`
	ConnectorVersion   string            `json:"connector_version"`
	ProviderID         string            `json:"provider_id"`
	Activation         ActivationState   `json:"activation"`
	AcquisitionMode    AcquisitionMode   `json:"acquisition_mode"`
	RequiredOperations []DriverOperation `json:"required_driver_operations"`
	BatchPolicy        BatchPolicy       `json:"batch_policy"`
}

func (d ConnectorDescriptor) Validate() error {
	if d.Schema != ConnectorDescriptorSchema || !validIdentity(d.ConnectorKind) || !validIdentity(d.ConnectorVersion) || !validIdentity(d.ProviderID) {
		return errors.New("invalid transfer connector identity")
	}
	if d.Activation != ActivationActive && d.Activation != ActivationRequiresCanary && d.Activation != ActivationDisabled {
		return errors.New("invalid connector activation state")
	}
	if d.AcquisitionMode != AcquisitionFiniteObjects && d.AcquisitionMode != AcquisitionOrderedSequence && d.AcquisitionMode != AcquisitionAppendLog && d.AcquisitionMode != AcquisitionRealtimeStream {
		return errors.New("invalid acquisition mode")
	}
	if !validOperationSequence(d.RequiredOperations) {
		return errors.New("connector operations must be non-empty and sorted")
	}
	return d.BatchPolicy.Validate()
}

func (d ConnectorDescriptor) ValidateWithDriver(driver DriverDescriptor) error {
	if err := d.Validate(); err != nil {
		return err
	}
	if d.Activation != ActivationActive {
		return errors.New("connector is not active")
	}
	if err := driver.ValidateActive(); err != nil {
		return err
	}
	if !driver.Supports(d.RequiredOperations) {
		return errors.New("driver does not satisfy connector operations")
	}
	return nil
}

func (d ConnectorDescriptor) Digest() (string, error) {
	if err := d.Validate(); err != nil {
		return "", err
	}
	body, err := json.Marshal(d)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(body)
	return hex.EncodeToString(digest[:]), nil
}

type StoragePoolBinding struct {
	Schema                 string       `json:"schema"`
	PoolID                 string       `json:"pool_id"`
	DriverKind             string       `json:"driver_kind"`
	DriverVersion          string       `json:"driver_version"`
	CapabilityGeneration   string       `json:"capability_generation"`
	CapabilityDigestSHA256 string       `json:"capability_digest_sha256"`
	NamespacePrefix        string       `json:"namespace_prefix"`
	CredentialReference    string       `json:"credential_reference"`
	FailureDomain          string       `json:"failure_domain"`
	PayloadRoute           PayloadRoute `json:"payload_route"`
}

func (b StoragePoolBinding) ValidateWithDriver(driver DriverDescriptor) error {
	if b.Schema != StoragePoolBindingSchema || !validIdentity(b.PoolID) || !validIdentity(b.DriverKind) || !validIdentity(b.DriverVersion) || !validIdentity(b.CapabilityGeneration) || !validIdentity(b.CredentialReference) || !validIdentity(b.FailureDomain) {
		return errors.New("invalid storage-pool binding identity")
	}
	if !validDigest(b.CapabilityDigestSHA256) || !validPrefix(b.NamespacePrefix) {
		return errors.New("invalid storage-pool binding digest or prefix")
	}
	if err := driver.ValidateActive(); err != nil {
		return err
	}
	digest, err := driver.Digest()
	if err != nil {
		return err
	}
	if b.DriverKind != driver.DriverKind || b.DriverVersion != driver.DriverVersion || b.CapabilityGeneration != driver.CapabilityGeneration || b.CapabilityDigestSHA256 != digest || b.PayloadRoute != driver.PayloadRoute {
		return errors.New("storage pool does not match the exact active driver generation")
	}
	return nil
}

func (b StoragePoolBinding) Digest() (string, error) {
	body, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(body)
	return hex.EncodeToString(digest[:]), nil
}

type TransferEndpointBinding struct {
	Schema                 string             `json:"schema"`
	EndpointID             string             `json:"endpoint_id"`
	EndpointGeneration     string             `json:"endpoint_generation"`
	Driver                 DriverDescriptor   `json:"driver"`
	DriverDescriptorSHA256 string             `json:"driver_descriptor_sha256"`
	Pool                   StoragePoolBinding `json:"pool"`
	PoolBindingSHA256      string             `json:"pool_binding_sha256"`
	DriverProfileSHA256    string             `json:"driver_profile_sha256"`
}

func (b TransferEndpointBinding) Validate() error {
	if b.Schema != TransferEndpointBindingSchema || !validIdentity(b.EndpointID) || !validIdentity(b.EndpointGeneration) || !validDigest(b.DriverDescriptorSHA256) || !validDigest(b.PoolBindingSHA256) || !validDigest(b.DriverProfileSHA256) {
		return errors.New("invalid transfer endpoint binding")
	}
	if err := b.Driver.ValidateActive(); err != nil {
		return err
	}
	driverDigest, err := b.Driver.Digest()
	if err != nil {
		return err
	}
	if driverDigest != b.DriverDescriptorSHA256 {
		return errors.New("transfer endpoint driver digest drifted")
	}
	if err := b.Pool.ValidateWithDriver(b.Driver); err != nil {
		return err
	}
	poolDigest, err := b.Pool.Digest()
	if err != nil {
		return err
	}
	if poolDigest != b.PoolBindingSHA256 {
		return errors.New("transfer endpoint pool digest drifted")
	}
	return nil
}

func (b TransferEndpointBinding) Digest() (string, error) {
	if err := b.Validate(); err != nil {
		return "", err
	}
	body, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(body)
	return hex.EncodeToString(digest[:]), nil
}

type EndpointRole string

const (
	EndpointSource       EndpointRole = "source"
	EndpointIntermediate EndpointRole = "intermediate"
	EndpointSink         EndpointRole = "sink"
)

type TransferLeg struct {
	Role                   EndpointRole      `json:"role"`
	PoolID                 string            `json:"pool_id"`
	DriverKind             string            `json:"driver_kind"`
	DriverVersion          string            `json:"driver_version"`
	DriverDescriptorSHA256 string            `json:"driver_descriptor_sha256"`
	RequiredOperations     []DriverOperation `json:"required_operations"`
}

func (l TransferLeg) validate() error {
	if !validIdentity(l.PoolID) || !validIdentity(l.DriverKind) || !validIdentity(l.DriverVersion) || !validDigest(l.DriverDescriptorSHA256) || !validOperationSequence(l.RequiredOperations) {
		return errors.New("invalid transfer leg")
	}
	return nil
}

type TransferComposition struct {
	Schema           string        `json:"schema"`
	CompositionID    string        `json:"composition_id"`
	ConnectorKind    string        `json:"connector_kind"`
	ConnectorVersion string        `json:"connector_version"`
	Legs             []TransferLeg `json:"legs"`
}

func (c TransferComposition) Validate() error {
	if c.Schema != TransferCompositionSchema || !validIdentity(c.CompositionID) || !validIdentity(c.ConnectorKind) || !validIdentity(c.ConnectorVersion) {
		return errors.New("invalid transfer composition identity")
	}
	if len(c.Legs) != 2 && len(c.Legs) != 3 {
		return errors.New("transfer composition must have two or three legs")
	}
	if c.Legs[0].Role != EndpointSource || c.Legs[len(c.Legs)-1].Role != EndpointSink || (len(c.Legs) == 3 && c.Legs[1].Role != EndpointIntermediate) {
		return errors.New("transfer composition leg ordering is invalid")
	}
	pools := make(map[string]struct{}, len(c.Legs))
	for _, leg := range c.Legs {
		if err := leg.validate(); err != nil {
			return err
		}
		if _, exists := pools[leg.PoolID]; exists {
			return errors.New("transfer composition reuses a pool alias")
		}
		pools[leg.PoolID] = struct{}{}
	}
	return nil
}

func (c TransferComposition) ValidateWith(connector ConnectorDescriptor, drivers []DriverDescriptor, poolBindings []StoragePoolBinding) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if err := connector.Validate(); err != nil {
		return err
	}
	if connector.ConnectorKind != c.ConnectorKind || connector.ConnectorVersion != c.ConnectorVersion || connector.Activation != ActivationActive {
		return errors.New("transfer connector is absent or inactive")
	}
	for _, operation := range connector.RequiredOperations {
		if !slices.Contains(c.Legs[0].RequiredOperations, operation) {
			return errors.New("source leg omits connector-required operations")
		}
	}
	for _, leg := range c.Legs {
		var driver *DriverDescriptor
		for index := range drivers {
			candidate := &drivers[index]
			if candidate.DriverKind == leg.DriverKind && candidate.DriverVersion == leg.DriverVersion {
				if driver != nil {
					return errors.New("transfer driver binding is ambiguous")
				}
				driver = candidate
			}
		}
		if driver == nil {
			return errors.New("transfer driver is not registered")
		}
		if err := driver.ValidateActive(); err != nil {
			return err
		}
		digest, err := driver.Digest()
		if err != nil {
			return err
		}
		if digest != leg.DriverDescriptorSHA256 || !driver.Supports(leg.RequiredOperations) {
			return errors.New("transfer leg does not match its driver capabilities")
		}
		var binding *StoragePoolBinding
		for index := range poolBindings {
			candidate := &poolBindings[index]
			if candidate.PoolID == leg.PoolID {
				if binding != nil {
					return errors.New("transfer pool binding is ambiguous")
				}
				binding = candidate
			}
		}
		if binding == nil {
			return errors.New("transfer pool is not bound")
		}
		if err := binding.ValidateWithDriver(*driver); err != nil {
			return err
		}
	}
	return nil
}

func (c TransferComposition) Digest() (string, error) {
	if err := c.Validate(); err != nil {
		return "", err
	}
	body, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(body)
	return hex.EncodeToString(digest[:]), nil
}

type TransferBinding struct {
	Schema                    string                    `json:"schema"`
	Connector                 ConnectorDescriptor       `json:"connector"`
	ConnectorDescriptorSHA256 string                    `json:"connector_descriptor_sha256"`
	Endpoints                 []TransferEndpointBinding `json:"endpoints"`
	Composition               TransferComposition       `json:"composition"`
	CompositionSHA256         string                    `json:"composition_sha256"`
}

func (b TransferBinding) Validate() error {
	if b.Schema != TransferBindingSchema || !validDigest(b.ConnectorDescriptorSHA256) || !validDigest(b.CompositionSHA256) || len(b.Endpoints) != len(b.Composition.Legs) {
		return errors.New("invalid complete transfer binding")
	}
	connectorDigest, err := b.Connector.Digest()
	if err != nil {
		return err
	}
	compositionDigest, err := b.Composition.Digest()
	if err != nil {
		return err
	}
	if connectorDigest != b.ConnectorDescriptorSHA256 || compositionDigest != b.CompositionSHA256 || b.Composition.ConnectorKind != b.Connector.ConnectorKind || b.Composition.ConnectorVersion != b.Connector.ConnectorVersion {
		return errors.New("transfer binding descriptor digest drifted")
	}

	identities := make(map[string]struct{}, len(b.Endpoints))
	driverDigests := make(map[string]string, len(b.Endpoints))
	drivers := make([]DriverDescriptor, 0, len(b.Endpoints))
	pools := make([]StoragePoolBinding, 0, len(b.Endpoints))
	for index, endpoint := range b.Endpoints {
		if err := endpoint.Validate(); err != nil {
			return err
		}
		identity := endpoint.EndpointID + "\x00" + endpoint.EndpointGeneration
		if _, exists := identities[identity]; exists {
			return errors.New("transfer binding repeats an endpoint generation")
		}
		identities[identity] = struct{}{}
		leg := b.Composition.Legs[index]
		if endpoint.Pool.PoolID != leg.PoolID || endpoint.Driver.DriverKind != leg.DriverKind || endpoint.Driver.DriverVersion != leg.DriverVersion || endpoint.DriverDescriptorSHA256 != leg.DriverDescriptorSHA256 {
			return errors.New("transfer endpoint does not match its composition leg")
		}
		driverIdentity := endpoint.Driver.DriverKind + "\x00" + endpoint.Driver.DriverVersion
		if digest, exists := driverDigests[driverIdentity]; exists {
			if digest != endpoint.DriverDescriptorSHA256 {
				return errors.New("one driver identity has conflicting descriptors")
			}
		} else {
			driverDigests[driverIdentity] = endpoint.DriverDescriptorSHA256
			drivers = append(drivers, endpoint.Driver)
		}
		pools = append(pools, endpoint.Pool)
	}
	return b.Composition.ValidateWith(b.Connector, drivers, pools)
}

func (b TransferBinding) Digest() (string, error) {
	if err := b.Validate(); err != nil {
		return "", err
	}
	body, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(body)
	return hex.EncodeToString(digest[:]), nil
}

func validIdentity(value string) bool {
	if len(value) == 0 || len(value) > 128 || value[0] == '.' || value[0] == '/' || value[0] == '-' || strings.Contains(value, "..") || strings.Contains(value, "//") {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '.' || character == '_' || character == '-' || character == '/' || character == ':' {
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

func validPrefix(value string) bool {
	if value == "" || len(value) > 512 || strings.HasPrefix(value, "/") || strings.HasSuffix(value, "/") || strings.Contains(value, "..") || strings.Contains(value, "//") {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') || (character >= '0' && character <= '9') || strings.ContainsRune("._-/:", character) {
			continue
		}
		return false
	}
	return true
}

func validOperationSequence(operations []DriverOperation) bool {
	if len(operations) == 0 || !slices.IsSorted(operations) {
		return false
	}
	for index, operation := range operations {
		if !slices.Contains(allOperations, operation) || (index > 0 && operations[index-1] == operation) {
			return false
		}
	}
	return true
}
