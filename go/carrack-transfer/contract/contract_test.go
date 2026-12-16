package contract

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSharedDriverFixtureIsActiveAndDirect(t *testing.T) {
	t.Parallel()
	var descriptor DriverDescriptor
	decodeFixture(t, "driver-descriptor-v1.json", &descriptor)
	if err := descriptor.ValidateActive(); err != nil {
		t.Fatal(err)
	}
	if descriptor.DriverKind != "cloudflare-r2" || descriptor.PayloadRoute != RouteDirectNoAmbientProxy {
		t.Fatalf("unexpected driver descriptor: %#v", descriptor)
	}
	digest, err := descriptor.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if digest != "7f889580926c6b75bc8bf523579cc636f522d0ce1313d43bdeae63268fdb4a17" {
		t.Fatalf("cross-language driver digest changed: %s", digest)
	}
}

func TestSharedConnectorFixtureComposesWithReadDriver(t *testing.T) {
	t.Parallel()
	var connector ConnectorDescriptor
	decodeFixture(t, "connector-descriptor-v1.json", &connector)
	var driver DriverDescriptor
	decodeFixture(t, "driver-descriptor-v1.json", &driver)
	if err := connector.ValidateWithDriver(driver); err != nil {
		t.Fatal(err)
	}
}

func TestSharedMultiLegCompositionBindsEveryPoolAndDriver(t *testing.T) {
	t.Parallel()
	var connector ConnectorDescriptor
	decodeFixture(t, "connector-descriptor-v1.json", &connector)
	var driver DriverDescriptor
	decodeFixture(t, "driver-descriptor-v1.json", &driver)
	var composition TransferComposition
	decodeFixture(t, "composition-v1.json", &composition)
	var pools []StoragePoolBinding
	decodeFixture(t, "storage-pool-bindings-v1.json", &pools)
	if err := composition.ValidateWith(connector, []DriverDescriptor{driver}, pools); err != nil {
		t.Fatal(err)
	}
	digest, err := composition.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if digest != "0cb126597eed4fe037acf16e248aafc6ed77e118dd0e30586aa873421cb824e5" {
		t.Fatalf("cross-language composition digest changed: %s", digest)
	}
	reordered := composition
	reordered.Legs = append([]TransferLeg(nil), composition.Legs...)
	reordered.Legs[0].RequiredOperations = append([]DriverOperation(nil), composition.Legs[0].RequiredOperations...)
	reordered.Legs[0].RequiredOperations[0], reordered.Legs[0].RequiredOperations[1] = reordered.Legs[0].RequiredOperations[1], reordered.Legs[0].RequiredOperations[0]
	if err := reordered.Validate(); err == nil {
		t.Fatal("non-canonical operation order was accepted")
	}
	unsafePool := pools[0]
	unsafePool.NamespacePrefix = "unsafe prefix"
	if err := unsafePool.ValidateWithDriver(driver); err == nil {
		t.Fatal("unsafe namespace prefix was accepted")
	}
}

func TestSharedBackupTransferBindingClosesLocalSourceAndAliyunSink(t *testing.T) {
	t.Parallel()
	var connector ConnectorDescriptor
	decodeFixture(t, "connector-backup-generation-v1.json", &connector)
	var endpoints []TransferEndpointBinding
	decodeFixture(t, "backup-endpoints-v1.json", &endpoints)
	var composition TransferComposition
	decodeFixture(t, "backup-composition-v1.json", &composition)
	binding := TransferBinding{
		Schema:                    TransferBindingSchema,
		Connector:                 connector,
		ConnectorDescriptorSHA256: "541b450d8c24f77562c0a8a00e9f9efd774db980121793f0f889bf7eb21863b6",
		Endpoints:                 endpoints,
		Composition:               composition,
		CompositionSHA256:         "2543d5c2f5556c462f9e33d453b7ddda2581062d6858d2bcc5874bbaaec523e1",
	}
	if err := binding.Validate(); err != nil {
		t.Fatal(err)
	}
	if endpoints[0].Driver.PayloadRoute != RouteLocalOnly || endpoints[1].Driver.PayloadRoute != RouteDirectNoAmbientProxy {
		t.Fatalf("unexpected backup payload routes: %#v", endpoints)
	}
	digest, err := binding.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if digest != "6d5f386d81baa7a805fcf686bcab5ac751ebfa12fcf3846be385d64a135496e4" {
		t.Fatalf("cross-language backup binding digest changed: %s", digest)
	}
	mutated := binding
	mutated.Endpoints = append([]TransferEndpointBinding(nil), binding.Endpoints...)
	mutated.Endpoints[1].Pool.NamespacePrefix = "Carrack/destinations/another-root"
	if err := mutated.Validate(); err == nil {
		t.Fatal("endpoint pool mutation was accepted")
	}
}

func TestDomesticCloudDriveCandidatesCannotBecomeActiveWithoutEvidence(t *testing.T) {
	t.Parallel()
	fixtures := map[string]string{
		"driver-china-mobile-cloud-drive-candidate-v1.json": "china-mobile-cloud-drive-open",
		"driver-tianyi-cloud-drive-candidate-v1.json":       "tianyi-cloud-drive-open",
	}
	for fixtureName, kind := range fixtures {
		var descriptor DriverDescriptor
		decodeFixture(t, fixtureName, &descriptor)
		if descriptor.DriverKind != kind {
			t.Fatalf("candidate kind mismatch: got %s want %s", descriptor.DriverKind, kind)
		}
		if err := descriptor.Validate(); err != nil {
			t.Fatalf("candidate %s should be representable: %v", kind, err)
		}
		if err := descriptor.ValidateActive(); err == nil {
			t.Fatalf("candidate %s became active without canary evidence", kind)
		}
	}
}

func decodeFixture(t *testing.T, name string, destination any) {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "..", "..", "contracts", "transfer", name))
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		t.Fatal(err)
	}
}
