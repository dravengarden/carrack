// Package drivers owns the compiled downloader-driver registry.
package drivers

import (
	"sort"

	"github.com/dravengarden/carrack/go/carrack-transfer/contract"
	"github.com/dravengarden/carrack/runtimes/carrack-download/internal/download"
	"github.com/dravengarden/carrack/runtimes/carrack-download/internal/drivers/googledrive"
)

// Registration binds a stable CLI name to one compiled driver and the
// environment binding that supplies its opaque source reference.
type Registration struct {
	Name                 string
	ReferenceEnvironment string
	Descriptor           contract.DriverDescriptor
	New                  func(func(string) string) (download.Driver, error)
}

var registry = map[string]Registration{
	"google-drive": {
		Name:                 "google-drive",
		ReferenceEnvironment: "CARRACK_GOOGLE_DRIVE_FILE_ID",
		Descriptor:           googledrive.PublicDescriptor(),
		New: func(func(string) string) (download.Driver, error) {
			return googledrive.New(), nil
		},
	},
	"google-drive-api": {
		Name:                 "google-drive-api",
		ReferenceEnvironment: "CARRACK_GOOGLE_DRIVE_FILE_ID",
		Descriptor:           googledrive.APIDescriptor(),
		New: func(getenv func(string) string) (download.Driver, error) {
			return googledrive.NewAPI(
				getenv(googledrive.OAuthClientFileEnvironment),
				getenv(googledrive.OAuthTokenFileEnvironment),
			)
		},
	},
}

func Lookup(name string) (Registration, bool) {
	registration, found := registry[name]
	return registration, found
}

func Names() []string {
	names := make([]string, 0, len(registry))
	for name := range registry {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func Descriptors() []contract.DriverDescriptor {
	names := Names()
	descriptors := make([]contract.DriverDescriptor, 0, len(names))
	for _, name := range names {
		descriptors = append(descriptors, registry[name].Descriptor)
	}
	return descriptors
}
