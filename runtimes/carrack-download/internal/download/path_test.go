package download

import (
	"path/filepath"
	"testing"
)

func TestResolveDestination(t *testing.T) {
	t.Parallel()
	root := filepath.Join(string(filepath.Separator), "data", "carrack")
	destination, err := ResolveDestination(root, "/carrack/melt/raw/hourly/file.zip")
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(root, "melt", "raw", "hourly", "file.zip")
	if destination != want {
		t.Fatalf("destination = %q, want %q", destination, want)
	}
}

func TestResolveDestinationRejectsUnsafePaths(t *testing.T) {
	t.Parallel()
	tests := []struct {
		root    string
		logical string
	}{
		{root: "relative", logical: "/carrack/melt/raw/file.zip"},
		{root: "/data", logical: "carrack/melt/raw/file.zip"},
		{root: "/data", logical: "/carrack/melt/raw/../file.zip"},
		{root: "/data", logical: "/carrack/MELT/raw/file.zip"},
		{root: "/data", logical: "/carrack/melt/private/file.zip"},
		{root: "/data", logical: "/carrack/melt/raw"},
		{root: "/data", logical: `/carrack/melt/raw/a\b.zip`},
	}
	for _, test := range tests {
		test := test
		t.Run(test.root+test.logical, func(t *testing.T) {
			t.Parallel()
			if _, err := ResolveDestination(test.root, test.logical); err == nil {
				t.Fatalf("ResolveDestination(%q, %q) succeeded", test.root, test.logical)
			}
		})
	}
}
