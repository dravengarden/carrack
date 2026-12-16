package download

import (
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

var sourceNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// ResolveDestination maps a Carrack logical dataset path below a private
// physical root supplied by the runtime environment.
func ResolveDestination(root, logicalPath string) (string, error) {
	if !filepath.IsAbs(root) || logicalPath == "" || strings.Contains(logicalPath, `\`) {
		return "", NewError(ErrorInvalidRequest, "path.validate", false, nil)
	}
	if path.Clean(logicalPath) != logicalPath || !strings.HasPrefix(logicalPath, "/carrack/") {
		return "", NewError(ErrorInvalidRequest, "path.validate", false, nil)
	}
	parts := strings.Split(strings.TrimPrefix(logicalPath, "/carrack/"), "/")
	if len(parts) < 3 || !sourceNamePattern.MatchString(parts[0]) {
		return "", NewError(ErrorInvalidRequest, "path.validate", false, nil)
	}
	if parts[1] != "raw" && parts[1] != "derived" {
		return "", NewError(ErrorInvalidRequest, "path.validate", false, nil)
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", NewError(ErrorInvalidRequest, "path.validate", false, nil)
		}
	}

	cleanRoot := filepath.Clean(root)
	destination := filepath.Join(append([]string{cleanRoot}, parts...)...)
	relative, err := filepath.Rel(cleanRoot, destination)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", NewError(ErrorInvalidRequest, "path.resolve", false, err)
	}
	return destination, nil
}
