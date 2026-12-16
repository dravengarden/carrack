package download

import (
	"errors"
	"strings"
	"testing"
)

func TestClassifiedErrorDoesNotRenderCause(t *testing.T) {
	t.Parallel()
	secret := "https://source.example/private-object?token=secret"
	err := NewError(ErrorSourceUnavailable, "source.open", true, errors.New(secret))
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("classified error leaked its cause: %s", err)
	}
	code, operation, retryable := Classify(err)
	if code != ErrorSourceUnavailable || operation != "source.open" || !retryable {
		t.Fatalf("unexpected classification: %s %s %v", code, operation, retryable)
	}
}
