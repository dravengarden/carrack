package download

import (
	"context"
	"errors"
	"fmt"
)

// ErrorCode is a stable, secret-safe failure classification for automation.
type ErrorCode string

const (
	ErrorCanceled            ErrorCode = "canceled"
	ErrorDestinationConflict ErrorCode = "destination_conflict"
	ErrorIntegrity           ErrorCode = "integrity_failed"
	ErrorInvalidRequest      ErrorCode = "invalid_request"
	ErrorLimitExceeded       ErrorCode = "limit_exceeded"
	ErrorLocalIO             ErrorCode = "local_io"
	ErrorProtocol            ErrorCode = "source_protocol"
	ErrorQuotaExceeded       ErrorCode = "source_quota_exceeded"
	ErrorRangeUnsupported    ErrorCode = "source_range_unsupported"
	ErrorSourceAccess        ErrorCode = "source_access_denied"
	ErrorSourceUnavailable   ErrorCode = "source_unavailable"
)

// Error deliberately renders no wrapped detail. Wrapped network and file
// errors can contain source locators, proxy endpoints, or physical paths.
type Error struct {
	Code      ErrorCode
	Operation string
	Retryable bool
	cause     error
}

func (e *Error) Error() string {
	return fmt.Sprintf("%s: %s", e.Operation, e.Code)
}

func (e *Error) Unwrap() error {
	return e.cause
}

// NewError creates a classified error whose rendered form is safe to log.
func NewError(code ErrorCode, operation string, retryable bool, cause error) error {
	return &Error{
		Code:      code,
		Operation: operation,
		Retryable: retryable,
		cause:     cause,
	}
}

// Classify returns the stable fields used by the command's JSON error output.
func Classify(err error) (ErrorCode, string, bool) {
	if err == nil {
		return "", "", false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return ErrorCanceled, "context", false
	}
	var classified *Error
	if errors.As(err, &classified) {
		return classified.Code, classified.Operation, classified.Retryable
	}
	return ErrorLocalIO, "unknown", false
}

func isRetryable(err error) bool {
	var classified *Error
	return errors.As(err, &classified) && classified.Retryable
}
