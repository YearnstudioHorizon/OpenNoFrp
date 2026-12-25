package wintunutil

import "errors"

const WintunVersion = "0.14.1"

var (
	// ErrDriverMismatch indicates an existing wintun.dll on disk does not match
	// the embedded signed Wintun binary and will not be overwritten or loaded.
	ErrDriverMismatch = errors.New("wintun driver content mismatch")

	// ErrUnsupported indicates the current platform/architecture does not have
	// an embedded Wintun driver.
	ErrUnsupported = errors.New("embedded wintun driver is only supported on Windows amd64/arm64/386")
)
