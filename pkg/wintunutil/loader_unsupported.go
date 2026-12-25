//go:build !windows || (!amd64 && !arm64 && !386)

package wintunutil

// DriverPath returns ErrUnsupported on platforms without an embedded Wintun driver.
func DriverPath(_ string) (string, error) {
	return "", ErrUnsupported
}

// EnsureLoaded returns ErrUnsupported on platforms without an embedded Wintun driver.
func EnsureLoaded(_ string) (string, error) {
	return "", ErrUnsupported
}
