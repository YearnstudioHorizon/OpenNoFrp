//go:build windows

package windowssource

import (
	"errors"

	"golang.org/x/sys/windows"
)

const (
	// FirewallRuleName is the single named Windows Defender Firewall inbound rule
	// managed by OpenNoFrp for the Wintun source-IP adapter.
	FirewallRuleName = "OpenNoFrp-Inbound"

	// DefaultAdapterIP is the dedicated IPv4 address assigned to the source-IP
	// Wintun adapter, kept separate from opennofrp-vpn's 10.203.0.0/24 subnet.
	DefaultAdapterIP = "10.204.0.2"

	// DefaultAdapterCIDR is the subnet prefix assigned to the source-IP Wintun
	// adapter.
	DefaultAdapterCIDR = "10.204.0.2/30"
)

var (
	// ErrTargetNotEligible indicates that a connection cannot use Wintun
	// source-IP preservation (for example, non-IPv4 visitor or loopback-only
	// backend listener) and should fall back to plain forwarding unless strict
	// mode is enabled.
	ErrTargetNotEligible = errors.New("target is not eligible for Windows source-IP preservation")

	// ErrNotElevated indicates the current process lacks administrator
	// privileges required to create and configure a Wintun adapter.
	ErrNotElevated = errors.New("administrator privileges are required for Windows source-IP preservation")

	// ErrUnsupported indicates the current Windows CPU architecture does not
	// support the embedded Wintun driver.
	ErrUnsupported = errors.New("Windows source-IP preservation is only supported on amd64, arm64, and 386")
)

// IsElevated reports whether the current Windows process token has elevated
// (administrator) privileges.
func IsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}
