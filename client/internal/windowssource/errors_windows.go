//go:build windows

package windowssource

import (
	"errors"
	"net"
	"net/netip"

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

// IsLocalTargetIPv4 reports whether addr is a local IPv4 backend target
// eligible for Windows source-IP preservation (loopback, the Wintun adapter IP,
// or an IPv4 address assigned to a local network interface on this host).
// Both rulesync and windowssource share this predicate so pre-checks and
// dialer eligibility checks stay strictly consistent.
func IsLocalTargetIPv4(addr netip.Addr, adapterIP netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.Is4() {
		return false
	}
	if addr.IsLoopback() {
		return true
	}
	adapterIP = adapterIP.Unmap()
	if adapterIP.Is4() {
		if addr == adapterIP {
			return true
		}
	} else if defIP, err := netip.ParseAddr(DefaultAdapterIP); err == nil && addr == defIP {
		return true
	}
	return isHostInterfaceIPv4(addr)
}

func isHostInterfaceIPv4(addr netip.Addr) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil {
			continue
		}
		if local, ok := netip.AddrFromSlice(ip); ok {
			local = local.Unmap()
			if local.Is4() && local == addr {
				return true
			}
		}
	}
	return false
}
