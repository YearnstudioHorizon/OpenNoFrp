//go:build windows && (amd64 || arm64 || 386)

package windowssource

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"

	"opennofrp/pkg/wintunutil"
)

const (
	adapterNamePrefix      = "OpenNoFrp-Src-"
	defaultMTU             = 1500
	defaultInterfaceMetric = 9999
	dadStatePreferred      = 4 // IpDadStatePreferred
	infiniteLifetime       = 0xffffffff
	firewallCommandTimeout = 10 * time.Second
)

var (
	defaultAdapterPrefix = netip.MustParsePrefix(DefaultAdapterCIDR)

	procInitializeUnicastIPAddressEntry = modiphlpapi.NewProc("InitializeUnicastIpAddressEntry")
	procCreateUnicastIPAddressEntry     = modiphlpapi.NewProc("CreateUnicastIpAddressEntry")
	procGetIPInterfaceEntry             = modiphlpapi.NewProc("GetIpInterfaceEntry")
	procSetIPInterfaceEntry             = modiphlpapi.NewProc("SetIpInterfaceEntry")
	procInitializeIPForwardEntry        = modiphlpapi.NewProc("InitializeIpForwardEntry")
	procCreateIPForwardEntry2           = modiphlpapi.NewProc("CreateIpForwardEntry2")
)

// rawSockaddrInet mirrors Win32 SOCKADDR_INET (28 bytes).
type rawSockaddrInet struct {
	Family uint16
	Data   [26]byte
}

func (a *rawSockaddrInet) setIPv4(addr netip.Addr) error {
	addr = addr.Unmap()
	if !addr.Is4() {
		return windows.ERROR_INVALID_PARAMETER
	}
	*a = rawSockaddrInet{Family: windows.AF_INET}
	b := addr.As4()
	// SOCKADDR_IN: sin_family (0..1), sin_port (2..3), sin_addr (4..7).
	// Data starts at offset 2, so sin_addr occupies Data[2:6].
	copy(a.Data[2:6], b[:])
	return nil
}

// ipAddressPrefix mirrors Win32 IP_ADDRESS_PREFIX (32 bytes).
type ipAddressPrefix struct {
	Prefix       rawSockaddrInet
	PrefixLength uint8
	_            [3]byte
}

func (p *ipAddressPrefix) setIPv4Prefix(prefix netip.Prefix) error {
	if err := p.Prefix.setIPv4(prefix.Addr()); err != nil {
		return err
	}
	p.PrefixLength = uint8(prefix.Bits())
	return nil
}

// mibUnicastIPAddressRow mirrors Win32 MIB_UNICASTIPADDRESS_ROW (80 bytes on
// amd64, arm64, and 386; explicit padding guarantees 8-byte alignment of
// InterfaceLUID on 32-bit Go).
type mibUnicastIPAddressRow struct {
	Address            rawSockaddrInet
	_                  [4]byte
	InterfaceLUID      uint64
	InterfaceIndex     uint32
	PrefixOrigin       uint32
	SuffixOrigin       uint32
	ValidLifetime      uint32
	PreferredLifetime  uint32
	OnLinkPrefixLength uint8
	SkipAsSource       uint8
	_                  [2]byte
	DadState           uint32
	ScopeID            uint32
	CreationTimeStamp  int64
}

// mibIPInterfaceRow mirrors Win32 MIB_IPINTERFACE_ROW (168 bytes on amd64,
// arm64, and 386; explicit padding guarantees 8-byte alignment of
// InterfaceLUID on 32-bit Go).
type mibIPInterfaceRow struct {
	Family                               uint16
	_                                    [6]byte
	InterfaceLUID                        uint64
	InterfaceIndex                       uint32
	MaxReassemblySize                    uint32
	InterfaceIdentifier                  uint64
	MinRouterAdvertisementInterval       uint32
	MaxRouterAdvertisementInterval       uint32
	AdvertisingEnabled                   uint8
	ForwardingEnabled                    uint8
	WeakHostSend                         uint8
	WeakHostReceive                      uint8
	UseAutomaticMetric                   uint8
	UseNeighborUnreachabilityDetection   uint8
	ManagedAddressConfigurationSupported uint8
	OtherStatefulConfigurationSupported  uint8
	AdvertiseDefaultRoute                uint8
	_                                    [3]byte
	RouterDiscoveryBehavior              int32
	DadTransmits                         uint32
	BaseReachableTime                    uint32
	RetransmitTime                       uint32
	PathMTUDiscoveryTimeout              uint32
	LinkLocalAddressBehavior             int32
	LinkLocalAddressTimeout              uint32
	ZoneIndices                          [16]uint32
	SitePrefixLength                     uint32
	Metric                               uint32
	NLMTU                                uint32
	Connected                            uint8
	SupportsWakeUpPatterns               uint8
	SupportsNeighborDiscovery            uint8
	SupportsRouterDiscovery              uint8
	ReachableTime                        uint32
	TransmitOffload                      uint8
	ReceiveOffload                       uint8
	DisableDefaultRoutes                 uint8
	_                                    [1]byte
}

// mibIPForwardRow2 mirrors Win32 MIB_IPFORWARD_ROW2 (104 bytes on amd64,
// arm64, and 386).
type mibIPForwardRow2 struct {
	InterfaceLUID        uint64
	InterfaceIndex       uint32
	DestinationPrefix    ipAddressPrefix
	NextHop              rawSockaddrInet
	SitePrefixLength     uint8
	_                    [3]byte
	ValidLifetime        uint32
	PreferredLifetime    uint32
	Metric               uint32
	Protocol             uint32
	Loopback             uint8
	AutoconfigureAddress uint8
	Publish              uint8
	Immortal             uint8
	Age                  uint32
	Origin               uint32
}

type adapterHandle struct {
	device            tun.Device
	name              string
	luid              uint64
	prefix            netip.Prefix
	firewallRuleOwned bool
}

func cleanupAdapterOnErr(firewallRuleOwned bool, removeRule func() error, closeDevice func() error) {
	if firewallRuleOwned && removeRule != nil {
		_ = removeRule()
	}
	if closeDevice != nil {
		_ = closeDevice()
	}
}

func setupAdapter(stateDir string, logger *slog.Logger) (*adapterHandle, error) {
	if !IsElevated() {
		return nil, ErrNotElevated
	}
	if _, err := wintunutil.EnsureLoaded(stateDir); err != nil {
		return nil, fmt.Errorf("load Wintun driver: %w", err)
	}

	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return nil, fmt.Errorf("generate adapter suffix: %w", err)
	}
	name := adapterNamePrefix + hex.EncodeToString(suffix[:])

	device, err := tun.CreateTUN(name, defaultMTU)
	if err != nil {
		return nil, fmt.Errorf("create Wintun adapter %s: %w", name, err)
	}

	firewallRuleOwned := false
	cleanupOnErr := func() {
		cleanupAdapterOnErr(firewallRuleOwned, removeFirewallRule, device.Close)
	}

	native, ok := device.(*tun.NativeTun)
	if !ok {
		cleanupOnErr()
		return nil, fmt.Errorf("unexpected TUN device type %T", device)
	}
	luid := native.LUID()
	if luid == 0 {
		cleanupOnErr()
		return nil, errors.New("Wintun adapter returned zero LUID")
	}

	prefix := defaultAdapterPrefix
	if err := configureUnicastAddress(luid, prefix); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("configure unicast IP %s on %s: %w", prefix, name, err)
	}
	if err := configureIPv4Interface(luid, defaultInterfaceMetric, defaultMTU); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("configure IPv4 interface %s: %w", name, err)
	}
	if err := addDefaultOnLinkRoute(luid, defaultInterfaceMetric); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("configure IPv4 route on %s: %w", name, err)
	}
	if err := ensureFirewallRule(prefix.Addr()); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("configure firewall rule %s: %w", FirewallRuleName, err)
	}
	firewallRuleOwned = true

	if logger != nil {
		logger.Info("Windows source-IP Wintun adapter ready",
			"adapter", name,
			"address", prefix.String(),
			"metric", defaultInterfaceMetric,
			"firewall_rule", FirewallRuleName,
		)
	}
	return &adapterHandle{
		device:            device,
		name:              name,
		luid:              luid,
		prefix:            prefix,
		firewallRuleOwned: firewallRuleOwned,
	}, nil
}

func configureUnicastAddress(luid uint64, prefix netip.Prefix) error {
	if err := procInitializeUnicastIPAddressEntry.Find(); err != nil {
		return err
	}
	if err := procCreateUnicastIPAddressEntry.Find(); err != nil {
		return err
	}

	var row mibUnicastIPAddressRow
	syscall.SyscallN(procInitializeUnicastIPAddressEntry.Addr(), uintptr(unsafe.Pointer(&row)))
	row.InterfaceLUID = luid
	if err := row.Address.setIPv4(prefix.Addr()); err != nil {
		return err
	}
	row.OnLinkPrefixLength = uint8(prefix.Bits())
	row.SkipAsSource = 1
	row.DadState = dadStatePreferred
	row.ValidLifetime = infiniteLifetime
	row.PreferredLifetime = infiniteLifetime

	r0, _, _ := syscall.SyscallN(procCreateUnicastIPAddressEntry.Addr(), uintptr(unsafe.Pointer(&row)))
	if r0 != 0 {
		return fmt.Errorf("CreateUnicastIpAddressEntry: %w", syscall.Errno(r0))
	}
	return nil
}

func configureIPv4Interface(luid uint64, metric uint32, mtu uint32) error {
	if err := procGetIPInterfaceEntry.Find(); err != nil {
		return err
	}
	if err := procSetIPInterfaceEntry.Find(); err != nil {
		return err
	}

	row := mibIPInterfaceRow{
		Family:        windows.AF_INET,
		InterfaceLUID: luid,
	}
	r0, _, _ := syscall.SyscallN(procGetIPInterfaceEntry.Addr(), uintptr(unsafe.Pointer(&row)))
	if r0 != 0 {
		return fmt.Errorf("GetIpInterfaceEntry: %w", syscall.Errno(r0))
	}

	// Windows may return SitePrefixLength > 32 on IPv4 interfaces, which causes
	// SetIpInterfaceEntry to fail with ERROR_INVALID_PARAMETER unless cleared.
	if row.SitePrefixLength > 32 {
		row.SitePrefixLength = 0
	}
	row.UseAutomaticMetric = 0
	row.Metric = metric
	// Strong Host Model: replies sourced from 10.204.0.2 stay pinned to this
	// Wintun interface, and traffic for 10.204.0.2 is only accepted on it.
	row.WeakHostSend = 0
	row.WeakHostReceive = 0
	if mtu > 0 {
		row.NLMTU = mtu
	}

	r0, _, _ = syscall.SyscallN(procSetIPInterfaceEntry.Addr(), uintptr(unsafe.Pointer(&row)))
	if r0 != 0 {
		return fmt.Errorf("SetIpInterfaceEntry: %w", syscall.Errno(r0))
	}
	return nil
}

func addDefaultOnLinkRoute(luid uint64, metric uint32) error {
	if err := procInitializeIPForwardEntry.Find(); err != nil {
		return err
	}
	if err := procCreateIPForwardEntry2.Find(); err != nil {
		return err
	}

	var route mibIPForwardRow2
	syscall.SyscallN(procInitializeIPForwardEntry.Addr(), uintptr(unsafe.Pointer(&route)))
	route.InterfaceLUID = luid
	zero4 := netip.AddrFrom4([4]byte{})
	if err := route.DestinationPrefix.setIPv4Prefix(netip.PrefixFrom(zero4, 0)); err != nil {
		return err
	}
	if err := route.NextHop.setIPv4(zero4); err != nil {
		return err
	}
	route.Metric = metric

	r0, _, _ := syscall.SyscallN(procCreateIPForwardEntry2.Addr(), uintptr(unsafe.Pointer(&route)))
	if r0 != 0 {
		return fmt.Errorf("CreateIpForwardEntry2: %w", syscall.Errno(r0))
	}
	return nil
}

func netshExecutable() string {
	if root := os.Getenv("SystemRoot"); root != "" {
		candidate := filepath.Join(root, "System32", "netsh.exe")
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return "netsh"
}

func ensureFirewallRule(adapterIP netip.Addr) error {
	// Clean any stale OpenNoFrp-Inbound rule left by an unclean exit first.
	_ = removeFirewallRule()

	ctx, cancel := context.WithTimeout(context.Background(), firewallCommandTimeout)
	defer cancel()

	// netsh advfirewall firewall add rule does not accept an interface alias
	// argument; scoping to localip=<adapterIP> combined with Strong Host Receive
	// restricts inbound TCP strictly to our Wintun adapter's dedicated address.
	args := []string{
		"advfirewall", "firewall", "add", "rule",
		"name=" + FirewallRuleName,
		"dir=in",
		"action=allow",
		"profile=any",
		"protocol=TCP",
		"localip=" + adapterIP.String(),
	}
	out, err := exec.CommandContext(ctx, netshExecutable(), args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("netsh add rule %s: %w (%s)", FirewallRuleName, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func removeFirewallRule() error {
	ctx, cancel := context.WithTimeout(context.Background(), firewallCommandTimeout)
	defer cancel()

	args := []string{
		"advfirewall", "firewall", "delete", "rule",
		"name=" + FirewallRuleName,
	}
	out, err := exec.CommandContext(ctx, netshExecutable(), args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("netsh delete rule %s: %w (%s)", FirewallRuleName, err, strings.TrimSpace(string(out)))
	}
	return nil
}
