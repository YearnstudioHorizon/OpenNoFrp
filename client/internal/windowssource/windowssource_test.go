//go:build windows && (amd64 || arm64 || 386)

package windowssource

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

func TestGetExtendedTcpTableListenerDetection(t *testing.T) {
	wildcardLn, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen 0.0.0.0:0: %v", err)
	}
	defer wildcardLn.Close()
	wildcardPort := uint16(wildcardLn.Addr().(*net.TCPAddr).Port)

	loopbackLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen 127.0.0.1:0: %v", err)
	}
	defer loopbackLn.Close()
	loopbackPort := uint16(loopbackLn.Addr().(*net.TCPAddr).Port)

	closedLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral for closed port: %v", err)
	}
	closedPort := uint16(closedLn.Addr().(*net.TCPAddr).Port)
	closedLn.Close()

	adapterIP := netip.MustParseAddr(DefaultAdapterIP)

	// 0.0.0.0:port must be detected as eligible.
	ok, err := HasWildcardOrAddrTCPListener(wildcardPort, adapterIP)
	if err != nil {
		t.Fatalf("HasWildcardOrAddrTCPListener(wildcard=%d): %v", wildcardPort, err)
	}
	if !ok {
		t.Fatalf("expected wildcard listener on 0.0.0.0:%d to return true", wildcardPort)
	}

	// 127.0.0.1:port must NOT be detected as wildcard/adapter listener.
	ok, err = HasWildcardOrAddrTCPListener(loopbackPort, adapterIP)
	if err != nil {
		t.Fatalf("HasWildcardOrAddrTCPListener(loopback=%d): %v", loopbackPort, err)
	}
	if ok {
		t.Fatalf("expected loopback-only listener on 127.0.0.1:%d to return false for adapter %s", loopbackPort, adapterIP)
	}

	// Exact adapterIP match: querying loopbackPort with adapterIP=127.0.0.1 must return true.
	ok, err = HasWildcardOrAddrTCPListener(loopbackPort, netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatalf("HasWildcardOrAddrTCPListener(exact=%d): %v", loopbackPort, err)
	}
	if !ok {
		t.Fatalf("expected exact-bound listener on 127.0.0.1:%d to match adapterIP 127.0.0.1", loopbackPort)
	}

	// Closed port with no listener must return false.
	ok, err = HasWildcardOrAddrTCPListener(closedPort, adapterIP)
	if err != nil {
		t.Fatalf("HasWildcardOrAddrTCPListener(closed=%d): %v", closedPort, err)
	}
	if ok {
		t.Fatalf("expected closed port %d to return false", closedPort)
	}

	// Go's net.Listen("tcp", ":0") binds dual-stack [::]:port on Windows and
	// must be detected as eligible for IPv4 traffic routed to adapterIP:port.
	dualStackLn, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatalf("listen :0 (dual-stack): %v", err)
	}
	defer dualStackLn.Close()
	dualStackPort := uint16(dualStackLn.Addr().(*net.TCPAddr).Port)

	ok, err = HasWildcardOrAddrTCPListener(dualStackPort, adapterIP)
	if err != nil {
		t.Fatalf("HasWildcardOrAddrTCPListener(dualStack=%d): %v", dualStackPort, err)
	}
	if !ok {
		t.Fatalf("expected dual-stack listener on %s (port %d) to return true", dualStackLn.Addr(), dualStackPort)
	}

	// IPv6 loopback-only [::1]:port must NOT be detected as wildcard/adapter listener.
	loopback6Ln, err := net.Listen("tcp6", "[::1]:0")
	if err == nil {
		defer loopback6Ln.Close()
		loopback6Port := uint16(loopback6Ln.Addr().(*net.TCPAddr).Port)
		ok, err = HasWildcardOrAddrTCPListener(loopback6Port, adapterIP)
		if err != nil {
			t.Fatalf("HasWildcardOrAddrTCPListener(loopback6=%d): %v", loopback6Port, err)
		}
		if ok {
			t.Fatalf("expected IPv6 loopback listener on [::1]:%d to return false", loopback6Port)
		}
	}
}

func TestParseIPv6TCPListenerTableAndMatching(t *testing.T) {
	const rowSize = int(unsafe.Sizeof(mibTCP6RowOwnerPID{}))
	if rowSize != 56 {
		t.Fatalf("sizeof(mibTCP6RowOwnerPID) = %d, want 56", rowSize)
	}

	encodePort := func(port uint16) uint32 {
		return uint32(port>>8) | uint32(port&0xff)<<8
	}
	makeRow := func(addr netip.Addr, port uint16, state uint32) []byte {
		row := make([]byte, rowSize)
		b := addr.As16()
		copy(row[0:16], b[:])
		binary.LittleEndian.PutUint32(row[20:24], encodePort(port))
		binary.LittleEndian.PutUint32(row[48:52], state)
		binary.LittleEndian.PutUint32(row[52:56], 1234)
		return row
	}

	adapterIP := netip.MustParseAddr(DefaultAdapterIP)
	rows := [][]byte{
		makeRow(netip.MustParseAddr("::"), 8080, mibTCPStateListen),
		makeRow(netip.MustParseAddr("::ffff:0.0.0.0"), 8081, mibTCPStateListen),
		makeRow(netip.MustParseAddr("::ffff:"+DefaultAdapterIP), 8082, mibTCPStateListen),
		makeRow(netip.MustParseAddr("::1"), 8083, mibTCPStateListen),
		makeRow(netip.MustParseAddr("::ffff:127.0.0.1"), 8084, mibTCPStateListen),
		makeRow(netip.MustParseAddr("::"), 8085, 5), // non-LISTEN state must be ignored
	}
	buf := make([]byte, 4+len(rows)*rowSize)
	binary.LittleEndian.PutUint32(buf[:4], uint32(len(rows)))
	for i, r := range rows {
		copy(buf[4+i*rowSize:], r)
	}

	listeners, err := parseIPv6TCPListenerTable(buf)
	if err != nil {
		t.Fatalf("parseIPv6TCPListenerTable failed: %v", err)
	}
	if len(listeners) != 5 {
		t.Fatalf("parsed %d listening entries, want 5", len(listeners))
	}

	cases := []struct {
		port uint16
		want bool
	}{
		{8080, true},  // [::]:8080
		{8081, true},  // [::ffff:0.0.0.0]:8081
		{8082, true},  // [::ffff:10.204.0.2]:8082
		{8083, false}, // [::1]:8083
		{8084, false}, // [::ffff:127.0.0.1]:8084
		{8085, false}, // non-LISTEN ignored
	}
	for _, tc := range cases {
		if got := matchesWildcardOrAddr(listeners, tc.port, adapterIP); got != tc.want {
			t.Errorf("matchesWildcardOrAddr(port=%d) = %v, want %v", tc.port, got, tc.want)
		}
	}

	// Verify matchesWildcardOrAddr handles un-unmapped IPv4-mapped addresses directly.
	rawMapped := []tcpListenerEntry{
		{addr: netip.MustParseAddr("::ffff:0.0.0.0"), port: 9000},
		{addr: netip.MustParseAddr("::ffff:" + DefaultAdapterIP), port: 9001},
		{addr: netip.MustParseAddr("::ffff:127.0.0.1"), port: 9002},
	}
	if !matchesWildcardOrAddr(rawMapped, 9000, adapterIP) {
		t.Fatal("expected raw ::ffff:0.0.0.0 to match")
	}
	if !matchesWildcardOrAddr(rawMapped, 9001, adapterIP) {
		t.Fatal("expected raw ::ffff:<adapterIP> to match")
	}
	if matchesWildcardOrAddr(rawMapped, 9002, adapterIP) {
		t.Fatal("expected raw ::ffff:127.0.0.1 not to match adapterIP")
	}

	if _, err := parseIPv6TCPListenerTable(buf[:3]); err == nil {
		t.Fatal("expected error for truncated IPv6 table header")
	}
	if _, err := parseIPv6TCPListenerTable(buf[:len(buf)-1]); err == nil {
		t.Fatal("expected error for truncated IPv6 table rows")
	}
}

func TestCleanupAdapterOnErrRespectsFirewallRuleOwnership(t *testing.T) {
	var removed, closed atomic.Int32
	cleanupAdapterOnErr(
		false,
		func() error { removed.Add(1); return nil },
		func() error { closed.Add(1); return nil },
	)
	if removed.Load() != 0 {
		t.Fatalf("removeRule called %d times when firewallRuleOwned=false, want 0", removed.Load())
	}
	if closed.Load() != 1 {
		t.Fatalf("closeDevice called %d times, want 1", closed.Load())
	}

	cleanupAdapterOnErr(
		true,
		func() error { removed.Add(1); return nil },
		func() error { closed.Add(1); return nil },
	)
	if removed.Load() != 1 {
		t.Fatalf("removeRule called %d times when firewallRuleOwned=true, want 1", removed.Load())
	}
	if closed.Load() != 2 {
		t.Fatalf("closeDevice called %d times, want 2", closed.Load())
	}
}

func TestIsLocalTargetIPv4(t *testing.T) {
	adapterIP := netip.MustParseAddr(DefaultAdapterIP)
	if !IsLocalTargetIPv4(netip.MustParseAddr("127.0.0.1"), adapterIP) {
		t.Fatal("expected 127.0.0.1 to be local")
	}
	if !IsLocalTargetIPv4(adapterIP, adapterIP) {
		t.Fatalf("expected adapterIP %s to be local", adapterIP)
	}
	if !IsLocalTargetIPv4(adapterIP, netip.Addr{}) {
		t.Fatalf("expected DefaultAdapterIP %s to be local when adapterIP is zero", adapterIP)
	}
	if IsLocalTargetIPv4(netip.MustParseAddr("198.51.100.99"), adapterIP) {
		t.Fatal("expected TEST-NET-2 198.51.100.99 not to be local")
	}
	if IsLocalTargetIPv4(netip.MustParseAddr("0.0.0.0"), adapterIP) {
		t.Fatal("expected 0.0.0.0 not to be a valid local dial target")
	}
	if IsLocalTargetIPv4(netip.MustParseAddr("::1"), adapterIP) {
		t.Fatal("expected ::1 not to be local IPv4")
	}
}

func TestListenerCacheTTLAndConcurrency(t *testing.T) {
	var calls atomic.Int32
	var mu sync.Mutex
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	listeners := []tcpListenerEntry{
		{addr: netip.MustParseAddr("0.0.0.0"), port: 8080},
	}

	cache := &tcpListenerCache{
		ttl: 2 * time.Second,
		now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
		query: func() ([]tcpListenerEntry, error) {
			calls.Add(1)
			mu.Lock()
			defer mu.Unlock()
			return append([]tcpListenerEntry(nil), listeners...), nil
		},
	}

	adapterIP := netip.MustParseAddr(DefaultAdapterIP)

	// Burst of concurrent queries within TTL should invoke query only once.
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := cache.HasWildcardOrAddrTCPListener(8080, adapterIP)
			if err != nil || !ok {
				t.Errorf("cached lookup = (%v, %v), want (true, nil)", ok, err)
			}
		}()
	}
	wg.Wait()
	if got := calls.Load(); got != 1 {
		t.Fatalf("query calls within 2s TTL = %d, want 1", got)
	}

	// Advance clock by 1.9s: still cached.
	mu.Lock()
	now = now.Add(1900 * time.Millisecond)
	listeners = []tcpListenerEntry{{addr: netip.MustParseAddr("127.0.0.1"), port: 8080}}
	mu.Unlock()

	ok, err := cache.HasWildcardOrAddrTCPListener(8080, adapterIP)
	if err != nil || !ok {
		t.Fatalf("lookup before TTL expiry = (%v, %v), want (true, nil)", ok, err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("query calls before TTL expiry = %d, want 1", got)
	}

	// Advance past 2s TTL: cache refreshes and observes loopback-only state.
	mu.Lock()
	now = now.Add(200 * time.Millisecond)
	mu.Unlock()

	ok, err = cache.HasWildcardOrAddrTCPListener(8080, adapterIP)
	if err != nil || ok {
		t.Fatalf("lookup after TTL expiry = (%v, %v), want (false, nil)", ok, err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("query calls after TTL expiry = %d, want 2", got)
	}
}

func TestWin32StructLayouts(t *testing.T) {
	check := func(name string, got, want uintptr) {
		t.Helper()
		if got != want {
			t.Errorf("%s = %d, want %d", name, got, want)
		}
	}

	// SOCKADDR_INET
	var sa rawSockaddrInet
	check("sizeof(rawSockaddrInet)", unsafe.Sizeof(sa), 28)
	check("offsetof(rawSockaddrInet.Data)", unsafe.Offsetof(sa.Data), 2)
	if err := sa.setIPv4(netip.MustParseAddr("10.204.0.2")); err != nil {
		t.Fatalf("setIPv4 failed: %v", err)
	}
	raw4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(&sa))
	if raw4.Family != windows.AF_INET || raw4.Port != 0 || raw4.Addr != [4]byte{10, 204, 0, 2} {
		t.Fatalf("rawSockaddrInet IPv4 encoding mismatch: family=%d port=%d addr=%v", raw4.Family, raw4.Port, raw4.Addr)
	}

	// IP_ADDRESS_PREFIX
	var prefix ipAddressPrefix
	check("sizeof(ipAddressPrefix)", unsafe.Sizeof(prefix), 32)
	check("offsetof(ipAddressPrefix.PrefixLength)", unsafe.Offsetof(prefix.PrefixLength), 28)

	// MIB_UNICASTIPADDRESS_ROW
	var unicast mibUnicastIPAddressRow
	check("sizeof(mibUnicastIPAddressRow)", unsafe.Sizeof(unicast), 80)
	check("offsetof(mibUnicastIPAddressRow.InterfaceLUID)", unsafe.Offsetof(unicast.InterfaceLUID), 32)
	check("offsetof(mibUnicastIPAddressRow.InterfaceIndex)", unsafe.Offsetof(unicast.InterfaceIndex), 40)
	check("offsetof(mibUnicastIPAddressRow.PrefixOrigin)", unsafe.Offsetof(unicast.PrefixOrigin), 44)
	check("offsetof(mibUnicastIPAddressRow.SuffixOrigin)", unsafe.Offsetof(unicast.SuffixOrigin), 48)
	check("offsetof(mibUnicastIPAddressRow.ValidLifetime)", unsafe.Offsetof(unicast.ValidLifetime), 52)
	check("offsetof(mibUnicastIPAddressRow.PreferredLifetime)", unsafe.Offsetof(unicast.PreferredLifetime), 56)
	check("offsetof(mibUnicastIPAddressRow.OnLinkPrefixLength)", unsafe.Offsetof(unicast.OnLinkPrefixLength), 60)
	check("offsetof(mibUnicastIPAddressRow.SkipAsSource)", unsafe.Offsetof(unicast.SkipAsSource), 61)
	check("offsetof(mibUnicastIPAddressRow.DadState)", unsafe.Offsetof(unicast.DadState), 64)
	check("offsetof(mibUnicastIPAddressRow.ScopeID)", unsafe.Offsetof(unicast.ScopeID), 68)
	check("offsetof(mibUnicastIPAddressRow.CreationTimeStamp)", unsafe.Offsetof(unicast.CreationTimeStamp), 72)

	// MIB_IPINTERFACE_ROW
	var iface mibIPInterfaceRow
	check("sizeof(mibIPInterfaceRow)", unsafe.Sizeof(iface), 168)
	check("offsetof(mibIPInterfaceRow.InterfaceLUID)", unsafe.Offsetof(iface.InterfaceLUID), 8)
	check("offsetof(mibIPInterfaceRow.InterfaceIndex)", unsafe.Offsetof(iface.InterfaceIndex), 16)
	check("offsetof(mibIPInterfaceRow.InterfaceIdentifier)", unsafe.Offsetof(iface.InterfaceIdentifier), 24)
	check("offsetof(mibIPInterfaceRow.AdvertisingEnabled)", unsafe.Offsetof(iface.AdvertisingEnabled), 40)
	check("offsetof(mibIPInterfaceRow.WeakHostSend)", unsafe.Offsetof(iface.WeakHostSend), 42)
	check("offsetof(mibIPInterfaceRow.WeakHostReceive)", unsafe.Offsetof(iface.WeakHostReceive), 43)
	check("offsetof(mibIPInterfaceRow.UseAutomaticMetric)", unsafe.Offsetof(iface.UseAutomaticMetric), 44)
	check("offsetof(mibIPInterfaceRow.RouterDiscoveryBehavior)", unsafe.Offsetof(iface.RouterDiscoveryBehavior), 52)
	check("offsetof(mibIPInterfaceRow.ZoneIndices)", unsafe.Offsetof(iface.ZoneIndices), 80)
	check("offsetof(mibIPInterfaceRow.SitePrefixLength)", unsafe.Offsetof(iface.SitePrefixLength), 144)
	check("offsetof(mibIPInterfaceRow.Metric)", unsafe.Offsetof(iface.Metric), 148)
	check("offsetof(mibIPInterfaceRow.NLMTU)", unsafe.Offsetof(iface.NLMTU), 152)
	check("offsetof(mibIPInterfaceRow.Connected)", unsafe.Offsetof(iface.Connected), 156)
	check("offsetof(mibIPInterfaceRow.ReachableTime)", unsafe.Offsetof(iface.ReachableTime), 160)
	check("offsetof(mibIPInterfaceRow.DisableDefaultRoutes)", unsafe.Offsetof(iface.DisableDefaultRoutes), 166)

	// MIB_IPFORWARD_ROW2
	var route mibIPForwardRow2
	check("sizeof(mibIPForwardRow2)", unsafe.Sizeof(route), 104)
	check("offsetof(mibIPForwardRow2.InterfaceLUID)", unsafe.Offsetof(route.InterfaceLUID), 0)
	check("offsetof(mibIPForwardRow2.InterfaceIndex)", unsafe.Offsetof(route.InterfaceIndex), 8)
	check("offsetof(mibIPForwardRow2.DestinationPrefix)", unsafe.Offsetof(route.DestinationPrefix), 12)
	check("offsetof(mibIPForwardRow2.NextHop)", unsafe.Offsetof(route.NextHop), 44)
	check("offsetof(mibIPForwardRow2.SitePrefixLength)", unsafe.Offsetof(route.SitePrefixLength), 72)
	check("offsetof(mibIPForwardRow2.ValidLifetime)", unsafe.Offsetof(route.ValidLifetime), 76)
	check("offsetof(mibIPForwardRow2.PreferredLifetime)", unsafe.Offsetof(route.PreferredLifetime), 80)
	check("offsetof(mibIPForwardRow2.Metric)", unsafe.Offsetof(route.Metric), 84)
	check("offsetof(mibIPForwardRow2.Protocol)", unsafe.Offsetof(route.Protocol), 88)
	check("offsetof(mibIPForwardRow2.Loopback)", unsafe.Offsetof(route.Loopback), 92)
	check("offsetof(mibIPForwardRow2.Age)", unsafe.Offsetof(route.Age), 96)
	check("offsetof(mibIPForwardRow2.Origin)", unsafe.Offsetof(route.Origin), 100)

	// MIB_TCPROW_OWNER_PID
	var tcpRow mibTCPRowOwnerPID
	check("sizeof(mibTCPRowOwnerPID)", unsafe.Sizeof(tcpRow), 24)
	check("offsetof(mibTCPRowOwnerPID.LocalAddr)", unsafe.Offsetof(tcpRow.LocalAddr), 4)
	check("offsetof(mibTCPRowOwnerPID.LocalPort)", unsafe.Offsetof(tcpRow.LocalPort), 8)
	check("offsetof(mibTCPRowOwnerPID.OwningPID)", unsafe.Offsetof(tcpRow.OwningPID), 20)

	// MIB_TCP6ROW_OWNER_PID
	var tcp6Row mibTCP6RowOwnerPID
	check("sizeof(mibTCP6RowOwnerPID)", unsafe.Sizeof(tcp6Row), 56)
	check("offsetof(mibTCP6RowOwnerPID.LocalAddr)", unsafe.Offsetof(tcp6Row.LocalAddr), 0)
	check("offsetof(mibTCP6RowOwnerPID.LocalScopeID)", unsafe.Offsetof(tcp6Row.LocalScopeID), 16)
	check("offsetof(mibTCP6RowOwnerPID.LocalPort)", unsafe.Offsetof(tcp6Row.LocalPort), 20)
	check("offsetof(mibTCP6RowOwnerPID.RemoteAddr)", unsafe.Offsetof(tcp6Row.RemoteAddr), 24)
	check("offsetof(mibTCP6RowOwnerPID.RemoteScopeID)", unsafe.Offsetof(tcp6Row.RemoteScopeID), 40)
	check("offsetof(mibTCP6RowOwnerPID.RemotePort)", unsafe.Offsetof(tcp6Row.RemotePort), 44)
	check("offsetof(mibTCP6RowOwnerPID.State)", unsafe.Offsetof(tcp6Row.State), 48)
	check("offsetof(mibTCP6RowOwnerPID.OwningPID)", unsafe.Offsetof(tcp6Row.OwningPID), 52)

	// Network byte order port conversion check (8080 = 0x1f90 -> low word 0x901f).
	if got := decodeNetworkPort(0xabcd901f); got != 8080 {
		t.Fatalf("decodeNetworkPort(0xabcd901f) = %d, want 8080", got)
	}
}

// mockPeerTUN bridges Dialer's gVisor stack to an independent peer gVisor stack
// simulating the Windows host TCP/IP stack on 10.204.0.2.
type mockPeerTUN struct {
	ctx      context.Context
	cancel   context.CancelFunc
	peerLink *channel.Endpoint
	closes   atomic.Int32

	synMu  sync.Mutex
	synPkt []byte
}

func (m *mockPeerTUN) File() *os.File           { return nil }
func (m *mockPeerTUN) MTU() (int, error)        { return defaultMTU, nil }
func (m *mockPeerTUN) Name() (string, error)    { return "OpenNoFrp-Src-test", nil }
func (m *mockPeerTUN) Events() <-chan tun.Event { return nil }
func (m *mockPeerTUN) BatchSize() int           { return 1 }
func (m *mockPeerTUN) Close() error {
	m.closes.Add(1)
	m.cancel()
	return nil
}

func (m *mockPeerTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	pkt := m.peerLink.ReadContext(m.ctx)
	if pkt == nil {
		return 0, os.ErrClosed
	}
	view := pkt.ToView()
	pkt.DecRef()
	sizes[0] = copy(bufs[0][offset:], view.AsSlice())
	view.Release()
	return 1, nil
}

func (m *mockPeerTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		raw := append([]byte(nil), b[offset:]...)
		// Capture the first outbound TCP SYN packet for header assertions.
		if len(raw) >= 40 && raw[0]>>4 == 4 && raw[9] == byte(header.TCPProtocolNumber) {
			ihl := int(raw[0]&0x0f) * 4
			if len(raw) >= ihl+14 && raw[ihl+13]&byte(header.TCPFlagSyn) != 0 {
				m.synMu.Lock()
				if m.synPkt == nil {
					m.synPkt = append([]byte(nil), raw...)
				}
				m.synMu.Unlock()
			}
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(raw),
		})
		m.peerLink.InjectInbound(ipv4.ProtocolNumber, pkt)
		pkt.DecRef()
	}
	return len(bufs), nil
}

func TestDialTCPSpoofedHandshakeWithMockTUN(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Independent peer stack simulating the Windows host owning 10.204.0.2/30.
	peerStack := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	defer peerStack.Close()

	peerLink := channel.New(256, defaultMTU, "")
	defer peerLink.Close()
	if err := peerStack.CreateNIC(1, peerLink); err != nil {
		t.Fatalf("peer CreateNIC: %s", err)
	}
	adapterIP := netip.MustParseAddr(DefaultAdapterIP)
	if err := peerStack.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom4(adapterIP.As4()),
			PrefixLen: 30,
		},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("peer AddProtocolAddress: %s", err)
	}
	peerStack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})

	const servicePort = 8080
	peerLn, err := gonet.ListenTCP(peerStack, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(adapterIP.As4()),
		Port: servicePort,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("peer ListenTCP: %v", err)
	}
	defer peerLn.Close()

	// Accept one spoofed TCP connection on the simulated Windows host and echo
	// back the observed remote IP + request payload.
	serverErr := make(chan error, 1)
	go func() {
		conn, err := peerLn.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		remoteAddr, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok {
			serverErr <- fmt.Errorf("unexpected RemoteAddr type %T", conn.RemoteAddr())
			return
		}
		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		if err != nil {
			serverErr <- err
			return
		}
		reply := fmt.Sprintf("seen=%s payload=%s", remoteAddr.IP.String(), string(buf[:n]))
		_, err = conn.Write([]byte(reply))
		serverErr <- err
	}()

	devCtx, devCancel := context.WithCancel(context.Background())
	mockDev := &mockPeerTUN{ctx: devCtx, cancel: devCancel, peerLink: peerLink}

	fakeListeners := &tcpListenerCache{
		ttl: time.Minute,
		query: func() ([]tcpListenerEntry, error) {
			return []tcpListenerEntry{
				{addr: netip.MustParseAddr("0.0.0.0"), port: servicePort},
				{addr: netip.MustParseAddr("127.0.0.1"), port: 9090},
			}, nil
		},
	}

	var cleanupCalls atomic.Int32
	d, err := newDialerWithDevice(
		mockDev,
		"OpenNoFrp-Src-test",
		defaultAdapterPrefix,
		defaultMTU,
		fakeListeners,
		nil,
		func() error {
			cleanupCalls.Add(1)
			return nil
		},
	)
	if err != nil {
		t.Fatalf("newDialerWithDevice: %v", err)
	}

	visitor := netip.MustParseAddrPort("203.0.113.42:54321")
	target := netip.MustParseAddrPort("127.0.0.1:8080")

	eligible, reason := d.EligibleTCP(ctx, visitor.Addr(), target)
	if !eligible {
		t.Fatalf("EligibleTCP returned false: %s", reason)
	}

	conn, err := d.DialTCP(ctx, visitor, target)
	if err != nil {
		t.Fatalf("DialTCP failed: %v", err)
	}
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	if _, err := conn.Write([]byte("hello-wintun")); err != nil {
		t.Fatalf("conn.Write: %v", err)
	}
	resp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("io.ReadAll: %v", err)
	}
	conn.Close()

	if err := <-serverErr; err != nil {
		t.Fatalf("peer server error: %v", err)
	}
	wantResp := []byte("seen=203.0.113.42 payload=hello-wintun")
	if !bytes.Equal(resp, wantResp) {
		t.Fatalf("response = %q, want %q", resp, wantResp)
	}

	// Verify the raw IPv4/TCP SYN written to the TUN device carried the spoofed
	// visitor IP as source and the Wintun adapter IP as destination.
	mockDev.synMu.Lock()
	syn := append([]byte(nil), mockDev.synPkt...)
	mockDev.synMu.Unlock()
	if len(syn) < 40 {
		t.Fatalf("expected captured SYN packet >= 40 bytes, got %d", len(syn))
	}
	srcIP := netip.AddrFrom4([4]byte{syn[12], syn[13], syn[14], syn[15]})
	dstIP := netip.AddrFrom4([4]byte{syn[16], syn[17], syn[18], syn[19]})
	ihl := int(syn[0]&0x0f) * 4
	dstPort := binary.BigEndian.Uint16(syn[ihl+2 : ihl+4])
	if srcIP != visitor.Addr() {
		t.Fatalf("SYN source IP = %s, want %s", srcIP, visitor.Addr())
	}
	if dstIP != adapterIP {
		t.Fatalf("SYN destination IP = %s, want %s", dstIP, adapterIP)
	}
	if dstPort != servicePort {
		t.Fatalf("SYN destination port = %d, want %d", dstPort, servicePort)
	}

	// Verify ineligible targets return ErrTargetNotEligible.
	cases := []struct {
		name    string
		visitor netip.AddrPort
		target  netip.AddrPort
	}{
		{"loopback-only-port", visitor, netip.MustParseAddrPort("127.0.0.1:9090")},
		{"non-local-target", visitor, netip.MustParseAddrPort("192.168.1.99:8080")},
		{"loopback-visitor", netip.MustParseAddrPort("127.0.0.1:1234"), target},
		{"adapter-subnet-visitor", netip.MustParseAddrPort("10.204.0.2:1234"), target},
		{"ipv6-visitor", netip.MustParseAddrPort("[2001:db8::1]:1234"), target},
		{"ipv6-target", visitor, netip.MustParseAddrPort("[::1]:8080")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if ok, _ := d.EligibleTCP(ctx, tc.visitor.Addr(), tc.target); ok {
				t.Fatalf("expected EligibleTCP=false for %s", tc.name)
			}
			c, err := d.DialTCP(ctx, tc.visitor, tc.target)
			if c != nil {
				c.Close()
			}
			if !errors.Is(err, ErrTargetNotEligible) {
				t.Fatalf("DialTCP(%s) err = %v, want ErrTargetNotEligible", tc.name, err)
			}
		})
	}

	// Close must be idempotent, signal Done(), and reject subsequent dials.
	if err := d.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	if err := d.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
	select {
	case <-d.Done():
	default:
		t.Fatal("Done() channel was not closed after Close()")
	}
	if got := cleanupCalls.Load(); got != 1 {
		t.Fatalf("cleanup called %d times, want 1", got)
	}
	if _, err := d.DialTCP(ctx, visitor, target); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("DialTCP after Close err = %v, want net.ErrClosed", err)
	}
}
