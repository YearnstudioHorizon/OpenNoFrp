//go:build windows && (amd64 || arm64 || 386)

package windowssource

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	tcpTableOwnerPIDListener = 3 // TCP_TABLE_OWNER_PID_LISTENER
	mibTCPStateListen        = 2 // MIB_TCP_STATE_LISTEN
	listenerCacheTTL         = 2 * time.Second
)

var (
	modiphlpapi             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = modiphlpapi.NewProc("GetExtendedTcpTable")
)

// mibTCPRowOwnerPID mirrors Win32 MIB_TCPROW_OWNER_PID (24 bytes on 32/64-bit).
type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  [4]byte
	LocalPort  uint32
	RemoteAddr [4]byte
	RemotePort uint32
	OwningPID  uint32
}

// mibTCP6RowOwnerPID mirrors Win32 MIB_TCP6ROW_OWNER_PID (56 bytes on 32/64-bit).
type mibTCP6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeID  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeID uint32
	RemotePort    uint32
	State         uint32
	OwningPID     uint32
}

type tcpListenerEntry struct {
	addr netip.Addr
	port uint16
}

type listenerCacheKey struct {
	port      uint16
	adapterIP netip.Addr
}

type listenerCacheEntry struct {
	matched bool
	expires time.Time
}

type tcpListenerCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	now     func() time.Time
	query   func() ([]tcpListenerEntry, error)
	entries map[listenerCacheKey]listenerCacheEntry
}

var defaultListenerCache = newTCPListenerCache()

func newTCPListenerCache() *tcpListenerCache {
	return &tcpListenerCache{
		ttl:     listenerCacheTTL,
		now:     time.Now,
		query:   queryTCPListeners,
		entries: make(map[listenerCacheKey]listenerCacheEntry),
	}
}

// HasWildcardOrAddrTCPListener checks whether an IPv4 or dual-stack IPv6 TCP
// socket is listening on 0.0.0.0:port, [::]:port, ::ffff:0.0.0.0:port,
// adapterIP:port, or [::ffff:adapterIP]:port. It returns false when only
// loopback (127.0.0.1 / ::1) or no matching socket is listening. Results are
// cached for 2 seconds.
func HasWildcardOrAddrTCPListener(port uint16, adapterIP netip.Addr) (bool, error) {
	return defaultListenerCache.HasWildcardOrAddrTCPListener(port, adapterIP)
}

func (c *tcpListenerCache) HasWildcardOrAddrTCPListener(port uint16, adapterIP netip.Addr) (bool, error) {
	if port == 0 {
		return false, nil
	}
	adapterIP = adapterIP.Unmap()

	c.mu.Lock()
	defer c.mu.Unlock()

	nowFn := c.now
	if nowFn == nil {
		nowFn = time.Now
	}
	ttl := c.ttl
	if ttl <= 0 {
		ttl = listenerCacheTTL
	}
	queryFn := c.query
	if queryFn == nil {
		queryFn = queryTCPListeners
	}

	now := nowFn()
	key := listenerCacheKey{port: port, adapterIP: adapterIP}
	if entry, ok := c.entries[key]; ok && now.Before(entry.expires) {
		return entry.matched, nil
	}

	listeners, err := queryFn()
	if err != nil {
		return false, err
	}

	matched := matchesWildcardOrAddr(listeners, port, adapterIP)
	if c.entries == nil {
		c.entries = make(map[listenerCacheKey]listenerCacheEntry)
	}
	for k, entry := range c.entries {
		if !now.Before(entry.expires) {
			delete(c.entries, k)
		}
	}
	c.entries[key] = listenerCacheEntry{
		matched: matched,
		expires: now.Add(ttl),
	}
	return matched, nil
}

func matchesWildcardOrAddr(listeners []tcpListenerEntry, port uint16, adapterIP netip.Addr) bool {
	adapterIP = adapterIP.Unmap()
	for _, entry := range listeners {
		if entry.port != port {
			continue
		}
		addr := entry.addr.Unmap()
		if addr.IsUnspecified() {
			return true
		}
		if adapterIP.Is4() && addr == adapterIP {
			return true
		}
	}
	return false
}

// decodeNetworkPort converts the network-byte-order port stored in the low 16
// bits of MIB_TCPROW_OWNER_PID.dwLocalPort / MIB_TCP6ROW_OWNER_PID.dwLocalPort
// into host byte order (ntohs).
func decodeNetworkPort(raw uint32) uint16 {
	return uint16(raw&0xff)<<8 | uint16((raw>>8)&0xff)
}

func queryTCPListeners() ([]tcpListenerEntry, error) {
	v4, err := queryIPv4TCPListeners()
	if err != nil {
		return nil, err
	}
	v6, err := queryIPv6TCPListeners()
	if err != nil {
		if isOptionalIPv6TableError(err) {
			return v4, nil
		}
		return nil, err
	}
	return append(v4, v6...), nil
}

func isOptionalIPv6TableError(err error) bool {
	var errno syscall.Errno
	if !asErrno(err, &errno) {
		return false
	}
	switch errno {
	case windows.ERROR_NOT_SUPPORTED,
		windows.ERROR_NOT_FOUND,
		windows.ERROR_NO_DATA,
		windows.WSAEAFNOSUPPORT:
		return true
	default:
		return false
	}
}

func asErrno(err error, target *syscall.Errno) bool {
	for err != nil {
		if e, ok := err.(syscall.Errno); ok {
			*target = e
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

func queryIPv4TCPListeners() ([]tcpListenerEntry, error) {
	raw, err := fetchExtendedTCPTable(windows.AF_INET)
	if err != nil {
		var errno syscall.Errno
		if asErrno(err, &errno) && errno == windows.ERROR_NO_DATA {
			return nil, nil
		}
		return nil, err
	}
	return parseIPv4TCPListenerTable(raw)
}

func queryIPv6TCPListeners() ([]tcpListenerEntry, error) {
	raw, err := fetchExtendedTCPTable(windows.AF_INET6)
	if err != nil {
		return nil, err
	}
	return parseIPv6TCPListenerTable(raw)
}

func fetchExtendedTCPTable(family uint32) ([]byte, error) {
	if err := procGetExtendedTcpTable.Find(); err != nil {
		return nil, fmt.Errorf("locate GetExtendedTcpTable: %w", err)
	}

	buf := make([]byte, 16*1024)
	const maxAttempts = 6
	for attempt := 0; attempt < maxAttempts; attempt++ {
		size := uint32(len(buf))
		r0, _, _ := syscall.SyscallN(
			procGetExtendedTcpTable.Addr(),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0, // bOrder = FALSE
			uintptr(family),
			uintptr(tcpTableOwnerPIDListener),
			0,
		)
		if r0 == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			need := int(size)
			if need <= len(buf) {
				need = len(buf) * 2
			} else {
				need += 4096
			}
			buf = make([]byte, need)
			continue
		}
		if r0 != 0 {
			return nil, fmt.Errorf("GetExtendedTcpTable(family=%d): %w", family, syscall.Errno(r0))
		}
		return buf[:size], nil
	}
	return nil, fmt.Errorf("GetExtendedTcpTable(family=%d): buffer remained insufficient after %d attempts", family, maxAttempts)
}

func parseIPv4TCPListenerTable(buf []byte) ([]tcpListenerEntry, error) {
	const rowSize = int(unsafe.Sizeof(mibTCPRowOwnerPID{}))
	if len(buf) < 4 {
		return nil, fmt.Errorf("GetExtendedTcpTable returned truncated header (%d bytes)", len(buf))
	}
	numEntries := binary.LittleEndian.Uint32(buf[:4])
	required := 4 + uint64(numEntries)*uint64(rowSize)
	if required > uint64(len(buf)) {
		return nil, fmt.Errorf("GetExtendedTcpTable returned truncated table (entries=%d, len=%d)", numEntries, len(buf))
	}

	out := make([]tcpListenerEntry, 0, numEntries)
	for i := uint32(0); i < numEntries; i++ {
		off := 4 + int(i)*rowSize
		state := binary.LittleEndian.Uint32(buf[off : off+4])
		if state != mibTCPStateListen {
			continue
		}
		addr := netip.AddrFrom4([4]byte{buf[off+4], buf[off+5], buf[off+6], buf[off+7]})
		port := decodeNetworkPort(binary.LittleEndian.Uint32(buf[off+8 : off+12]))
		out = append(out, tcpListenerEntry{addr: addr, port: port})
	}
	return out, nil
}

func parseIPv6TCPListenerTable(buf []byte) ([]tcpListenerEntry, error) {
	const rowSize = int(unsafe.Sizeof(mibTCP6RowOwnerPID{}))
	if len(buf) < 4 {
		return nil, fmt.Errorf("GetExtendedTcpTable(AF_INET6) returned truncated header (%d bytes)", len(buf))
	}
	numEntries := binary.LittleEndian.Uint32(buf[:4])
	required := 4 + uint64(numEntries)*uint64(rowSize)
	if required > uint64(len(buf)) {
		return nil, fmt.Errorf("GetExtendedTcpTable(AF_INET6) returned truncated table (entries=%d, len=%d)", numEntries, len(buf))
	}

	out := make([]tcpListenerEntry, 0, numEntries)
	for i := uint32(0); i < numEntries; i++ {
		off := 4 + int(i)*rowSize
		state := binary.LittleEndian.Uint32(buf[off+48 : off+52])
		if state != mibTCPStateListen {
			continue
		}
		var rawAddr [16]byte
		copy(rawAddr[:], buf[off:off+16])
		addr := netip.AddrFrom16(rawAddr).Unmap()
		port := decodeNetworkPort(binary.LittleEndian.Uint32(buf[off+20 : off+24]))
		out = append(out, tcpListenerEntry{addr: addr, port: port})
	}
	return out, nil
}
