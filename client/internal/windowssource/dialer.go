//go:build windows && (amd64 || arm64 || 386)

// Package windowssource connects to Windows-local TCP services while preserving
// the remote visitor's source IPv4 address. A userspace gVisor TCP/IP stack
// originates spoofed TCP flows over a dedicated Wintun adapter configured with
// SkipAsSource, a high-metric on-link route, and Windows Strong Host Model so
// replies from local wildcard/adapter-bound listeners always return to Wintun.
package windowssource

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

const (
	nic         = 1
	txOffset    = 16
	dialTimeout = 4 * time.Second
)

// Dialer originates TCP connections to local Windows services with the remote
// visitor's IPv4 address as source IP.
type Dialer struct {
	stack         *stack.Stack
	link          *channel.Endpoint
	device        tun.Device
	adapterName   string
	adapterIP     netip.Addr
	adapterPrefix netip.Prefix
	listeners     *tcpListenerCache
	logger        *slog.Logger
	cleanup       func() error

	cancel    context.CancelFunc
	done      chan struct{}
	loops     sync.WaitGroup
	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

// New creates the dedicated Wintun adapter, configures its IPv4 address, Strong
// Host Model, high-metric route, and named firewall rule, and starts the gVisor
// userspace TCP/IP stack.
func New(stateDir string, logger *slog.Logger) (*Dialer, error) {
	adapter, err := setupAdapter(stateDir, logger)
	if err != nil {
		return nil, err
	}

	cleanup := func() error {
		if !adapter.firewallRuleOwned {
			return nil
		}
		if err := removeFirewallRule(); err != nil {
			if logger != nil {
				logger.Warn("failed to delete Windows firewall rule during close", "rule", FirewallRuleName, "error", err)
			}
			return err
		}
		return nil
	}

	d, err := newDialerWithDevice(
		adapter.device,
		adapter.name,
		adapter.prefix,
		defaultMTU,
		newTCPListenerCache(),
		logger,
		cleanup,
	)
	if err != nil {
		cleanupAdapterOnErr(adapter.firewallRuleOwned, removeFirewallRule, adapter.device.Close)
		return nil, err
	}
	return d, nil
}

func newDialerWithDevice(
	device tun.Device,
	adapterName string,
	adapterPrefix netip.Prefix,
	mtu uint32,
	listeners *tcpListenerCache,
	logger *slog.Logger,
	cleanup func() error,
) (*Dialer, error) {
	if device == nil {
		return nil, errors.New("nil TUN device")
	}
	if !adapterPrefix.IsValid() || !adapterPrefix.Addr().Is4() {
		return nil, fmt.Errorf("invalid IPv4 adapter prefix %q", adapterPrefix)
	}
	if mtu == 0 {
		mtu = defaultMTU
	}
	if listeners == nil {
		listeners = newTCPListenerCache()
	}

	if events := device.Events(); events != nil {
		go func() {
			for range events {
				// Drain interface notifications so device updates never block.
			}
		}()
	}

	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, icmp.NewProtocol4},
	})
	link := channel.New(256, mtu, "")
	loopCtx, cancel := context.WithCancel(context.Background())

	d := &Dialer{
		stack:         s,
		link:          link,
		device:        device,
		adapterName:   adapterName,
		adapterIP:     adapterPrefix.Addr().Unmap(),
		adapterPrefix: adapterPrefix,
		listeners:     listeners,
		logger:        logger,
		cleanup:       cleanup,
		cancel:        cancel,
		done:          make(chan struct{}),
	}

	if err := s.CreateNIC(nic, link); err != nil {
		cancel()
		s.Close()
		link.Close()
		return nil, fmt.Errorf("create source IP netstack NIC: %s", err)
	}
	// Visitor addresses are remote to Windows and vary per connection.
	if err := s.SetSpoofing(nic, true); err != nil {
		cancel()
		s.Close()
		link.Close()
		return nil, fmt.Errorf("enable source IP netstack spoofing: %s", err)
	}
	if err := s.SetPromiscuousMode(nic, true); err != nil {
		cancel()
		s.Close()
		link.Close()
		return nil, fmt.Errorf("enable source IP netstack promiscuous mode: %s", err)
	}
	ttl := tcpip.DefaultTTLOption(255)
	if err := s.SetNetworkProtocolOption(ipv4.ProtocolNumber, &ttl); err != nil {
		cancel()
		s.Close()
		link.Close()
		return nil, fmt.Errorf("set source IP netstack TTL: %s", err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nic},
	})

	d.loops.Add(2)
	go func() { defer d.loops.Done(); d.sendLoop(loopCtx); cancel() }()
	go func() { defer d.loops.Done(); d.recvLoop(); cancel() }()
	go func() { <-loopCtx.Done(); _ = d.Close() }()
	return d, nil
}

// Done returns a channel that is closed once the dialer has shut down.
func (d *Dialer) Done() <-chan struct{} {
	return d.done
}

// AdapterIP returns the IPv4 address bound to the Wintun adapter.
func (d *Dialer) AdapterIP() netip.Addr {
	return d.adapterIP
}

// Close shuts down the gVisor stack, closes the Wintun device, and removes the
// named OpenNoFrp-Inbound firewall rule. It is safe to call multiple times.
func (d *Dialer) Close() error {
	d.closeOnce.Do(func() {
		defer close(d.done)
		d.closed.Store(true)
		d.cancel()
		deviceErr := d.device.Close()
		d.loops.Wait()
		d.stack.Close()
		d.link.Close()
		var cleanupErr error
		if d.cleanup != nil {
			cleanupErr = d.cleanup()
		}
		d.closeErr = errors.Join(deviceErr, cleanupErr)
	})
	return d.closeErr
}

// EligibleTCP reports whether a TCP connection from visitor to target satisfies
// the preconditions for Windows Wintun source-IP preservation, together with a
// human-readable reason when ineligible.
func (d *Dialer) EligibleTCP(ctx context.Context, visitor netip.Addr, target netip.AddrPort) (bool, string) {
	if d.closed.Load() {
		return false, "windows source-IP dialer is closed"
	}
	if ctx != nil && ctx.Err() != nil {
		return false, ctx.Err().Error()
	}

	visitor = visitor.Unmap()
	if !visitor.IsValid() || !visitor.Is4() || !visitor.IsGlobalUnicast() {
		return false, fmt.Sprintf("visitor %s is not a global unicast IPv4 address", visitor)
	}
	if d.adapterPrefix.Contains(visitor) {
		return false, fmt.Sprintf("visitor %s overlaps Wintun adapter subnet %s", visitor, d.adapterPrefix)
	}

	if !target.IsValid() || target.Port() == 0 {
		return false, fmt.Sprintf("target %s is invalid", target)
	}
	targetAddr := target.Addr().Unmap()
	if !targetAddr.Is4() {
		return false, fmt.Sprintf("target %s is not IPv4", targetAddr)
	}
	if !IsLocalTargetIPv4(targetAddr, d.adapterIP) {
		return false, fmt.Sprintf("target %s is not a local IPv4 address or Wintun adapter IP %s", targetAddr, d.adapterIP)
	}

	ok, err := d.listeners.HasWildcardOrAddrTCPListener(target.Port(), d.adapterIP)
	if err != nil {
		return false, fmt.Sprintf("probe local TCP listener for port %d failed: %v", target.Port(), err)
	}
	if !ok {
		return false, fmt.Sprintf("port %d is not listening on 0.0.0.0, ::, or %s", target.Port(), d.adapterIP)
	}
	return true, ""
}

// DialTCP opens a TCP connection to target.Port() on the Wintun adapter IP
// using visitor's IPv4 address as the spoofed source IP. If target or visitor
// does not satisfy the preconditions, it returns an error wrapping
// ErrTargetNotEligible so callers can fall back cleanly.
func (d *Dialer) DialTCP(ctx context.Context, visitor netip.AddrPort, target netip.AddrPort) (net.Conn, error) {
	if d.closed.Load() {
		return nil, net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	eligible, reason := d.EligibleTCP(ctx, visitor.Addr(), target)
	if !eligible {
		return nil, fmt.Errorf("%w: %s", ErrTargetNotEligible, reason)
	}

	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()

	local := tcpip.FullAddress{
		NIC:  nic,
		Addr: tcpip.AddrFrom4(visitor.Addr().Unmap().As4()),
		Port: 0,
	}
	remote := tcpip.FullAddress{
		NIC:  nic,
		Addr: tcpip.AddrFrom4(d.adapterIP.As4()),
		Port: target.Port(),
	}
	return gonet.DialTCPWithBind(dialCtx, d.stack, local, remote, ipv4.ProtocolNumber)
}

func (d *Dialer) sendLoop(ctx context.Context) {
	var txBuf []byte
	buffers := [][]byte{nil}
	for {
		packet := d.link.ReadContext(ctx)
		if packet == nil {
			return
		}
		view := packet.ToView()
		packet.DecRef()

		need := txOffset + view.Size()
		if cap(txBuf) < need {
			txBuf = make([]byte, need+1024)
		}
		data := txBuf[:need]
		copy(data[txOffset:], view.AsSlice())
		view.Release()

		buffers[0] = data
		if _, err := d.device.Write(buffers, txOffset); err != nil {
			if d.logger != nil && !d.closed.Load() {
				d.logger.Warn("Wintun write loop stopped", "adapter", d.adapterName, "error", err)
			}
			return
		}
	}
}

func (d *Dialer) recvLoop() {
	batch := d.device.BatchSize()
	if batch < 1 {
		batch = 1
	}
	buffers := make([][]byte, batch)
	sizes := make([]int, batch)
	for i := range buffers {
		buffers[i] = make([]byte, 65535)
	}

	for {
		n, err := d.device.Read(buffers, sizes, 0)
		if err != nil {
			if d.logger != nil && !d.closed.Load() {
				d.logger.Warn("Wintun read loop stopped", "adapter", d.adapterName, "error", err)
			}
			return
		}
		for i := 0; i < n; i++ {
			size := sizes[i]
			if size < header.IPv4MinimumSize || size > len(buffers[i]) {
				continue
			}
			data := buffers[i][:size]
			if data[0]>>4 != 4 {
				continue
			}
			dst := netip.AddrFrom4([4]byte{data[16], data[17], data[18], data[19]})
			if dst.IsMulticast() || dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
				continue
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(append([]byte(nil), data...)),
			})
			d.link.InjectInbound(ipv4.ProtocolNumber, pkt)
			pkt.DecRef()
		}
	}
}
