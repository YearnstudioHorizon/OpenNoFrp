//go:build windows && !amd64 && !arm64 && !386

package windowssource

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
)

var closedChan = func() chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}()

// Dialer is a stub on unsupported Windows architectures.
type Dialer struct{}

// New returns ErrUnsupported on Windows architectures without Wintun support.
func New(_ string, _ *slog.Logger) (*Dialer, error) {
	return nil, ErrUnsupported
}

// EligibleTCP always reports false on unsupported Windows architectures.
func (d *Dialer) EligibleTCP(_ context.Context, _ netip.Addr, _ netip.AddrPort) (bool, string) {
	return false, ErrUnsupported.Error()
}

// DialTCP always returns ErrUnsupported on unsupported Windows architectures.
func (d *Dialer) DialTCP(_ context.Context, _ netip.AddrPort, _ netip.AddrPort) (net.Conn, error) {
	return nil, ErrUnsupported
}

// Close is a no-op on unsupported Windows architectures.
func (d *Dialer) Close() error { return nil }

// Done returns an already-closed channel on unsupported Windows architectures.
func (d *Dialer) Done() <-chan struct{} { return closedChan }

// AdapterIP returns an invalid address on unsupported Windows architectures.
func (d *Dialer) AdapterIP() netip.Addr { return netip.Addr{} }

// HasWildcardOrAddrTCPListener returns ErrUnsupported on unsupported Windows
// architectures.
func HasWildcardOrAddrTCPListener(_ uint16, _ netip.Addr) (bool, error) {
	return false, ErrUnsupported
}
