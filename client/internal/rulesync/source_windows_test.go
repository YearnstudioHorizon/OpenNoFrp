//go:build windows

package rulesync

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"opennofrp/client/internal/windowssource"
	"opennofrp/pkg/protocol"
)

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type fakeWindowsDialer struct {
	dialFn   func(ctx context.Context, visitor netip.AddrPort, target netip.AddrPort) (net.Conn, error)
	done     chan struct{}
	closed   atomic.Int32
	closeErr error
}

func newFakeWindowsDialer(dialFn func(ctx context.Context, visitor netip.AddrPort, target netip.AddrPort) (net.Conn, error)) *fakeWindowsDialer {
	return &fakeWindowsDialer{
		dialFn: dialFn,
		done:   make(chan struct{}),
	}
}

func (f *fakeWindowsDialer) DialTCP(ctx context.Context, visitor netip.AddrPort, target netip.AddrPort) (net.Conn, error) {
	return f.dialFn(ctx, visitor, target)
}

func (f *fakeWindowsDialer) Close() error {
	if f.closed.Add(1) == 1 {
		close(f.done)
	}
	return f.closeErr
}

func (f *fakeWindowsDialer) Done() <-chan struct{} {
	return f.done
}

func startTCPEchoServer(t *testing.T) (uint16, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return uint16(ln.Addr().(*net.TCPAddr).Port), func() { _ = ln.Close() }
}

func TestWindowsSourceNonElevatedFallbackAndOnceLog(t *testing.T) {
	port, stopBackend := startTCPEchoServer(t)
	defer stopBackend()

	var logBuf syncLogBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	r := New(logger, t.TempDir())
	t.Cleanup(func() { _ = r.Close() })

	var newCalled atomic.Int32
	r.source.isElevatedFn = func() bool { return false }
	r.source.newDialerFn = func(string, *slog.Logger) (windowsSourceDialer, error) {
		newCalled.Add(1)
		return nil, errors.New("should not be called without elevation")
	}

	rule := protocol.Rule{
		ID:               1,
		Name:             "web",
		LocalIP:          "127.0.0.1",
		LocalPort:        port,
		PreserveSourceIP: true,
	}
	r.Apply([]protocol.Rule{rule})

	for i := 0; i < 2; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		stream, peer := net.Pipe()
		_ = peer.SetDeadline(time.Now().Add(3 * time.Second))
		meta := protocol.StreamMetadata{
			RuleID:     1,
			Transport:  protocol.TransportTCP,
			ClientAddr: net.ParseIP("198.51.100.10"),
			ClientPort: uint16(40000 + i),
			Flags:      protocol.FlagDialAck,
		}
		go r.ServeStream(ctx, meta, stream)

		var ack [1]byte
		if _, err := io.ReadFull(peer, ack[:]); err != nil || ack[0] != protocol.DialAckOK {
			cancel()
			_ = peer.Close()
			t.Fatalf("attempt %d: dial ack = %d, err = %v", i, ack[0], err)
		}
		msg := fmt.Sprintf("hello-%d\n", i)
		if _, err := peer.Write([]byte(msg)); err != nil {
			cancel()
			_ = peer.Close()
			t.Fatalf("attempt %d: write failed: %v", i, err)
		}
		got, err := bufio.NewReader(peer).ReadString('\n')
		_ = peer.Close()
		cancel()
		if err != nil || got != msg {
			t.Fatalf("attempt %d: echo = %q (err=%v), want %q", i, got, err, msg)
		}
	}

	if newCalled.Load() != 0 {
		t.Fatalf("windowssource.New should not be called when non-elevated, got %d calls", newCalled.Load())
	}
	logs := logBuf.String()
	if cnt := strings.Count(logs, "Windows 透明源 IP 保留需要管理员权限"); cnt != 1 {
		t.Fatalf("expected non-elevated notice exactly once, got %d in logs:\n%s", cnt, logs)
	}
}

func TestWindowsSourceStrictModeFailClosed(t *testing.T) {
	tcpPort, stopTCP := startTCPEchoServer(t)
	defer stopTCP()

	cases := []struct {
		name      string
		setup     func(r *Reconciler, counter *atomic.Int32)
		wantCalls int32
		checkRuns int
	}{
		{
			name: "non-elevated rejects TCP",
			setup: func(r *Reconciler, _ *atomic.Int32) {
				r.source.isElevatedFn = func() bool { return false }
			},
			wantCalls: 0,
			checkRuns: 1,
		},
		{
			name: "unsupported caches degradation and rejects TCP",
			setup: func(r *Reconciler, counter *atomic.Int32) {
				r.source.isElevatedFn = func() bool { return true }
				r.source.newDialerFn = func(string, *slog.Logger) (windowsSourceDialer, error) {
					counter.Add(1)
					return nil, windowssource.ErrUnsupported
				}
			},
			wantCalls: 1,
			checkRuns: 2,
		},
		{
			name: "ineligible target rejects TCP",
			setup: func(r *Reconciler, counter *atomic.Int32) {
				r.source.isElevatedFn = func() bool { return true }
				d := newFakeWindowsDialer(func(context.Context, netip.AddrPort, netip.AddrPort) (net.Conn, error) {
					return nil, fmt.Errorf("%w: port only bound to 127.0.0.1", windowssource.ErrTargetNotEligible)
				})
				r.source.newDialerFn = func(string, *slog.Logger) (windowsSourceDialer, error) {
					counter.Add(1)
					return d, nil
				}
			},
			wantCalls: 1,
			checkRuns: 1,
		},
		{
			name: "setup error rejects TCP",
			setup: func(r *Reconciler, counter *atomic.Int32) {
				r.source.isElevatedFn = func() bool { return true }
				r.source.newDialerFn = func(string, *slog.Logger) (windowsSourceDialer, error) {
					counter.Add(1)
					return nil, errors.New("wintun init failure")
				}
			},
			wantCalls: 1,
			checkRuns: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := New(slog.New(slog.NewTextHandler(io.Discard, nil)), t.TempDir())
			r.StrictSourceIP = true
			t.Cleanup(func() { _ = r.Close() })

			var calls atomic.Int32
			tc.setup(r, &calls)
			r.Apply([]protocol.Rule{{
				ID:               7,
				Name:             tc.name,
				LocalIP:          "127.0.0.1",
				LocalPort:        tcpPort,
				PreserveSourceIP: true,
			}})

			for i := 0; i < tc.checkRuns; i++ {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				stream, peer := net.Pipe()
				_ = peer.SetDeadline(time.Now().Add(3 * time.Second))
				meta := protocol.StreamMetadata{
					RuleID:     7,
					Transport:  protocol.TransportTCP,
					ClientAddr: net.ParseIP("198.51.100.20"),
					ClientPort: 50000,
					Flags:      protocol.FlagDialAck,
				}
				done := make(chan struct{})
				go func() {
					defer close(done)
					r.ServeStream(ctx, meta, stream)
				}()

				var ack [1]byte
				if _, err := io.ReadFull(peer, ack[:]); err != nil {
					cancel()
					_ = peer.Close()
					t.Fatalf("read ack failed: %v", err)
				}
				_ = peer.Close()
				cancel()
				<-done

				if ack[0] != protocol.DialAckFailed {
					t.Fatalf("strict mode dial ack = %d, want DialAckFailed (%d)", ack[0], protocol.DialAckFailed)
				}
			}

			if calls.Load() != tc.wantCalls {
				t.Fatalf("newDialer calls = %d, want %d", calls.Load(), tc.wantCalls)
			}
		})
	}

	t.Run("strict mode rejects UDP when source IP preservation requested", func(t *testing.T) {
		udpLn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatal(err)
		}
		defer udpLn.Close()

		received := make(chan struct{}, 1)
		go func() {
			var buf [64]byte
			if _, _, err := udpLn.ReadFromUDP(buf[:]); err == nil {
				received <- struct{}{}
			}
		}()

		r := New(slog.New(slog.NewTextHandler(io.Discard, nil)), t.TempDir())
		r.StrictSourceIP = true
		t.Cleanup(func() { _ = r.Close() })
		r.Apply([]protocol.Rule{{
			ID:               9,
			Name:             "udp-strict",
			LocalIP:          "127.0.0.1",
			LocalPort:        uint16(udpLn.LocalAddr().(*net.UDPAddr).Port),
			PreserveSourceIP: true,
		}})

		stream, peer := net.Pipe()
		defer peer.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.ServeStream(context.Background(), protocol.StreamMetadata{
				RuleID:     9,
				Transport:  protocol.TransportUDP,
				ClientAddr: net.ParseIP("198.51.100.21"),
				ClientPort: 50001,
			}, stream)
		}()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("strict UDP ServeStream did not close promptly")
		}
		select {
		case <-received:
			t.Fatal("UDP backend unexpectedly received packet in strict mode")
		default:
		}
	})
}

func TestWindowsSourceTargetNotEligibleFallbackAndRateLimit(t *testing.T) {
	port, stopBackend := startTCPEchoServer(t)
	defer stopBackend()

	var logBuf syncLogBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	r := New(logger, t.TempDir())
	t.Cleanup(func() { _ = r.Close() })

	r.source.isElevatedFn = func() bool { return true }
	fake := newFakeWindowsDialer(func(context.Context, netip.AddrPort, netip.AddrPort) (net.Conn, error) {
		return nil, fmt.Errorf("%w: port %d bound only to 127.0.0.1", windowssource.ErrTargetNotEligible, port)
	})
	r.source.newDialerFn = func(string, *slog.Logger) (windowsSourceDialer, error) {
		return fake, nil
	}

	r.Apply([]protocol.Rule{
		{ID: 10, Name: "rule-10", LocalIP: "127.0.0.1", LocalPort: port, PreserveSourceIP: true},
		{ID: 20, Name: "rule-20", LocalIP: "127.0.0.1", LocalPort: port, PreserveSourceIP: true},
	})

	for _, ruleID := range []uint32{10, 10, 20} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		stream, peer := net.Pipe()
		_ = peer.SetDeadline(time.Now().Add(3 * time.Second))
		go r.ServeStream(ctx, protocol.StreamMetadata{
			RuleID:     ruleID,
			Transport:  protocol.TransportTCP,
			ClientAddr: net.ParseIP("198.51.100.30"),
			ClientPort: 51000,
			Flags:      protocol.FlagDialAck,
		}, stream)

		var ack [1]byte
		if _, err := io.ReadFull(peer, ack[:]); err != nil || ack[0] != protocol.DialAckOK {
			cancel()
			_ = peer.Close()
			t.Fatalf("rule %d: dial ack = %d, err = %v", ruleID, ack[0], err)
		}
		if _, err := peer.Write([]byte("ok\n")); err != nil {
			cancel()
			_ = peer.Close()
			t.Fatal(err)
		}
		line, err := bufio.NewReader(peer).ReadString('\n')
		_ = peer.Close()
		cancel()
		if err != nil || line != "ok\n" {
			t.Fatalf("rule %d: echo = %q (err=%v)", ruleID, line, err)
		}
	}

	logs := logBuf.String()
	if cnt := strings.Count(logs, "目标后端不支持 Windows 透明源 IP 保留"); cnt != 2 {
		t.Fatalf("expected 1 rate-limited log per rule ID (total 2), got %d:\n%s", cnt, logs)
	}
}

func TestWindowsSourceSpoofedTCPAndClose(t *testing.T) {
	port, stopBackend := startTCPEchoServer(t)
	defer stopBackend()

	r := New(slog.New(slog.NewTextHandler(io.Discard, nil)), t.TempDir())
	r.source.isElevatedFn = func() bool { return true }

	var gotVisitor, gotTarget netip.AddrPort
	fake := newFakeWindowsDialer(func(ctx context.Context, visitor, target netip.AddrPort) (net.Conn, error) {
		gotVisitor = visitor
		gotTarget = target
		var d net.Dialer
		return d.DialContext(ctx, "tcp4", target.String())
	})
	r.source.newDialerFn = func(string, *slog.Logger) (windowsSourceDialer, error) {
		return fake, nil
	}

	r.Apply([]protocol.Rule{{
		ID:               30,
		Name:             "spoofed-tcp",
		LocalIP:          "127.0.0.1",
		LocalPort:        port,
		PreserveSourceIP: true,
	}})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	stream, peer := net.Pipe()
	defer peer.Close()
	_ = peer.SetDeadline(time.Now().Add(3 * time.Second))

	go r.ServeStream(ctx, protocol.StreamMetadata{
		RuleID:     30,
		Transport:  protocol.TransportTCP,
		ClientAddr: net.ParseIP("203.0.113.7"),
		ClientPort: 44321,
		Flags:      protocol.FlagDialAck,
	}, stream)

	var ack [1]byte
	if _, err := io.ReadFull(peer, ack[:]); err != nil || ack[0] != protocol.DialAckOK {
		t.Fatalf("dial ack = %d, err = %v", ack[0], err)
	}
	if _, err := peer.Write([]byte("ping\n")); err != nil {
		t.Fatal(err)
	}
	got, err := bufio.NewReader(peer).ReadString('\n')
	if err != nil || got != "ping\n" {
		t.Fatalf("echo = %q, err = %v", got, err)
	}

	wantVisitor := netip.MustParseAddrPort("203.0.113.7:44321")
	wantTarget := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	if gotVisitor != wantVisitor || gotTarget != wantTarget {
		t.Fatalf("DialTCP args = (%s, %s), want (%s, %s)", gotVisitor, gotTarget, wantVisitor, wantTarget)
	}

	// Concurrent Close must be safe and close the dialer once.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := r.Close(); err != nil {
				t.Errorf("Close returned error: %v", err)
			}
		}()
	}
	wg.Wait()
	if fake.closed.Load() != 1 {
		t.Fatalf("fake dialer Close calls = %d, want 1", fake.closed.Load())
	}
	if _, err := r.source.get(r.StateDir, r.Logger); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("get after Close = %v, want net.ErrClosed", err)
	}
}

func TestWindowsSourceUDPFallbackAndOnceLog(t *testing.T) {
	udpLn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer udpLn.Close()
	go func() {
		var buf [4096]byte
		for {
			n, addr, err := udpLn.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			_, _ = udpLn.WriteToUDP(append([]byte("echo:"), buf[:n]...), addr)
		}
	}()

	var logBuf syncLogBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	r := New(logger, t.TempDir())
	t.Cleanup(func() { _ = r.Close() })

	r.Apply([]protocol.Rule{{
		ID:               40,
		Name:             "udp-game",
		LocalIP:          "127.0.0.1",
		LocalPort:        uint16(udpLn.LocalAddr().(*net.UDPAddr).Port),
		PreserveSourceIP: true,
	}})

	for i := 0; i < 2; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		stream, peer := net.Pipe()
		_ = peer.SetDeadline(time.Now().Add(3 * time.Second))
		go r.ServeStream(ctx, protocol.StreamMetadata{
			RuleID:     40,
			Transport:  protocol.TransportUDP,
			ClientAddr: net.ParseIP("198.51.100.40"),
			ClientPort: uint16(45000 + i),
		}, stream)

		payload := []byte(fmt.Sprintf("packet-%d", i))
		if !writeUDPFrame(peer, payload) {
			cancel()
			_ = peer.Close()
			t.Fatalf("attempt %d: writeUDPFrame failed", i)
		}
		reply, err := readUDPFrame(peer)
		_ = peer.Close()
		cancel()
		if err != nil {
			t.Fatalf("attempt %d: readUDPFrame failed: %v", i, err)
		}
		want := fmt.Sprintf("echo:packet-%d", i)
		if string(reply) != want {
			t.Fatalf("attempt %d: UDP reply = %q, want %q", i, string(reply), want)
		}
	}

	logs := logBuf.String()
	if strings.Contains(logs, "udp spoofed dial failed") {
		t.Fatalf("unexpected misleading UDP error log:\n%s", logs)
	}
	if cnt := strings.Count(logs, "Windows 暂不支持透明 UDP 源 IP 保留"); cnt != 1 {
		t.Fatalf("expected UDP fallback notice once, got %d:\n%s", cnt, logs)
	}
}

func TestWindowsPlainTCPAndProxyProtocolV1V2(t *testing.T) {
	port, stopBackend := startTCPEchoServer(t)
	defer stopBackend()

	r := New(slog.New(slog.NewTextHandler(io.Discard, nil)), t.TempDir())
	t.Cleanup(func() { _ = r.Close() })

	r.Apply([]protocol.Rule{
		{ID: 100, Name: "plain", LocalIP: "127.0.0.1", LocalPort: port, ProxyProtocol: 0},
		{ID: 101, Name: "pp-v1", LocalIP: "127.0.0.1", LocalPort: port, ProxyProtocol: 1},
		{ID: 102, Name: "pp-v2", LocalIP: "127.0.0.1", LocalPort: port, ProxyProtocol: 2},
	})

	t.Run("plain TCP", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		stream, peer := net.Pipe()
		defer peer.Close()
		_ = peer.SetDeadline(time.Now().Add(3 * time.Second))

		go r.ServeStream(ctx, protocol.StreamMetadata{
			RuleID:     100,
			Transport:  protocol.TransportTCP,
			ClientAddr: net.ParseIP("198.51.100.42"),
			ClientPort: 54321,
			Flags:      protocol.FlagDialAck,
		}, stream)

		var ack [1]byte
		if _, err := io.ReadFull(peer, ack[:]); err != nil || ack[0] != protocol.DialAckOK {
			t.Fatalf("dial ack = %d, err = %v", ack[0], err)
		}
		if _, err := peer.Write([]byte("plain-body\n")); err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(peer).ReadString('\n')
		if err != nil || line != "plain-body\n" {
			t.Fatalf("got %q (err=%v), want plain-body\\n", line, err)
		}
	})

	t.Run("Proxy Protocol v1", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		stream, peer := net.Pipe()
		defer peer.Close()
		_ = peer.SetDeadline(time.Now().Add(3 * time.Second))

		go r.ServeStream(ctx, protocol.StreamMetadata{
			RuleID:     101,
			Transport:  protocol.TransportTCP,
			ClientAddr: net.ParseIP("198.51.100.42"),
			ClientPort: 54321,
			Flags:      protocol.FlagDialAck,
		}, stream)

		var ack [1]byte
		if _, err := io.ReadFull(peer, ack[:]); err != nil || ack[0] != protocol.DialAckOK {
			t.Fatalf("dial ack = %d, err = %v", ack[0], err)
		}
		if _, err := peer.Write([]byte("v1-body\n")); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(peer)
		hdr, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read v1 header: %v", err)
		}
		wantHdr := fmt.Sprintf("PROXY TCP4 198.51.100.42 127.0.0.1 54321 %d\r\n", port)
		if hdr != wantHdr {
			t.Fatalf("v1 header = %q, want %q", hdr, wantHdr)
		}
		body, err := br.ReadString('\n')
		if err != nil || body != "v1-body\n" {
			t.Fatalf("v1 body = %q (err=%v), want v1-body\\n", body, err)
		}
	})

	t.Run("Proxy Protocol v2", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		stream, peer := net.Pipe()
		defer peer.Close()
		_ = peer.SetDeadline(time.Now().Add(3 * time.Second))

		go r.ServeStream(ctx, protocol.StreamMetadata{
			RuleID:     102,
			Transport:  protocol.TransportTCP,
			ClientAddr: net.ParseIP("198.51.100.42"),
			ClientPort: 54321,
			Flags:      protocol.FlagDialAck,
		}, stream)

		var ack [1]byte
		if _, err := io.ReadFull(peer, ack[:]); err != nil || ack[0] != protocol.DialAckOK {
			t.Fatalf("dial ack = %d, err = %v", ack[0], err)
		}
		if _, err := peer.Write([]byte("v2-body\n")); err != nil {
			t.Fatal(err)
		}
		// IPv4 PROXY v2 header is 16 + 12 = 28 bytes.
		var hdr [28]byte
		if _, err := io.ReadFull(peer, hdr[:]); err != nil {
			t.Fatalf("read v2 header: %v", err)
		}
		if !bytes.Equal(hdr[:12], proxyV2Signature) || hdr[12] != 0x21 || hdr[13] != 0x11 {
			t.Fatalf("unexpected v2 prefix: % x", hdr[:14])
		}
		if binary.BigEndian.Uint16(hdr[14:16]) != 12 {
			t.Fatalf("unexpected v2 addr length: %d", binary.BigEndian.Uint16(hdr[14:16]))
		}
		if !bytes.Equal(hdr[16:20], []byte{198, 51, 100, 42}) || !bytes.Equal(hdr[20:24], []byte{127, 0, 0, 1}) {
			t.Fatalf("unexpected v2 IPs: % x", hdr[16:24])
		}
		if binary.BigEndian.Uint16(hdr[24:26]) != 54321 || binary.BigEndian.Uint16(hdr[26:28]) != port {
			t.Fatalf("unexpected v2 ports: src=%d dst=%d", binary.BigEndian.Uint16(hdr[24:26]), binary.BigEndian.Uint16(hdr[26:28]))
		}
		var body [8]byte
		if _, err := io.ReadFull(peer, body[:]); err != nil || string(body[:]) != "v2-body\n" {
			t.Fatalf("v2 body = %q (err=%v), want v2-body\\n", string(body[:]), err)
		}
	})
}

func TestWindowsSourceCloseDoesNotBlockDuringSlowInit(t *testing.T) {
	r := New(slog.New(slog.NewTextHandler(io.Discard, nil)), t.TempDir())
	r.source.isElevatedFn = func() bool { return true }

	initStarted := make(chan struct{})
	releaseInit := make(chan struct{})
	lateDialer := newFakeWindowsDialer(func(context.Context, netip.AddrPort, netip.AddrPort) (net.Conn, error) {
		return nil, errors.New("unexpected dial on closed dialer")
	})
	r.source.newDialerFn = func(string, *slog.Logger) (windowsSourceDialer, error) {
		close(initStarted)
		<-releaseInit
		return lateDialer, nil
	}

	initErrCh := make(chan error, 1)
	go func() {
		_, err := r.source.getContext(context.Background(), r.StateDir, r.Logger)
		initErrCh <- err
	}()

	select {
	case <-initStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for slow init to start")
	}

	waiterErrCh := make(chan error, 1)
	go func() {
		_, err := r.source.getContext(context.Background(), r.StateDir, r.Logger)
		waiterErrCh <- err
	}()
	time.Sleep(20 * time.Millisecond)

	// Close must return promptly without waiting for newDialerFn.
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- r.Close()
	}()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close returned error: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		close(releaseInit)
		t.Fatal("Close blocked while newDialerFn was still initializing")
	}

	// Concurrent waiter must also unblock immediately on Close.
	select {
	case err := <-waiterErrCh:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("waiter err = %v, want net.ErrClosed", err)
		}
	case <-time.After(500 * time.Millisecond):
		close(releaseInit)
		t.Fatal("waiting getContext did not unblock on Close")
	}

	// Release slow init: newly constructed dialer must be closed immediately.
	close(releaseInit)
	select {
	case err := <-initErrCh:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("init caller err = %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("init caller did not return after release")
	}
	if lateDialer.closed.Load() != 1 {
		t.Fatalf("late dialer Close count = %d, want 1", lateDialer.closed.Load())
	}
}

func TestWindowsSourceNonLocalTargetSkipsWintunInit(t *testing.T) {
	r := New(slog.New(slog.NewTextHandler(io.Discard, nil)), t.TempDir())
	t.Cleanup(func() { _ = r.Close() })

	var newCalled atomic.Int32
	r.source.isElevatedFn = func() bool { return true }
	r.source.newDialerFn = func(string, *slog.Logger) (windowsSourceDialer, error) {
		newCalled.Add(1)
		return nil, errors.New("should not init Wintun for non-local target")
	}

	for _, localIP := range []string{"198.51.100.99", "0.0.0.0", "::1"} {
		conn, err := r.dialPreservingSource(context.Background(), protocol.Rule{
			ID:               50,
			Name:             "remote-backend",
			LocalIP:          localIP,
			LocalPort:        8080,
			PreserveSourceIP: true,
		}, protocol.StreamMetadata{
			ClientAddr: net.ParseIP("203.0.113.10"),
			ClientPort: 41234,
		}, "")
		if conn != nil || err != nil {
			t.Fatalf("dialPreservingSource(%s) = (%v, %v), want (nil, nil)", localIP, conn, err)
		}
	}
	if newCalled.Load() != 0 {
		t.Fatalf("newDialerFn called %d times for non-local targets, want 0", newCalled.Load())
	}
}
