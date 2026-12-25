//go:build windows

package rulesync

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"opennofrp/client/internal/windowssource"
	"opennofrp/pkg/protocol"
)

const (
	windowsSourceRetryInterval = 5 * time.Second
	ineligibleLogInterval      = 5 * time.Minute
)

type windowsSourceDialer interface {
	DialTCP(ctx context.Context, visitor netip.AddrPort, target netip.AddrPort) (net.Conn, error)
	Close() error
	Done() <-chan struct{}
}

type platformSource struct {
	mu           sync.Mutex
	dialer       windowsSourceDialer
	initializing bool
	initDone     chan struct{}
	closedCh     chan struct{}
	retryAt      time.Time
	lastErr      error
	degradedErr  error
	closed       bool

	notElevatedOnce sync.Once
	degradedOnce    sync.Once
	udpNoticeOnce   sync.Once

	ineligibleMu  sync.Mutex
	ineligibleLog map[uint32]time.Time

	// 测试注入钩子，生产环境为 nil 时默认使用 windowssource 的真实实现。
	isElevatedFn func() bool
	newDialerFn  func(stateDir string, logger *slog.Logger) (windowsSourceDialer, error)
	nowFn        func() time.Time
}

func (p *platformSource) now() time.Time {
	if p.nowFn != nil {
		return p.nowFn()
	}
	return time.Now()
}

func (p *platformSource) isElevated() bool {
	if p.isElevatedFn != nil {
		return p.isElevatedFn()
	}
	return windowssource.IsElevated()
}

func (p *platformSource) createDialer(stateDir string, logger *slog.Logger) (windowsSourceDialer, error) {
	if p.newDialerFn != nil {
		return p.newDialerFn(stateDir, logger)
	}
	d, err := windowssource.New(stateDir, logger)
	if err != nil {
		return nil, err
	}
	return d, nil
}

func (p *platformSource) closedChannelLocked() <-chan struct{} {
	if p.closedCh == nil {
		p.closedCh = make(chan struct{})
		if p.closed {
			close(p.closedCh)
		}
	}
	return p.closedCh
}

func (p *platformSource) get(stateDir string, logger *slog.Logger) (windowsSourceDialer, error) {
	return p.getContext(context.Background(), stateDir, logger)
}

func (p *platformSource) getContext(ctx context.Context, stateDir string, logger *slog.Logger) (windowsSourceDialer, error) {
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, net.ErrClosed
		}
		if p.degradedErr != nil {
			err := p.degradedErr
			p.mu.Unlock()
			return nil, err
		}
		if p.dialer != nil {
			select {
			case <-p.dialer.Done():
				p.dialer = nil
			default:
				d := p.dialer
				p.mu.Unlock()
				return d, nil
			}
		}
		if p.initializing {
			waitCh := p.initDone
			closedCh := p.closedChannelLocked()
			p.mu.Unlock()
			if ctx != nil {
				select {
				case <-waitCh:
				case <-closedCh:
					return nil, net.ErrClosed
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			} else {
				select {
				case <-waitCh:
				case <-closedCh:
					return nil, net.ErrClosed
				}
			}
			continue
		}

		now := p.now()
		if now.Before(p.retryAt) {
			err := p.lastErr
			p.mu.Unlock()
			return nil, err
		}

		initDone := make(chan struct{})
		p.initializing = true
		p.initDone = initDone
		p.mu.Unlock()

		d, err := p.runInit(initDone, stateDir, logger)
		return d, err
	}
}

func (p *platformSource) runInit(initDone chan struct{}, stateDir string, logger *slog.Logger) (windowsSourceDialer, error) {
	finished := false
	defer func() {
		if !finished {
			p.mu.Lock()
			p.initializing = false
			p.initDone = nil
			close(initDone)
			p.mu.Unlock()
		}
	}()

	d, err := p.createDialer(stateDir, logger)

	p.mu.Lock()
	finished = true
	p.initializing = false
	p.initDone = nil
	close(initDone)

	if err != nil {
		if errors.Is(err, windowssource.ErrNotElevated) || errors.Is(err, windowssource.ErrUnsupported) {
			p.degradedErr = err
		} else {
			p.lastErr = err
			p.retryAt = p.now().Add(windowsSourceRetryInterval)
		}
		p.mu.Unlock()
		return nil, err
	}

	if p.closed {
		p.mu.Unlock()
		_ = d.Close()
		return nil, net.ErrClosed
	}

	p.dialer = d
	p.lastErr = nil
	p.retryAt = time.Time{}
	p.mu.Unlock()
	return d, nil
}

func (p *platformSource) shouldLogIneligible(ruleID uint32) bool {
	p.ineligibleMu.Lock()
	defer p.ineligibleMu.Unlock()

	now := p.now()
	if p.ineligibleLog == nil {
		p.ineligibleLog = make(map[uint32]time.Time)
	}
	if last, ok := p.ineligibleLog[ruleID]; ok && now.Sub(last) < ineligibleLogInterval {
		return false
	}
	if len(p.ineligibleLog) >= 1024 {
		for id, ts := range p.ineligibleLog {
			if now.Sub(ts) >= ineligibleLogInterval {
				delete(p.ineligibleLog, id)
			}
		}
	}
	p.ineligibleLog[ruleID] = now
	return true
}

// Close 并发安全地关闭已懒加载初始化的 Windows 源 IP 拨号器并清理 Wintun / 防火墙资源。
// 若初始化正在进行中，Close 会立即标记 closed 并返回，不会持锁阻塞；待初始化完成后会立刻关闭新建拨号器。
func (r *Reconciler) Close() error {
	p := &r.source
	p.mu.Lock()
	wasClosed := p.closed
	p.closed = true
	if !wasClosed {
		if p.closedCh == nil {
			p.closedCh = make(chan struct{})
		}
		close(p.closedCh)
	}
	dialer := p.dialer
	p.dialer = nil
	p.mu.Unlock()
	if dialer != nil {
		return dialer.Close()
	}
	return nil
}

func (r *Reconciler) dialPreservingSource(ctx context.Context, rule protocol.Rule, meta protocol.StreamMetadata, _ string) (net.Conn, error) {
	visitor, valid := netip.AddrFromSlice(meta.ClientAddr)
	visitor = visitor.Unmap()
	backend, err := netip.ParseAddr(rule.LocalIP)
	backend = backend.Unmap()
	if !valid || !visitor.Is4() || !visitor.IsGlobalUnicast() || err != nil || !windowssource.IsLocalTargetIPv4(backend, netip.Addr{}) {
		if r.Logger != nil {
			r.Logger.Debug("Windows 透明源 IP 保留仅支持 IPv4 公网访问者与本机 IPv4 后端，已回退普通转发",
				"rule", rule.Name, "visitor", visitor, "backend", rule.LocalIP)
		}
		return nil, nil
	}

	if !r.source.isElevated() {
		r.source.notElevatedOnce.Do(func() {
			if r.Logger != nil {
				r.Logger.Warn("Windows 透明源 IP 保留需要管理员权限，当前规则已回退普通转发（或使用 Proxy Protocol）",
					"rule", rule.Name)
			}
		})
		return nil, nil
	}

	d, err := r.source.getContext(ctx, r.StateDir, r.Logger)
	if err != nil {
		if errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		if errors.Is(err, windowssource.ErrNotElevated) || errors.Is(err, windowssource.ErrUnsupported) {
			r.source.degradedOnce.Do(func() {
				if r.Logger != nil {
					r.Logger.Warn("Windows 透明源 IP 保留不可用，当前规则已回退普通转发（或使用 Proxy Protocol）",
						"rule", rule.Name, "error", err)
				}
			})
			return nil, nil
		}
		if r.StrictSourceIP {
			return nil, fmt.Errorf("windows source IP setup: %w", err)
		}
		if r.Logger != nil {
			r.Logger.Warn("Windows 透明源 IP 保留初始化失败，已回退普通转发", "rule", rule.Name, "error", err)
		}
		return nil, nil
	}

	conn, err := d.DialTCP(ctx, netip.AddrPortFrom(visitor, meta.ClientPort), netip.AddrPortFrom(backend, rule.LocalPort))
	if err != nil {
		if errors.Is(err, windowssource.ErrTargetNotEligible) {
			if r.source.shouldLogIneligible(uint32(rule.ID)) && r.Logger != nil {
				r.Logger.Warn("目标后端不支持 Windows 透明源 IP 保留（需监听 0.0.0.0 / :: 或 Wintun 地址，不能仅绑定 127.0.0.1；也可改用 Proxy Protocol），已回退普通转发",
					"rule", rule.Name, "rule_id", rule.ID, "target", net.JoinHostPort(rule.LocalIP, fmt.Sprint(rule.LocalPort)), "error", err)
			}
			return nil, nil
		}
		if errors.Is(err, windowssource.ErrNotElevated) || errors.Is(err, windowssource.ErrUnsupported) {
			r.source.degradedOnce.Do(func() {
				if r.Logger != nil {
					r.Logger.Warn("Windows 透明源 IP 保留不可用，当前规则已回退普通转发（或使用 Proxy Protocol）",
						"rule", rule.Name, "error", err)
				}
			})
			return nil, nil
		}
		return nil, fmt.Errorf("dial local service with source %s: %w", visitor, err)
	}
	return conn, nil
}

func (r *Reconciler) dialSpoofedUDP(_ context.Context, rule protocol.Rule, _ protocol.StreamMetadata) (net.Conn, error) {
	r.source.udpNoticeOnce.Do(func() {
		if r.Logger != nil {
			r.Logger.Info("Windows 暂不支持透明 UDP 源 IP 保留，已回退普通转发（若开启 strict_source_ip 将拒绝连接）",
				"rule", rule.Name)
		}
	})
	return nil, nil
}
