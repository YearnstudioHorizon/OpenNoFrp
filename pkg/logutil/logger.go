// Package logutil 提供跨平台结构化日志（slog）初始化与按大小轮转的文件写入器，
// 供 opennofrp-server 与 opennofrp-client 共同复用。
package logutil

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"opennofrp/pkg/winsec"
)

const (
	defaultMaxFileSize   int64 = 10 * 1024 * 1024 // 10 MiB
	defaultMaxBackups          = 3
	defaultRotateBackoff       = 30 * time.Second
)

type noopCloser struct{}

func (noopCloser) Close() error { return nil }

// tolerantMultiWriter 优先写入主输出（日志文件），再尽力写入辅助输出（如 stdout）。
// 当辅助输出因无控制台/闭合句柄等原因报错时，不会阻断或吞掉主输出的写入。
type tolerantMultiWriter struct {
	primary   io.Writer
	secondary io.Writer
}

func (m *tolerantMultiWriter) Write(p []byte) (int, error) {
	if m.primary == nil {
		if m.secondary == nil {
			return len(p), nil
		}
		return m.secondary.Write(p)
	}
	n, err := m.primary.Write(p)
	if m.secondary != nil {
		_, _ = m.secondary.Write(p)
	}
	return n, err
}

// ParseLevel 将字符串日志级别解析为 slog.Level，无法识别时回退为 Info。
func ParseLevel(level string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// NewLogger 创建结构化日志记录器。
// 当 filePath 非空时，自动创建父目录并以按大小轮转的方式写入日志文件（0600 + NTFS ACL）；
// alsoStdout 为 true 且 filePath 非空时同时输出到 stdout 与文件；
// filePath 为空时仅输出到 stdout。返回的 io.Closer 始终非 nil，可安全 defer Close()。
func NewLogger(level, filePath string, alsoStdout bool) (*slog.Logger, io.Closer, error) {
	return newLoggerWithLimits(level, filePath, alsoStdout, defaultMaxFileSize, defaultMaxBackups)
}

func newLoggerWithLimits(level, filePath string, alsoStdout bool, maxBytes int64, maxBackups int) (*slog.Logger, io.Closer, error) {
	filePath = strings.TrimSpace(filePath)
	var out io.Writer = os.Stdout
	var closer io.Closer = noopCloser{}

	if filePath != "" {
		rw, err := newRotatingFileWriter(filePath, maxBytes, maxBackups)
		if err != nil {
			return nil, nil, err
		}
		closer = rw
		if alsoStdout {
			out = &tolerantMultiWriter{primary: rw, secondary: os.Stdout}
		} else {
			out = rw
		}
	}

	handler := slog.NewTextHandler(out, &slog.HandlerOptions{
		Level: ParseLevel(level),
	})
	return slog.New(handler), closer, nil
}

// rotatingFileWriter 是一个线程安全的按大小轮转日志文件写入器。
type rotatingFileWriter struct {
	mu              sync.Mutex
	path            string
	maxBytes        int64
	maxBackups      int
	rotateBackoff   time.Duration
	now             func() time.Time
	renameFn        func(oldpath, newpath string) error
	removeFn        func(name string) error
	file            *os.File
	size            int64
	nextRotateRetry time.Time
	closed          bool
}

func newRotatingFileWriter(path string, maxBytes int64, maxBackups int) (*rotatingFileWriter, error) {
	if path == "" {
		return nil, fmt.Errorf("logutil: empty log file path")
	}
	if maxBytes <= 0 {
		maxBytes = defaultMaxFileSize
	}
	if maxBackups < 0 {
		maxBackups = 0
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("logutil: create log dir: %w", err)
	}
	w := &rotatingFileWriter{
		path:          path,
		maxBytes:      maxBytes,
		maxBackups:    maxBackups,
		rotateBackoff: defaultRotateBackoff,
		now:           time.Now,
		renameFn:      os.Rename,
		removeFn:      os.Remove,
	}
	if err := w.openLocked(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *rotatingFileWriter) nowTime() time.Time {
	if w.now != nil {
		return w.now()
	}
	return time.Now()
}

func (w *rotatingFileWriter) backoffDuration() time.Duration {
	if w.rotateBackoff > 0 {
		return w.rotateBackoff
	}
	return defaultRotateBackoff
}

func (w *rotatingFileWriter) rename(oldpath, newpath string) error {
	if w.renameFn != nil {
		return w.renameFn(oldpath, newpath)
	}
	return os.Rename(oldpath, newpath)
}

func (w *rotatingFileWriter) remove(name string) error {
	if w.removeFn != nil {
		return w.removeFn(name)
	}
	return os.Remove(name)
}

func (w *rotatingFileWriter) openLocked() error {
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("logutil: open log file %s: %w", w.path, err)
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return fmt.Errorf("logutil: stat log file %s: %w", w.path, err)
	}
	if err := winsec.RestrictFile(w.path); err != nil {
		f.Close()
		return fmt.Errorf("logutil: restrict log file %s: %w", w.path, err)
	}
	w.file = f
	w.size = info.Size()
	return nil
}

func (w *rotatingFileWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return 0, os.ErrClosed
	}
	if w.file == nil {
		if err := w.openLocked(); err != nil {
			return 0, err
		}
	}
	if w.maxBytes > 0 && w.size > 0 && w.size+int64(len(p)) > w.maxBytes {
		now := w.nowTime()
		if w.nextRotateRetry.IsZero() || !now.Before(w.nextRotateRetry) {
			if err := w.rotateLocked(); err != nil {
				return 0, err
			}
		}
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingFileWriter) rotateLocked() error {
	if err := w.tryRotateLocked(); err != nil {
		w.nextRotateRetry = w.nowTime().Add(w.backoffDuration())
		// 轮转失败（例如 Windows 上外部只读句柄或杀软占用）时，以追加模式重新打开原日志文件，
		// 防止 w.file 悬空造成日志黑洞；冷却期内直接追加，到期后再重试轮转。
		if w.file == nil {
			if reopenErr := w.openLocked(); reopenErr != nil {
				return errors.Join(err, reopenErr)
			}
		}
		return nil
	}
	w.nextRotateRetry = time.Time{}
	return nil
}

func (w *rotatingFileWriter) tryRotateLocked() error {
	if w.file != nil {
		if err := w.file.Close(); err != nil {
			w.file = nil
			return fmt.Errorf("logutil: close before rotate: %w", err)
		}
		w.file = nil
	}

	if w.maxBackups == 0 {
		if err := w.remove(w.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("logutil: remove log file: %w", err)
		}
		return w.openLocked()
	}

	// 先尝试将当前活跃日志移至暂存名，若当前日志正被外部读句柄或杀软占用，
	// 立即返回错误且不破坏已有 .1/.2/.3 备份链。
	staging := w.path + ".rotating"
	_ = w.remove(staging)
	if err := w.rename(w.path, staging); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return w.openLocked()
		}
		return fmt.Errorf("logutil: stage active log %s -> %s: %w", w.path, staging, err)
	}

	restoreStaging := func() {
		_ = w.rename(staging, w.path)
	}

	oldest := fmt.Sprintf("%s.%d", w.path, w.maxBackups)
	if err := w.remove(oldest); err != nil && !errors.Is(err, os.ErrNotExist) {
		restoreStaging()
		return fmt.Errorf("logutil: remove oldest backup %s: %w", oldest, err)
	}

	for i := w.maxBackups - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", w.path, i)
		dst := fmt.Sprintf("%s.%d", w.path, i+1)
		if _, err := os.Stat(src); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			restoreStaging()
			return fmt.Errorf("logutil: stat backup %s: %w", src, err)
		}
		_ = w.remove(dst)
		if err := w.rename(src, dst); err != nil {
			restoreStaging()
			return fmt.Errorf("logutil: shift backup %s -> %s: %w", src, dst, err)
		}
	}

	firstBackup := fmt.Sprintf("%s.1", w.path)
	_ = w.remove(firstBackup)
	if err := w.rename(staging, firstBackup); err != nil {
		restoreStaging()
		return fmt.Errorf("logutil: rotate %s -> %s: %w", staging, firstBackup, err)
	}

	return w.openLocked()
}

func (w *rotatingFileWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return nil
	}
	w.closed = true
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}
