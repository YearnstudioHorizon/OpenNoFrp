package logutil

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseLevel(t *testing.T) {
	cases := map[string]slog.Level{
		"debug":   slog.LevelDebug,
		"DEBUG":   slog.LevelDebug,
		" info ":  slog.LevelInfo,
		"warn":    slog.LevelWarn,
		"warning": slog.LevelWarn,
		"ERROR":   slog.LevelError,
		"":        slog.LevelInfo,
		"unknown": slog.LevelInfo,
	}
	for in, want := range cases {
		if got := ParseLevel(in); got != want {
			t.Errorf("ParseLevel(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestNewLoggerStdoutOnly(t *testing.T) {
	logger, closer, err := NewLogger("debug", "", true)
	if err != nil {
		t.Fatalf("NewLogger stdout failed: %v", err)
	}
	if logger == nil || closer == nil {
		t.Fatal("expected non-nil logger and closer")
	}
	if err := closer.Close(); err != nil {
		t.Fatalf("noop closer failed: %v", err)
	}
}

func TestNewLoggerFileWriteLevelAndClose(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "nested", "logs", "server.log")
	logger, closer, err := NewLogger("warn", logPath, false)
	if err != nil {
		t.Fatalf("NewLogger file failed: %v", err)
	}

	logger.Debug("debug-hidden")
	logger.Info("info-hidden")
	logger.Warn("warn-visible", "k", "v1")
	logger.Error("error-visible", "k", "v2")

	if err := closer.Close(); err != nil {
		t.Fatalf("closer.Close failed: %v", err)
	}
	// Idempotent close
	if err := closer.Close(); err != nil {
		t.Fatalf("second closer.Close failed: %v", err)
	}

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log file failed: %v", err)
	}
	text := string(data)
	if strings.Contains(text, "debug-hidden") || strings.Contains(text, "info-hidden") {
		t.Fatalf("lower-level messages should be filtered out: %s", text)
	}
	if !strings.Contains(text, "warn-visible") || !strings.Contains(text, "error-visible") {
		t.Fatalf("expected warn/error messages in log file: %s", text)
	}

	// Verify file handle was released (critical on Windows).
	if err := os.Remove(logPath); err != nil {
		t.Fatalf("failed to remove log file after Close (handle leaked?): %v", err)
	}
}

func TestRotatingFileWriterRotationAndConcurrency(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "rotate", "app.log")
	logger, closer, err := newLoggerWithLimits("info", logPath, false, 200, 3)
	if err != nil {
		t.Fatalf("newLoggerWithLimits failed: %v", err)
	}

	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 10 {
				logger.Info("concurrent log line", "worker", id, "seq", i, "payload", strings.Repeat("x", 32))
			}
		}(g)
	}
	wg.Wait()

	if err := closer.Close(); err != nil {
		t.Fatalf("close failed: %v", err)
	}

	// Verify backups .1, .2, .3 were created and .4 does not exist.
	for i := 1; i <= 3; i++ {
		backup := fmt.Sprintf("%s.%d", logPath, i)
		info, err := os.Stat(backup)
		if err != nil {
			t.Fatalf("expected backup %s to exist: %v", backup, err)
		}
		if info.Size() == 0 {
			t.Fatalf("expected backup %s to be non-empty", backup)
		}
	}
	if _, err := os.Stat(logPath + ".4"); !os.IsNotExist(err) {
		t.Fatalf("expected backup .4 not to exist, got err=%v", err)
	}

	// Verify active log file can be removed cleanly after Close.
	if err := os.Remove(logPath); err != nil {
		t.Fatalf("remove active log file after close failed: %v", err)
	}

	// Verify Write after Close returns error.
	rw := closer.(*rotatingFileWriter)
	if _, err := rw.Write([]byte("after-close\n")); err == nil {
		t.Fatal("expected error writing to closed rotatingFileWriter")
	}
}

type alwaysFailWriter struct {
	err   error
	calls int
}

func (f *alwaysFailWriter) Write(_ []byte) (int, error) {
	f.calls++
	return 0, f.err
}

func TestTolerantMultiWriterIgnoresSecondaryErrors(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "service", "app.log")
	rw, err := newRotatingFileWriter(logPath, 4096, 2)
	if err != nil {
		t.Fatalf("newRotatingFileWriter failed: %v", err)
	}
	defer rw.Close()

	badStdout := &alwaysFailWriter{err: errors.New("invalid stdout handle")}
	mw := &tolerantMultiWriter{primary: rw, secondary: badStdout}
	logger := slog.New(slog.NewTextHandler(mw, &slog.HandlerOptions{Level: slog.LevelInfo}))

	logger.Info("first-service-log", "seq", 1)
	logger.Warn("second-service-log", "seq", 2)
	logger.Error("third-service-log", "seq", 3)

	if err := rw.Close(); err != nil {
		t.Fatalf("close failed: %v", err)
	}
	if badStdout.calls < 3 {
		t.Fatalf("expected secondary writer to be attempted for each log, got %d calls", badStdout.calls)
	}

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log file failed: %v", err)
	}
	text := string(data)
	for _, want := range []string{"first-service-log", "second-service-log", "third-service-log"} {
		if !strings.Contains(text, want) {
			t.Fatalf("log file missing %q despite tolerantMultiWriter; content=%s", want, text)
		}
	}
}

func TestRotatingFileWriterLockedRotationNoLogLossAndRecovery(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "locked", "app.log")
	rw, err := newRotatingFileWriter(logPath, 64, 2)
	if err != nil {
		t.Fatalf("newRotatingFileWriter failed: %v", err)
	}
	defer rw.Close()

	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	rw.now = func() time.Time { return now }
	rw.rotateBackoff = 30 * time.Second

	// Write initial entry below maxBytes.
	line1 := "entry-1-initial-payload-0123456789\n"
	if _, err := rw.Write([]byte(line1)); err != nil {
		t.Fatalf("write line1 failed: %v", err)
	}

	// Lock the log file against rename: on Windows use a real open read handle
	// (os.Open does not grant FILE_SHARE_DELETE, triggering genuine ERROR_SHARING_VIOLATION);
	// on non-Windows simulate the sharing violation via renameFn.
	var readerHandle *os.File
	locked := true
	if runtime.GOOS == "windows" {
		readerHandle, err = os.Open(logPath)
		if err != nil {
			t.Fatalf("open read handle to lock log file: %v", err)
		}
		defer func() {
			if readerHandle != nil {
				_ = readerHandle.Close()
			}
		}()
	} else {
		rw.renameFn = func(oldpath, newpath string) error {
			if locked {
				return errors.New("simulated sharing violation")
			}
			return os.Rename(oldpath, newpath)
		}
	}

	// Exceed maxBytes while locked: rotation fails, writer must reopen and append without dropping logs.
	line2 := "entry-2-during-lock-exceeds-limit-01234567890123456789\n"
	if _, err := rw.Write([]byte(line2)); err != nil {
		t.Fatalf("write line2 during locked rotation failed: %v", err)
	}
	if rw.nextRotateRetry.IsZero() {
		t.Fatal("expected nextRotateRetry backoff to be scheduled after failed rotation")
	}
	if _, err := os.Stat(logPath + ".1"); !os.IsNotExist(err) {
		t.Fatalf("expected backup .1 not to exist while locked, got err=%v", err)
	}

	// Subsequent write during cooldown must append directly without losing logs.
	now = now.Add(10 * time.Second)
	line3 := "entry-3-during-cooldown-0123456789\n"
	if _, err := rw.Write([]byte(line3)); err != nil {
		t.Fatalf("write line3 during cooldown failed: %v", err)
	}

	// Verify all three entries are persisted in the active log file.
	activeBeforeUnlock, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read active log before unlock failed: %v", err)
	}
	for _, want := range []string{line1, line2, line3} {
		if !strings.Contains(string(activeBeforeUnlock), want) {
			t.Fatalf("missing %q in active log while locked; got:\n%s", want, string(activeBeforeUnlock))
		}
	}

	// Release lock, advance clock past cooldown, and verify rotation recovers cleanly.
	locked = false
	if readerHandle != nil {
		if err := readerHandle.Close(); err != nil {
			t.Fatalf("close reader handle failed: %v", err)
		}
		readerHandle = nil
	}
	now = now.Add(25 * time.Second) // total +35s > 30s backoff

	line4 := "entry-4-after-unlock-triggers-rotation\n"
	if _, err := rw.Write([]byte(line4)); err != nil {
		t.Fatalf("write line4 after unlock failed: %v", err)
	}
	if !rw.nextRotateRetry.IsZero() {
		t.Fatalf("expected nextRotateRetry to clear after successful rotation, got %v", rw.nextRotateRetry)
	}
	if err := rw.Close(); err != nil {
		t.Fatalf("close failed: %v", err)
	}

	backup1, err := os.ReadFile(logPath + ".1")
	if err != nil {
		t.Fatalf("expected rotated backup %s.1 after recovery: %v", logPath, err)
	}
	for _, want := range []string{line1, line2, line3} {
		if !strings.Contains(string(backup1), want) {
			t.Fatalf("rotated backup .1 missing %q; got:\n%s", want, string(backup1))
		}
	}
	activeAfterRecovery, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read active log after recovery failed: %v", err)
	}
	if string(activeAfterRecovery) != line4 {
		t.Fatalf("active log after recovery = %q, want %q", string(activeAfterRecovery), line4)
	}
}
