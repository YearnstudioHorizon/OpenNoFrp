package logutil

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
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
