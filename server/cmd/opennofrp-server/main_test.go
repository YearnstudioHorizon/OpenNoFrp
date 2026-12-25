package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"opennofrp/server/internal/config"
	"opennofrp/server/internal/store"
)

func TestInitConfigNestedPathAndNoOverwrite(t *testing.T) {
	target := filepath.Join(t.TempDir(), "nested", "subdir", "server.toml")
	if err := initConfig(target); err != nil {
		t.Fatalf("initConfig(%q) failed: %v", target, err)
	}

	cfg, err := config.Load(target)
	if err != nil {
		t.Fatalf("config.Load on generated file failed: %v", err)
	}
	if cfg.Server.ControlPort != 17000 {
		t.Fatalf("unexpected ControlPort = %d", cfg.Server.ControlPort)
	}

	if err := initConfig(target); err == nil {
		t.Fatal("expected initConfig to refuse overwriting existing config file")
	}
}

func TestInitServerLoggerWiring(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "logs", "server.log")
	cfg := &config.Config{
		Log: config.LogConfig{
			Level: "debug",
			File:  logFile,
		},
	}

	logger, closer, err := initServerLogger(cfg)
	if err != nil {
		t.Fatalf("initServerLogger failed: %v", err)
	}
	logger.Debug("wired-debug-entry", "component", "server")
	if err := closer.Close(); err != nil {
		t.Fatalf("closer.Close failed: %v", err)
	}

	data, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read log file failed: %v", err)
	}
	if !strings.Contains(string(data), "wired-debug-entry") {
		t.Fatalf("expected log entry in file, got %q", string(data))
	}
	if err := os.Remove(logFile); err != nil {
		t.Fatalf("remove log file after close failed: %v", err)
	}
}

func TestEnsureAdminSeededWritesRestrictedPasswordFile(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "opennofrp.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{DBPath: dbPath},
	}
	discardLogger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := ensureAdminSeeded(context.Background(), st, cfg, discardLogger); err != nil {
		t.Fatalf("ensureAdminSeeded failed: %v", err)
	}

	pwFile := filepath.Join(dir, "opennofrp-initial-password.txt")
	data, err := os.ReadFile(pwFile)
	if err != nil {
		t.Fatalf("read initial password file failed: %v", err)
	}
	content := string(data)
	if !strings.Contains(content, "username=admin") || !strings.Contains(content, "password=") {
		t.Fatalf("unexpected password file content: %q", content)
	}
	// Verify no temporary secret files were left behind.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("unexpected leftover temp file: %s", e.Name())
		}
	}
}

func TestReserveHostSSHPorts(t *testing.T) {
	ctx := context.Background()
	discardLogger := slog.New(slog.NewTextHandler(io.Discard, nil))

	if runtime.GOOS == "windows" {
		// Case 1: missing %ProgramData%\ssh\sshd_config still reserves port 22 without error.
		emptyProgramData := t.TempDir()
		t.Setenv("ProgramData", emptyProgramData)

		st1, err := store.Open(filepath.Join(t.TempDir(), "s1.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer st1.Close()

		reserveHostSSHPorts(ctx, st1, discardLogger)
		ports, err := st1.ReservedPorts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := ports[22]; !ok {
			t.Fatalf("expected port 22 to be reserved by default, got %v", ports)
		}

		// Case 2: %ProgramData%\ssh\sshd_config defines a custom port (with CRLF and BOM).
		customProgramData := t.TempDir()
		t.Setenv("ProgramData", customProgramData)
		sshDir := filepath.Join(customProgramData, "ssh")
		if err := os.MkdirAll(sshDir, 0o755); err != nil {
			t.Fatal(err)
		}
		sshdCfg := filepath.Join(sshDir, "sshd_config")
		if err := os.WriteFile(sshdCfg, []byte("\ufeff# OpenSSH on Windows\r\nPort 2222\r\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		st2, err := store.Open(filepath.Join(t.TempDir(), "s2.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer st2.Close()

		reserveHostSSHPorts(ctx, st2, discardLogger)
		ports2, err := st2.ReservedPorts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := ports2[22]; !ok {
			t.Fatalf("expected default port 22 to be reserved, got %v", ports2)
		}
		if _, ok := ports2[2222]; !ok {
			t.Fatalf("expected custom sshd port 2222 to be reserved, got %v", ports2)
		}

		// Case 3: ProgramData empty -> falls back to ALLUSERSPROFILE, then SystemDrive.
		allUsersDir := t.TempDir()
		t.Setenv("ProgramData", "")
		t.Setenv("ALLUSERSPROFILE", allUsersDir)
		t.Setenv("SystemDrive", `E:`)
		if got, want := sshdConfigPath(), filepath.Join(allUsersDir, "ssh", "sshd_config"); got != want {
			t.Fatalf("ALLUSERSPROFILE fallback sshdConfigPath() = %q, want %q", got, want)
		}
		t.Setenv("ALLUSERSPROFILE", "")
		if got, want := sshdConfigPath(), `E:\ProgramData\ssh\sshd_config`; got != want {
			t.Fatalf("SystemDrive fallback sshdConfigPath() = %q, want %q", got, want)
		}
		return
	}

	st, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	reserveHostSSHPorts(ctx, st, discardLogger)
	ports, err := st.ReservedPorts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ports[22]; !ok {
		t.Fatalf("expected port 22 to be reserved, got %v", ports)
	}
}
