package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestTCPResourceDefaultsAndValidation(t *testing.T) {
	var cfg Config
	applyDefaults(&cfg)
	if cfg.Server.MaxTCPConnections != 512 || cfg.Server.TCPIdleTimeoutSeconds != 300 {
		t.Fatalf("unexpected defaults: %+v", cfg.Server)
	}
	if err := validate(&cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Server.MaxTCPConnections = -1
	if validate(&cfg) == nil {
		t.Fatal("negative TCP connection limit accepted")
	}
	cfg.Server.MaxTCPConnections = 512
	cfg.Server.TCPIdleTimeoutSeconds = -1
	if validate(&cfg) == nil {
		t.Fatal("negative TCP idle timeout accepted")
	}
}

func TestPlainHTTPPanelConfiguration(t *testing.T) {
	var cfg Config
	cfg.Server.PanelAddr = "0.0.0.0"
	cfg.Server.PublicBaseURL = "http://panel.example.test:8080"
	applyDefaults(&cfg)
	if err := validate(&cfg); err != nil {
		t.Fatalf("explicit HTTP panel should be allowed: %v", err)
	}

	cfg.Server.PanelTLSCert = "panel.crt"
	if err := validate(&cfg); err == nil {
		t.Fatal("incomplete TLS configuration accepted")
	}
}

func TestExampleTOMLValidAndLoadable(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "server.toml")
	if err := os.WriteFile(cfgPath, []byte(ExampleTOML()), 0o600); err != nil {
		t.Fatalf("write example config failed: %v", err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load(ExampleTOML()) failed: %v", err)
	}
	if cfg.Server.DBPath != DefaultDBPath() {
		t.Fatalf("DBPath = %q, want %q", cfg.Server.DBPath, DefaultDBPath())
	}
	if cfg.Server.ClientBinDir != DefaultClientBinDir() {
		t.Fatalf("ClientBinDir = %q, want %q", cfg.Server.ClientBinDir, DefaultClientBinDir())
	}
	if cfg.Server.TLSCertPath != DefaultTLSCertPath() {
		t.Fatalf("TLSCertPath = %q, want %q", cfg.Server.TLSCertPath, DefaultTLSCertPath())
	}
	if cfg.Server.TLSKeyPath != DefaultTLSKeyPath() {
		t.Fatalf("TLSKeyPath = %q, want %q", cfg.Server.TLSKeyPath, DefaultTLSKeyPath())
	}
	if cfg.Server.ACMECacheDir != DefaultACMECacheDir() {
		t.Fatalf("ACMECacheDir = %q, want %q", cfg.Server.ACMECacheDir, DefaultACMECacheDir())
	}
	if cfg.Log.Level != "info" {
		t.Fatalf("Log.Level = %q, want info", cfg.Log.Level)
	}
}

func TestPlatformDefaultPaths(t *testing.T) {
	if runtime.GOOS == "windows" {
		// 1. Primary env vars: ProgramData and ProgramW6432.
		t.Setenv("ProgramData", `D:\CustomProgramData`)
		t.Setenv("ALLUSERSPROFILE", `D:\FallbackAllUsers`)
		t.Setenv("ProgramW6432", `D:\CustomProgramW6432`)
		t.Setenv("ProgramFiles", `D:\CustomProgramFiles`)
		t.Setenv("SystemDrive", `E:`)
		if got, want := DefaultConfigPath(), `D:\CustomProgramData\OpenNoFrp\server\server.toml`; got != want {
			t.Fatalf("DefaultConfigPath() = %q, want %q", got, want)
		}
		if got, want := DefaultDataDir(), `D:\CustomProgramData\OpenNoFrp\server`; got != want {
			t.Fatalf("DefaultDataDir() = %q, want %q", got, want)
		}
		if got, want := DefaultClientBinDir(), `D:\CustomProgramW6432\OpenNoFrp\server\client-bins`; got != want {
			t.Fatalf("DefaultClientBinDir() = %q, want %q", got, want)
		}
		if got, want := DefaultDBPath(), `D:\CustomProgramData\OpenNoFrp\server\opennofrp.db`; got != want {
			t.Fatalf("DefaultDBPath() = %q, want %q", got, want)
		}

		// 2. Second tier fallback: ALLUSERSPROFILE and ProgramFiles.
		t.Setenv("ProgramData", "")
		t.Setenv("ProgramW6432", "")
		if got, want := DefaultConfigPath(), `D:\FallbackAllUsers\OpenNoFrp\server\server.toml`; got != want {
			t.Fatalf("ALLUSERSPROFILE fallback DefaultConfigPath() = %q, want %q", got, want)
		}
		if got, want := DefaultClientBinDir(), `D:\CustomProgramFiles\OpenNoFrp\server\client-bins`; got != want {
			t.Fatalf("ProgramFiles fallback DefaultClientBinDir() = %q, want %q", got, want)
		}

		// 3. Third tier fallback: SystemDrive.
		t.Setenv("ALLUSERSPROFILE", "")
		t.Setenv("ProgramFiles", "")
		if got, want := DefaultConfigPath(), `E:\ProgramData\OpenNoFrp\server\server.toml`; got != want {
			t.Fatalf("SystemDrive fallback DefaultConfigPath() = %q, want %q", got, want)
		}
		if got, want := DefaultClientBinDir(), `E:\Program Files\OpenNoFrp\server\client-bins`; got != want {
			t.Fatalf("SystemDrive fallback DefaultClientBinDir() = %q, want %q", got, want)
		}

		// 4. Final hardcoded C:\ fallback when all env vars are unset.
		t.Setenv("SystemDrive", "")
		if got, want := DefaultConfigPath(), `C:\ProgramData\OpenNoFrp\server\server.toml`; got != want {
			t.Fatalf("default C: fallback DefaultConfigPath() = %q, want %q", got, want)
		}
		if got, want := DefaultClientBinDir(), `C:\Program Files\OpenNoFrp\server\client-bins`; got != want {
			t.Fatalf("default C: fallback DefaultClientBinDir() = %q, want %q", got, want)
		}
		return
	}

	if got, want := DefaultConfigPath(), "/etc/opennofrp-server/server.toml"; got != want {
		t.Fatalf("DefaultConfigPath() = %q, want %q", got, want)
	}
	if got, want := DefaultDataDir(), "/var/lib/opennofrp-server"; got != want {
		t.Fatalf("DefaultDataDir() = %q, want %q", got, want)
	}
	if got, want := DefaultClientBinDir(), "/opt/opennofrp-server/client-bins"; got != want {
		t.Fatalf("DefaultClientBinDir() = %q, want %q", got, want)
	}
}
