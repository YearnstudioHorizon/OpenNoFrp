//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"opennofrp/client/internal/config"
	"opennofrp/pkg/updater"
)

func TestInitConfigBackslashPath(t *testing.T) {
	base := t.TempDir()
	cfgPath := base + `\nested\subdir\client.toml`

	if err := initConfigFile(cfgPath); err != nil {
		t.Fatalf("initConfigFile(%q) failed: %v", cfgPath, err)
	}

	// Refuses to overwrite existing config.
	if err := initConfigFile(cfgPath); err == nil {
		t.Fatalf("initConfigFile(%q) should fail when file already exists", cfgPath)
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load(%q) failed: %v", cfgPath, err)
	}
	if cfg.Server.Addr != "YOUR_SERVER_IP" || cfg.Server.Port != 17000 {
		t.Fatalf("unexpected loaded example config: %+v", cfg.Server)
	}

	// Verify NTFS DACL was restricted by winsec.RestrictFile.
	sd, err := windows.GetNamedSecurityInfo(cfgPath, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%q) failed: %v", cfgPath, err)
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("sd.Control(%q) failed: %v", cfgPath, err)
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("expected protected DACL on %q, got control=%#x sddl=%s", cfgPath, ctrl, sd.String())
	}
}

func TestParseServiceCommand(t *testing.T) {
	t.Setenv("ProgramData", `D:\TestProgramData`)

	t.Run("install defaults", func(t *testing.T) {
		cmd, err := parseServiceCommand([]string{"install"})
		if err != nil {
			t.Fatalf("parseServiceCommand(install) failed: %v", err)
		}
		if cmd.Action != "install" || cmd.Name != updater.WindowsClientServiceName {
			t.Fatalf("unexpected command: %+v", cmd)
		}
		if want := `D:\TestProgramData\OpenNoFrp\client\client.toml`; cmd.ConfigPath != want {
			t.Fatalf("ConfigPath = %q, want %q", cmd.ConfigPath, want)
		}
		if want := `D:\TestProgramData\OpenNoFrp\client`; cmd.StateDir != want {
			t.Fatalf("StateDir = %q, want %q", cmd.StateDir, want)
		}
	})

	t.Run("install custom flags", func(t *testing.T) {
		cmd, err := parseServiceCommand([]string{
			"install",
			"-name", "CustomClientSvc",
			"-c", `D:\cfg\my.toml`,
			"-state-dir", `D:\state\client`,
		})
		if err != nil {
			t.Fatalf("parseServiceCommand(install custom) failed: %v", err)
		}
		if cmd.Name != "CustomClientSvc" || cmd.ConfigPath != `D:\cfg\my.toml` || cmd.StateDir != `D:\state\client` {
			t.Fatalf("unexpected custom install command: %+v", cmd)
		}
	})

	for _, action := range []string{"uninstall", "start", "stop", "status"} {
		t.Run(action, func(t *testing.T) {
			cmd, err := parseServiceCommand([]string{action, "-name", "MySvc"})
			if err != nil {
				t.Fatalf("parseServiceCommand(%s) failed: %v", action, err)
			}
			if cmd.Action != action || cmd.Name != "MySvc" {
				t.Fatalf("unexpected command: %+v", cmd)
			}
		})
	}

	invalidCases := [][]string{
		nil,
		{"unknown"},
		{"install", "extra-arg"},
		{"status", "-name", ""},
		{"start", "-bad-flag"},
		{"stop", "-c", `D:\cfg\client.toml`},
	}
	for _, args := range invalidCases {
		if cmd, err := parseServiceCommand(args); err == nil {
			t.Fatalf("parseServiceCommand(%v) unexpectedly succeeded: %+v", args, cmd)
		}
	}
}

func TestOpenLoggerServiceAndForegroundDefaults(t *testing.T) {
	programData := t.TempDir()
	t.Setenv("ProgramData", programData)
	defaultLogPath := filepath.Join(programData, "OpenNoFrp", "client", "logs", "client.log")

	t.Run("service mode defaults to ProgramData log file", func(t *testing.T) {
		cfg := &config.Config{Log: config.LogConfig{Level: "info", File: ""}}
		logger, closer, err := openLogger(cfg, true)
		if err != nil {
			t.Fatalf("openLogger(service) failed: %v", err)
		}
		logger.Info("service-default-log-entry", "k", "v")
		if err := closer.Close(); err != nil {
			t.Fatalf("closer.Close failed: %v", err)
		}

		data, err := os.ReadFile(defaultLogPath)
		if err != nil {
			t.Fatalf("expected service log file at %q: %v", defaultLogPath, err)
		}
		if !strings.Contains(string(data), "service-default-log-entry") {
			t.Fatalf("log file missing expected entry: %q", string(data))
		}
	})

	t.Run("foreground mode with empty log file does not write default file", func(t *testing.T) {
		fgProgramData := t.TempDir()
		t.Setenv("ProgramData", fgProgramData)
		fgDefaultLog := filepath.Join(fgProgramData, "OpenNoFrp", "client", "logs", "client.log")

		cfg := &config.Config{Log: config.LogConfig{Level: "warn", File: ""}}
		logger, closer, err := openLogger(cfg, false)
		if err != nil {
			t.Fatalf("openLogger(foreground) failed: %v", err)
		}
		if logger == nil || closer == nil {
			t.Fatalf("openLogger(foreground) returned nil logger or closer")
		}
		if err := closer.Close(); err != nil {
			t.Fatalf("closer.Close failed: %v", err)
		}
		if _, err := os.Stat(fgDefaultLog); !os.IsNotExist(err) {
			t.Fatalf("foreground mode should not create %q, stat err = %v", fgDefaultLog, err)
		}
	})

	t.Run("explicit log file honored in both modes", func(t *testing.T) {
		customPath := filepath.Join(t.TempDir(), "custom", "client.log")
		cfg := &config.Config{Log: config.LogConfig{Level: "debug", File: customPath}}
		logger, closer, err := openLogger(cfg, false)
		if err != nil {
			t.Fatalf("openLogger(explicit) failed: %v", err)
		}
		logger.Debug("explicit-log-entry")
		if err := closer.Close(); err != nil {
			t.Fatalf("closer.Close failed: %v", err)
		}
		data, err := os.ReadFile(customPath)
		if err != nil {
			t.Fatalf("expected explicit log file %q: %v", customPath, err)
		}
		if !strings.Contains(string(data), "explicit-log-entry") {
			t.Fatalf("explicit log missing expected entry: %q", string(data))
		}
	})
}

func TestParseClientOptionsAndServiceStateLabels(t *testing.T) {
	t.Setenv("ProgramData", `D:\OptsData`)
	opts, err := parseClientOptions(nil)
	if err != nil {
		t.Fatalf("parseClientOptions(nil) failed: %v", err)
	}
	if opts.configPath != `D:\OptsData\OpenNoFrp\client\client.toml` || opts.stateDir != `D:\OptsData\OpenNoFrp\client` {
		t.Fatalf("unexpected default options: %+v", opts)
	}

	opts, err = parseClientOptions([]string{"-c", `D:\a\client.toml`, "-state-dir", `D:\a\state`})
	if err != nil {
		t.Fatalf("parseClientOptions(custom) failed: %v", err)
	}
	if opts.configPath != `D:\a\client.toml` || opts.stateDir != `D:\a\state` {
		t.Fatalf("unexpected custom options: %+v", opts)
	}

	if got := formatServiceState(svc.Running); got != "running" {
		t.Fatalf("formatServiceState(Running) = %q, want running", got)
	}
	if got := formatServiceState(svc.Stopped); got != "stopped" {
		t.Fatalf("formatServiceState(Stopped) = %q, want stopped", got)
	}
}
