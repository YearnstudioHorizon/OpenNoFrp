package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPlatformDefaultPaths(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Setenv("ProgramData", `D:\CustomProgramData`)
		if got, want := DefaultConfigPath(), `D:\CustomProgramData\OpenNoFrp\client\client.toml`; got != want {
			t.Fatalf("DefaultConfigPath() = %q, want %q", got, want)
		}
		if got, want := DefaultStateDir(), `D:\CustomProgramData\OpenNoFrp\client`; got != want {
			t.Fatalf("DefaultStateDir() = %q, want %q", got, want)
		}
		if got, want := DefaultLogFile(), `D:\CustomProgramData\OpenNoFrp\client\logs\client.log`; got != want {
			t.Fatalf("DefaultLogFile() = %q, want %q", got, want)
		}

		t.Setenv("ProgramData", "")
		t.Setenv("ALLUSERSPROFILE", `D:\AllUsersData`)
		t.Setenv("SystemDrive", "E:")
		if got, want := DefaultConfigPath(), `D:\AllUsersData\OpenNoFrp\client\client.toml`; got != want {
			t.Fatalf("ALLUSERSPROFILE DefaultConfigPath() = %q, want %q", got, want)
		}
		if got, want := DefaultStateDir(), `D:\AllUsersData\OpenNoFrp\client`; got != want {
			t.Fatalf("ALLUSERSPROFILE DefaultStateDir() = %q, want %q", got, want)
		}
		if got, want := DefaultLogFile(), `D:\AllUsersData\OpenNoFrp\client\logs\client.log`; got != want {
			t.Fatalf("ALLUSERSPROFILE DefaultLogFile() = %q, want %q", got, want)
		}

		t.Setenv("ALLUSERSPROFILE", "")
		t.Setenv("SystemDrive", "E:")
		if got, want := DefaultConfigPath(), `E:\ProgramData\OpenNoFrp\client\client.toml`; got != want {
			t.Fatalf("SystemDrive DefaultConfigPath() = %q, want %q", got, want)
		}
		if got, want := DefaultStateDir(), `E:\ProgramData\OpenNoFrp\client`; got != want {
			t.Fatalf("SystemDrive DefaultStateDir() = %q, want %q", got, want)
		}
		if got, want := DefaultLogFile(), `E:\ProgramData\OpenNoFrp\client\logs\client.log`; got != want {
			t.Fatalf("SystemDrive DefaultLogFile() = %q, want %q", got, want)
		}

		t.Setenv("SystemDrive", "")
		if got, want := DefaultConfigPath(), `C:\ProgramData\OpenNoFrp\client\client.toml`; got != want {
			t.Fatalf("fallback DefaultConfigPath() = %q, want %q", got, want)
		}
		if got, want := DefaultStateDir(), `C:\ProgramData\OpenNoFrp\client`; got != want {
			t.Fatalf("fallback DefaultStateDir() = %q, want %q", got, want)
		}
		if got, want := DefaultLogFile(), `C:\ProgramData\OpenNoFrp\client\logs\client.log`; got != want {
			t.Fatalf("fallback DefaultLogFile() = %q, want %q", got, want)
		}
		return
	}

	if got, want := DefaultConfigPath(), "/etc/opennofrp-client/client.toml"; got != want {
		t.Fatalf("DefaultConfigPath() = %q, want %q", got, want)
	}
	if got, want := DefaultStateDir(), "/var/lib/opennofrp-client"; got != want {
		t.Fatalf("DefaultStateDir() = %q, want %q", got, want)
	}
	if got, want := DefaultLogFile(), ""; got != want {
		t.Fatalf("DefaultLogFile() = %q, want %q", got, want)
	}
}

func TestSaveAndLoadCredentialsOverwrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "creds")
	credsPath := filepath.Join(dir, "client_credentials.toml")

	missing, err := LoadCredentials(credsPath)
	if err != nil || missing != nil {
		t.Fatalf("LoadCredentials(missing) = (%v, %v), want (nil, nil)", missing, err)
	}

	first := Credentials{
		ClientID:     "client-1",
		ClientSecret: "secret-1",
		Fingerprint:  "SHA256:AA:BB",
	}
	if err := SaveCredentials(credsPath, first); err != nil {
		t.Fatalf("SaveCredentials(first) failed: %v", err)
	}
	got, err := LoadCredentials(credsPath)
	if err != nil {
		t.Fatalf("LoadCredentials(first) failed: %v", err)
	}
	if *got != first {
		t.Fatalf("LoadCredentials(first) = %+v, want %+v", *got, first)
	}

	// Overwrite existing credentials atomically on all platforms including Windows.
	second := Credentials{
		ClientID:     "client-2",
		ClientSecret: "secret-2",
		Fingerprint:  "SHA256:CC:DD",
	}
	if err := SaveCredentials(credsPath, second); err != nil {
		t.Fatalf("SaveCredentials(second) failed: %v", err)
	}
	got, err = LoadCredentials(credsPath)
	if err != nil {
		t.Fatalf("LoadCredentials(second) failed: %v", err)
	}
	if *got != second {
		t.Fatalf("LoadCredentials(second) = %+v, want %+v", *got, second)
	}

	// Verify CredentialsPath resolution with and without env override.
	t.Setenv("OPENNOFRP_CREDENTIALS", "")
	cfgPath := filepath.Join(dir, "client.toml")
	if gotPath := CredentialsPath(cfgPath); gotPath != credsPath {
		t.Fatalf("CredentialsPath(%q) = %q, want %q", cfgPath, gotPath, credsPath)
	}
	override := filepath.Join(t.TempDir(), "custom-creds.toml")
	t.Setenv("OPENNOFRP_CREDENTIALS", override)
	if gotPath := CredentialsPath(cfgPath); gotPath != override {
		t.Fatalf("CredentialsPath with env = %q, want %q", gotPath, override)
	}
}

func TestSaveAndLoadServerPinOverwrite(t *testing.T) {
	pinPath := filepath.Join(t.TempDir(), "pin", "server-pin.toml")

	emptyPin, err := LoadServerPin(pinPath)
	if err != nil || emptyPin != (ServerPin{}) {
		t.Fatalf("LoadServerPin(missing) = (%+v, %v), want zero value", emptyPin, err)
	}

	pin1 := ServerPin{Address: "127.0.0.1:17000", Fingerprint: "SHA256:11:22"}
	if err := SaveServerPin(pinPath, pin1); err != nil {
		t.Fatalf("SaveServerPin(pin1) failed: %v", err)
	}
	got, err := LoadServerPin(pinPath)
	if err != nil {
		t.Fatalf("LoadServerPin(pin1) failed: %v", err)
	}
	if got != pin1 {
		t.Fatalf("LoadServerPin(pin1) = %+v, want %+v", got, pin1)
	}

	pin2 := ServerPin{Address: "10.0.0.1:17000", Fingerprint: "SHA256:33:44"}
	if err := SaveServerPin(pinPath, pin2); err != nil {
		t.Fatalf("SaveServerPin(pin2) failed: %v", err)
	}
	got, err = LoadServerPin(pinPath)
	if err != nil {
		t.Fatalf("LoadServerPin(pin2) failed: %v", err)
	}
	if got != pin2 {
		t.Fatalf("LoadServerPin(pin2) = %+v, want %+v", got, pin2)
	}
}

func TestExampleTOMLWriteAndLoad(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "client.toml")
	if err := WriteExampleConfig(cfgPath); err != nil {
		t.Fatalf("WriteExampleConfig failed: %v", err)
	}
	if err := WriteExampleConfig(cfgPath); err == nil {
		t.Fatal("WriteExampleConfig should refuse to overwrite an existing file")
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load(ExampleTOML()) failed: %v", err)
	}
	if cfg.Server.Addr != "YOUR_SERVER_IP" || cfg.Server.Port != 17000 {
		t.Fatalf("unexpected server config: %+v", cfg.Server)
	}
	if cfg.Server.HeartbeatIntervalSeconds != 10 || cfg.Server.ReconnectMinSeconds != 1 || cfg.Server.ReconnectMaxSeconds != 60 {
		t.Fatalf("unexpected server defaults: %+v", cfg.Server)
	}
	if cfg.Log.Level != "info" || cfg.Log.File != "" {
		t.Fatalf("unexpected log config: %+v", cfg.Log)
	}

	// Verify validation rejects empty server.addr.
	badPath := filepath.Join(t.TempDir(), "bad.toml")
	if err := os.WriteFile(badPath, []byte("[server]\nport = 17000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(badPath); err == nil {
		t.Fatal("Load should reject config without server.addr")
	}
}
