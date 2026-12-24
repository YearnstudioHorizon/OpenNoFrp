package updater

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReleaseScriptsAreLFNormalized(t *testing.T) {
	if ReleaseScript == "" {
		t.Fatal("ReleaseScript is empty")
	}
	if strings.Contains(ReleaseScript, "\r\n") || strings.Contains(ReleaseScript, "\r") {
		t.Fatal("ReleaseScript contains CR characters; expected pure LF")
	}
	if ReleasePowerShellScript == "" {
		t.Fatal("ReleasePowerShellScript is empty")
	}
	if strings.Contains(ReleasePowerShellScript, "\r\n") {
		t.Fatal("ReleasePowerShellScript contains CRLF; expected LF")
	}
	for i := 0; i < len(ReleasePowerShellScript); i++ {
		if ReleasePowerShellScript[i] > 127 {
			t.Fatalf("ReleasePowerShellScript contains non-ASCII byte 0x%02x at offset %d (unsafe in PowerShell 5.1 without BOM)", ReleasePowerShellScript[i], i)
		}
	}
	if got := normalizeLF("a\r\nb\r\nc\n"); got != "a\nb\nc\n" {
		t.Fatalf("normalizeLF = %q, want %q", got, "a\nb\nc\n")
	}
}

func TestResolveGHBinaryFallback(t *testing.T) {
	dir := t.TempDir()
	pfDir := filepath.Join(dir, "ProgramFiles")
	ghPath := filepath.Join(pfDir, "GitHub CLI", "gh.exe")
	if err := os.MkdirAll(filepath.Dir(ghPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ghPath, []byte("stub"), 0o600); err != nil {
		t.Fatal(err)
	}

	lookPathFail := func(string) (string, error) { return "", errors.New("not found") }
	lookPathOK := func(string) (string, error) { return "/usr/bin/gh", nil }

	t.Run("prefers PATH when available", func(t *testing.T) {
		got := resolveGHBinaryForOS("windows", lookPathOK, func(string) string { return "" }, os.Stat)
		if got != "/usr/bin/gh" {
			t.Fatalf("got %q, want /usr/bin/gh", got)
		}
	})

	t.Run("falls back to ProgramFiles on windows", func(t *testing.T) {
		got := resolveGHBinaryForOS("windows", lookPathFail, func(k string) string {
			if k == "ProgramFiles" {
				return pfDir
			}
			return ""
		}, os.Stat)
		if got != ghPath {
			t.Fatalf("got %q, want %q", got, ghPath)
		}
	})

	t.Run("falls back to ProgramFiles(x86) on windows", func(t *testing.T) {
		got := resolveGHBinaryForOS("windows", lookPathFail, func(k string) string {
			if k == "ProgramFiles(x86)" {
				return pfDir
			}
			return ""
		}, os.Stat)
		if got != ghPath {
			t.Fatalf("got %q, want %q", got, ghPath)
		}
	})

	t.Run("returns bare gh when missing everywhere", func(t *testing.T) {
		got := resolveGHBinaryForOS("windows", lookPathFail, func(string) string { return "" }, os.Stat)
		if got != "gh" {
			t.Fatalf("got %q, want gh", got)
		}
		gotLinux := resolveGHBinaryForOS("linux", lookPathFail, func(k string) string { return pfDir }, os.Stat)
		if gotLinux != "gh" {
			t.Fatalf("got %q, want gh", gotLinux)
		}
	})
}

func TestSignedAssetMetadataAndContents(t *testing.T) {
	content := []byte("verified release binary")
	name := "opennofrp-client-linux-amd64"
	entry := fmt.Sprintf("%x %d %s\n", sha256.Sum256(content), len(content), name)
	digest, err := readAssetDigest(strings.NewReader(entry), name)
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), name)
	for _, c := range []struct {
		data []byte
		pass bool
	}{
		{content, true},
		{content[:len(content)-1], false},
		{append(append([]byte(nil), content...), 'x'), false},
		{[]byte(strings.Repeat("x", len(content))), false},
	} {
		if err := os.WriteFile(path, c.data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := digest.verify(path); (err == nil) != c.pass {
			t.Fatalf("verify release bytes: expected pass=%v, got %v", c.pass, err)
		}
	}
	for _, manifest := range []string{entry + entry, strings.ReplaceAll(entry, name, "other-platform")} {
		if _, err := readAssetDigest(strings.NewReader(manifest), name); err == nil {
			t.Fatal("ambiguous or missing platform entry accepted")
		}
	}
}
