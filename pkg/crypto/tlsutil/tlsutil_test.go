package tlsutil

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestGenerateAndFingerprint(t *testing.T) {
	certPEM, keyPEM, fp, err := GenerateSelfSignedCert([]string{"example.com", "1.2.3.4"})
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert failed: %v", err)
	}

	if len(certPEM) == 0 || len(keyPEM) == 0 {
		t.Fatal("empty PEM returned")
	}

	if !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("expected SHA256: prefix, got: %s", fp)
	}

	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("failed to decode certificate PEM block")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	calculatedFP := CertFingerprint(cert)
	if calculatedFP != fp {
		t.Fatalf("fingerprint mismatch: got %s, want %s", calculatedFP, fp)
	}

	norm1 := NormalizeFingerprint(fp)
	norm2 := NormalizeFingerprint(strings.ToLower(strings.TrimPrefix(fp, "SHA256:")))
	if norm1 != norm2 {
		t.Fatalf("normalize mismatch: %s vs %s", norm1, norm2)
	}
}

func TestLoadOrCreateCert(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "tlsutil-test-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	certPath := filepath.Join(tmpDir, "server.crt")
	keyPath := filepath.Join(tmpDir, "server.key")

	// 1. 首次创建
	cert1, fp1, err := LoadOrCreateCert(certPath, keyPath, []string{"127.0.0.1"})
	if err != nil {
		t.Fatalf("LoadOrCreateCert creation failed: %v", err)
	}
	if len(cert1.Certificate) == 0 || fp1 == "" {
		t.Fatal("invalid cert or empty fingerprint")
	}

	// 2. 第二次加载（必须与第一次一致）
	cert2, fp2, err := LoadOrCreateCert(certPath, keyPath, []string{"127.0.0.1"})
	if err != nil {
		t.Fatalf("LoadOrCreateCert reload failed: %v", err)
	}
	if fp1 != fp2 {
		t.Fatalf("fingerprint changed across reload: %s vs %s", fp1, fp2)
	}
	if len(cert2.Certificate) == 0 {
		t.Fatal("empty certificate after reload")
	}

	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(keyPath); err != nil {
			t.Fatalf("stat keyPath failed: %v", err)
		} else if fi.Mode().Perm() != 0o600 {
			t.Fatalf("key perm = %#o, want 0600", fi.Mode().Perm())
		}
		if di, err := os.Stat(tmpDir); err != nil {
			t.Fatalf("stat keyDir failed: %v", err)
		} else if di.Mode().Perm() != 0o700 {
			t.Fatalf("dir perm = %#o, want 0700", di.Mode().Perm())
		}
	}
}

func TestLoadOrCreateCertPreservesExistingSharedDir(t *testing.T) {
	base := t.TempDir()
	sharedDir := filepath.Join(base, "shared-certs")
	if err := os.MkdirAll(sharedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(sharedDir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	certPath := filepath.Join(sharedDir, "server.crt")
	keyPath := filepath.Join(sharedDir, "server.key")
	if _, _, err := LoadOrCreateCert(certPath, keyPath, []string{"127.0.0.1"}); err != nil {
		t.Fatalf("LoadOrCreateCert in existing shared dir failed: %v", err)
	}

	if runtime.GOOS != "windows" {
		di, err := os.Stat(sharedDir)
		if err != nil {
			t.Fatal(err)
		}
		if di.Mode().Perm() != 0o755 {
			t.Fatalf("existing sharedDir perm changed to %#o, want 0755", di.Mode().Perm())
		}
		ki, err := os.Stat(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		if ki.Mode().Perm() != 0o600 {
			t.Fatalf("key perm = %#o, want 0600", ki.Mode().Perm())
		}
	}

	// Brand-new private directory should be created and restricted.
	newDir := filepath.Join(base, "brand-new-certs")
	if _, _, err := LoadOrCreateCert(filepath.Join(newDir, "server.crt"), filepath.Join(newDir, "server.key"), []string{"127.0.0.1"}); err != nil {
		t.Fatalf("LoadOrCreateCert in new dir failed: %v", err)
	}
	if runtime.GOOS != "windows" {
		di, err := os.Stat(newDir)
		if err != nil {
			t.Fatal(err)
		}
		if di.Mode().Perm() != 0o700 {
			t.Fatalf("newDir perm = %#o, want 0700", di.Mode().Perm())
		}
	}
}

func TestClientTLSConfigVerify(t *testing.T) {
	_, _, fp, err := GenerateSelfSignedCert([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	cfgPin := NewClientTLSConfig(fp, nil)
	if cfgPin == nil || cfgPin.VerifyPeerCertificate == nil {
		t.Fatal("missing VerifyPeerCertificate in cfgPin")
	}
	cfgUnconfigured := NewClientTLSConfig("", nil)
	if cfgUnconfigured == nil || cfgUnconfigured.VerifyPeerCertificate == nil {
		t.Fatal("missing VerifyPeerCertificate in cfgUnconfigured")
	}
}
