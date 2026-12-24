package winsec

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestRestrictDirAndFileReadWrite(t *testing.T) {
	base := t.TempDir()
	privDir := filepath.Join(base, "private")
	if err := os.MkdirAll(privDir, 0o700); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}
	if err := RestrictDir(privDir); err != nil {
		t.Fatalf("RestrictDir failed: %v", err)
	}

	privFile := filepath.Join(privDir, "secret.key")
	if err := os.WriteFile(privFile, []byte("initial-secret"), 0o600); err != nil {
		t.Fatalf("write file failed: %v", err)
	}
	if err := RestrictFile(privFile); err != nil {
		t.Fatalf("RestrictFile failed: %v", err)
	}

	got, err := os.ReadFile(privFile)
	if err != nil {
		t.Fatalf("read restricted file failed: %v", err)
	}
	if string(got) != "initial-secret" {
		t.Fatalf("unexpected file content: %q", string(got))
	}

	if err := os.WriteFile(privFile, []byte("updated-secret"), 0o600); err != nil {
		t.Fatalf("overwrite restricted file failed: %v", err)
	}
	got, err = os.ReadFile(privFile)
	if err != nil {
		t.Fatalf("re-read restricted file failed: %v", err)
	}
	if string(got) != "updated-secret" {
		t.Fatalf("unexpected updated content: %q", string(got))
	}

	sibling := filepath.Join(privDir, "second.txt")
	if err := os.WriteFile(sibling, []byte("ok"), 0o600); err != nil {
		t.Fatalf("create file in restricted dir failed: %v", err)
	}

	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(privDir)
		if err != nil {
			t.Fatal(err)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Fatalf("dir perm = %#o, want 0700", perm)
		}
		fileInfo, err := os.Stat(privFile)
		if err != nil {
			t.Fatal(err)
		}
		if perm := fileInfo.Mode().Perm(); perm != 0o600 {
			t.Fatalf("file perm = %#o, want 0600", perm)
		}
	}
}

func TestRestrictInvalidPaths(t *testing.T) {
	if err := RestrictFile(""); err == nil {
		t.Fatal("expected error for empty file path")
	}
	if err := RestrictDir(""); err == nil {
		t.Fatal("expected error for empty dir path")
	}
	nonexistent := filepath.Join(t.TempDir(), "does-not-exist")
	if err := RestrictFile(nonexistent); err == nil {
		t.Fatal("expected error for nonexistent file")
	}
}
