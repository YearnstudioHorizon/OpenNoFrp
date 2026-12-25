//go:build windows

package config

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func hasProtectedDACL(t *testing.T, path string) bool {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%q) failed: %v", path, err)
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("sd.Control(%q) failed: %v", path, err)
	}
	return ctrl&windows.SE_DACL_PROTECTED != 0
}

func TestWritePrivateFilePreservesExistingParentDirACL(t *testing.T) {
	existingDir := t.TempDir()
	existingProtectedBefore := hasProtectedDACL(t, existingDir)

	existingFile := filepath.Join(existingDir, "client_credentials.toml")
	if err := SaveCredentials(existingFile, Credentials{ClientID: "c1", ClientSecret: "s1"}); err != nil {
		t.Fatalf("SaveCredentials(existingDir) failed: %v", err)
	}
	if got := hasProtectedDACL(t, existingDir); got != existingProtectedBefore {
		t.Fatalf("existing parent dir protected DACL changed from %v to %v", existingProtectedBefore, got)
	}
	if !hasProtectedDACL(t, existingFile) {
		t.Fatalf("private file %q must have protected DACL", existingFile)
	}

	newDir := filepath.Join(existingDir, "newly-created-private-dir")
	newFile := filepath.Join(newDir, "client_credentials.toml")
	if err := SaveCredentials(newFile, Credentials{ClientID: "c2", ClientSecret: "s2"}); err != nil {
		t.Fatalf("SaveCredentials(newDir) failed: %v", err)
	}
	if !hasProtectedDACL(t, newDir) {
		t.Fatalf("newly created parent dir %q must have protected DACL", newDir)
	}
	if !hasProtectedDACL(t, newFile) {
		t.Fatalf("private file %q must have protected DACL", newFile)
	}
}
