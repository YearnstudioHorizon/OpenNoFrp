//go:build windows

package winsec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsProtectedDACL(t *testing.T) {
	base := t.TempDir()
	privDir := filepath.Join(base, "secure-dir")
	if err := os.MkdirAll(privDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RestrictDir(privDir); err != nil {
		t.Fatalf("RestrictDir failed: %v", err)
	}
	assertProtectedDACL(t, privDir, true)

	privFile := filepath.Join(privDir, "private.key")
	if err := os.WriteFile(privFile, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RestrictFile(privFile); err != nil {
		t.Fatalf("RestrictFile failed: %v", err)
	}
	assertProtectedDACL(t, privFile, false)
}

func TestWindowsEnsurePrivateDirNewAndExistingACL(t *testing.T) {
	base := t.TempDir()

	// Pre-existing directory keeps its original security descriptor (no forced PROTECTED_DACL overwrite).
	existingDir := filepath.Join(base, "shared-existing")
	if err := os.MkdirAll(existingDir, 0o755); err != nil {
		t.Fatal(err)
	}
	beforeSD, err := windows.GetNamedSecurityInfo(existingDir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(before) failed: %v", err)
	}
	beforeCtrl, _, err := beforeSD.Control()
	if err != nil {
		t.Fatalf("beforeSD.Control failed: %v", err)
	}
	beforeSDDL := beforeSD.String()

	if err := EnsurePrivateDir(existingDir); err != nil {
		t.Fatalf("EnsurePrivateDir(existingDir) failed: %v", err)
	}
	afterSD, err := windows.GetNamedSecurityInfo(existingDir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(after) failed: %v", err)
	}
	afterCtrl, _, err := afterSD.Control()
	if err != nil {
		t.Fatalf("afterSD.Control failed: %v", err)
	}
	if (beforeCtrl & windows.SE_DACL_PROTECTED) != (afterCtrl & windows.SE_DACL_PROTECTED) {
		t.Fatalf("EnsurePrivateDir changed SE_DACL_PROTECTED on existing dir: before=%#x after=%#x", beforeCtrl, afterCtrl)
	}
	if afterSD.String() != beforeSDDL {
		t.Fatalf("EnsurePrivateDir modified existing dir SDDL:\nbefore: %s\nafter:  %s", beforeSDDL, afterSD.String())
	}

	// Newly created directory gets protected DACL with OICI.
	newDir := filepath.Join(base, "fresh-parent", "private-leaf")
	if err := EnsurePrivateDir(newDir); err != nil {
		t.Fatalf("EnsurePrivateDir(newDir) failed: %v", err)
	}
	assertProtectedDACL(t, newDir, true)
}

func assertProtectedDACL(t *testing.T, path string, isDir bool) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%s) failed: %v", path, err)
	}
	if sd == nil {
		t.Fatalf("GetNamedSecurityInfo(%s) returned nil security descriptor", path)
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("sd.Control(%s) failed: %v", path, err)
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("%s: expected SE_DACL_PROTECTED to be set, control=%#x, sddl=%s", path, ctrl, sd.String())
	}

	sddl := sd.String()
	if !strings.Contains(sddl, "D:P") {
		t.Fatalf("%s: expected protected DACL (D:P) in SDDL, got %s", path, sddl)
	}
	if !strings.Contains(sddl, ";;;SY)") {
		t.Fatalf("%s: expected LocalSystem (SY) ACE in SDDL, got %s", path, sddl)
	}
	if !strings.Contains(sddl, ";;;BA)") {
		t.Fatalf("%s: expected Administrators (BA) ACE in SDDL, got %s", path, sddl)
	}
	if isDir && !strings.Contains(sddl, "OICI") {
		t.Fatalf("%s: expected OICI inheritance flags on directory SDDL, got %s", path, sddl)
	}
	for _, forbidden := range []string{";;;WD)", ";;;BU)", ";;;AU)"} {
		if strings.Contains(sddl, forbidden) {
			t.Fatalf("%s: unexpected broad principal %s in SDDL: %s", path, forbidden, sddl)
		}
	}
}
