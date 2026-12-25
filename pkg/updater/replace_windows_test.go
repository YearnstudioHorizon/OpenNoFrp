//go:build windows

package updater

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// TestHelperHoldRunningExe is spawned as a real Windows subprocess by
// TestInstallExecutableWhileRunningPE to exercise kernel PE image locking.
func TestHelperHoldRunningExe(t *testing.T) {
	if os.Getenv("OPENNOFRP_TEST_HOLD_EXE") != "1" {
		return
	}
	// Signal readiness via stdout and stay alive until killed by parent test.
	_, _ = os.Stdout.WriteString("READY\n")
	time.Sleep(30 * time.Second)
}

func lockExecutableReadHandle(t *testing.T, path string) func() {
	t.Helper()
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	// Mirrors Windows PE image sharing: readable and renameable, but blocks writes.
	h, err := windows.CreateFile(
		p,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		t.Fatalf("CreateFile lock failed: %v", err)
	}
	return func() {
		_ = windows.CloseHandle(h)
	}
}

func TestInstallExecutableWithLockedReadHandleAndRestore(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "opennofrp-client.exe")
	tmpPath := filepath.Join(dir, "opennofrp-update-new.exe")

	oldBytes := []byte("MZ-old-executable-v1")
	newBytes := []byte("MZ-new-executable-v2")
	if err := os.WriteFile(execPath, oldBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmpPath, newBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	unlock := lockExecutableReadHandle(t, execPath)
	defer unlock()

	// Confirm the file cannot be overwritten in place while the read lock is held.
	if err := os.WriteFile(execPath, newBytes, 0o755); err == nil {
		t.Fatal("expected in-place WriteFile on locked executable to fail")
	}

	if err := installExecutable(tmpPath, execPath); err != nil {
		t.Fatalf("installExecutable failed while target handle was locked: %v", err)
	}

	gotExec, err := os.ReadFile(execPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotExec, newBytes) {
		t.Fatalf("execPath content = %q, want %q", gotExec, newBytes)
	}

	gotBak, err := os.ReadFile(execPath + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBak, oldBytes) {
		t.Fatalf("backup content = %q, want %q", gotBak, oldBytes)
	}

	// Release old handle and verify RestorePrevious restores oldBytes accurately.
	unlock()
	if err := RestorePrevious(execPath); err != nil {
		t.Fatalf("RestorePrevious failed: %v", err)
	}

	restored, err := os.ReadFile(execPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restored, oldBytes) {
		t.Fatalf("restored content = %q, want %q", restored, oldBytes)
	}
}

func TestInstallExecutableWhileRunningPEAndCleanupStaleBackup(t *testing.T) {
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	execPath := filepath.Join(dir, "opennofrp-client.exe")
	copyFileForTest(t, selfExe, execPath)

	// Start the copied test binary so Windows maps execPath as a real running PE image.
	cmd := exec.Command(execPath, "-test.run=^TestHelperHoldRunningExe$")
	cmd.Env = append(os.Environ(), "OPENNOFRP_TEST_HOLD_EXE=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper executable: %v", err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()

	buf := make([]byte, 6)
	if _, err := io.ReadFull(stdout, buf); err != nil || string(buf) != "READY\n" {
		t.Fatalf("helper process did not become ready: err=%v buf=%q", err, string(buf))
	}

	// Verify Windows genuinely blocks os.Remove on the actively executing PE image.
	if err := os.Remove(execPath); err == nil {
		t.Fatal("expected os.Remove on running PE image to fail on Windows")
	}

	// First replacement while PE image is running.
	v2Bytes := []byte("MZ-v2-replacement-payload")
	tmpV2 := filepath.Join(dir, "update-v2.exe")
	if err := os.WriteFile(tmpV2, v2Bytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := installExecutable(tmpV2, execPath); err != nil {
		t.Fatalf("first installExecutable on running PE failed: %v", err)
	}

	gotV2, err := os.ReadFile(execPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotV2, v2Bytes) {
		t.Fatalf("execPath after 1st update = %q, want %q", gotV2, v2Bytes)
	}

	// Second replacement while the first child process is STILL holding .bak mapped!
	// removeOrRotateFile must rotate the locked .bak to .old.<timestamp>.
	v3Bytes := []byte("MZ-v3-replacement-payload")
	tmpV3 := filepath.Join(dir, "update-v3.exe")
	if err := os.WriteFile(tmpV3, v3Bytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := installExecutable(tmpV3, execPath); err != nil {
		t.Fatalf("second installExecutable with locked .bak failed: %v", err)
	}

	gotV3, err := os.ReadFile(execPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotV3, v3Bytes) {
		t.Fatalf("execPath after 2nd update = %q, want %q", gotV3, v3Bytes)
	}
	gotBak, err := os.ReadFile(execPath + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBak, v2Bytes) {
		t.Fatalf(".bak after 2nd update = %q, want %q", gotBak, v2Bytes)
	}

	// Confirm a .old.<ts> rotated file exists.
	if countOldFiles(t, dir, filepath.Base(execPath)+".old.") == 0 {
		t.Fatal("expected rotated .old.<timestamp> file when previous .bak was locked")
	}

	// Stop the helper process so the rotated .old.<ts> handle is released, then clean up.
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	cmd.Process = nil

	CleanupStaleBackup(execPath)
	if n := countOldFiles(t, dir, filepath.Base(execPath)+".old."); n != 0 {
		t.Fatalf("CleanupStaleBackup left %d .old.* files behind", n)
	}
	if _, err := os.Stat(execPath + ".bak"); err != nil {
		t.Fatalf("CleanupStaleBackup should preserve latest .bak file: %v", err)
	}

	// RestorePrevious restores v2Bytes from .bak cleanly.
	if err := RestorePrevious(execPath); err != nil {
		t.Fatalf("RestorePrevious failed: %v", err)
	}
	gotRestored, err := os.ReadFile(execPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotRestored, v2Bytes) {
		t.Fatalf("restored content = %q, want %q", gotRestored, v2Bytes)
	}
}

func TestInstallExecutableRollsBackIfMoveIntoPlaceFails(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "opennofrp-server.exe")
	origBytes := []byte("MZ-original-server")
	if err := os.WriteFile(execPath, origBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	missingTmp := filepath.Join(dir, "does-not-exist.exe")
	if err := installExecutable(missingTmp, execPath); err == nil {
		t.Fatal("expected installExecutable to fail when tmpPath is missing")
	}

	got, err := os.ReadFile(execPath)
	if err != nil {
		t.Fatalf("execPath should have been rolled back: %v", err)
	}
	if !bytes.Equal(got, origBytes) {
		t.Fatalf("rolled back execPath = %q, want %q", got, origBytes)
	}
}

func TestRenameWithRetryRecoversFromTransientSharingViolation(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "opennofrp-client.exe")
	tmpPath := filepath.Join(dir, "opennofrp-update-new.exe")
	if err := os.WriteFile(execPath, []byte("MZ-v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmpPath, []byte("MZ-v2"), 0o755); err != nil {
		t.Fatal(err)
	}

	oldDelay := windowsRenameRetryDelay
	oldFn := windowsRenameFn
	windowsRenameRetryDelay = 5 * time.Millisecond
	t.Cleanup(func() {
		windowsRenameRetryDelay = oldDelay
		windowsRenameFn = oldFn
	})

	transientFailures := 0
	windowsRenameFn = func(oldpath, newpath string) error {
		if oldpath == tmpPath && transientFailures < 2 {
			transientFailures++
			return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: windows.ERROR_SHARING_VIOLATION}
		}
		return os.Rename(oldpath, newpath)
	}

	if err := installExecutable(tmpPath, execPath); err != nil {
		t.Fatalf("installExecutable failed despite transient lock recovery: %v", err)
	}
	if transientFailures != 2 {
		t.Fatalf("expected 2 transient rename failures before success, got %d", transientFailures)
	}
	got, err := os.ReadFile(execPath)
	if err != nil || string(got) != "MZ-v2" {
		t.Fatalf("execPath = %q err=%v, want MZ-v2", got, err)
	}

	// Also verify RestorePrevious recovers from transient ACCESS_DENIED (Defender scan).
	restoreFailures := 0
	windowsRenameFn = func(oldpath, newpath string) error {
		if oldpath == execPath+".bak" && restoreFailures < 2 {
			restoreFailures++
			return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: windows.ERROR_ACCESS_DENIED}
		}
		return os.Rename(oldpath, newpath)
	}
	if err := RestorePrevious(execPath); err != nil {
		t.Fatalf("RestorePrevious failed despite transient lock recovery: %v", err)
	}
	if restoreFailures != 2 {
		t.Fatalf("expected 2 transient restore failures before success, got %d", restoreFailures)
	}
	got, err = os.ReadFile(execPath)
	if err != nil || string(got) != "MZ-v1" {
		t.Fatalf("restored execPath = %q err=%v, want MZ-v1", got, err)
	}
}

func copyFileForTest(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

func countOldFiles(t *testing.T, dir, prefix string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	lowerPrefix := strings.ToLower(prefix)
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(strings.ToLower(e.Name()), lowerPrefix) {
			count++
		}
	}
	return count
}
