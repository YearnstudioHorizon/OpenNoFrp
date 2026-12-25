//go:build windows && (amd64 || arm64 || 386)

package wintunutil

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/windows"
)

func unloadDriverForTest(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		loadMu.Lock()
		defer loadMu.Unlock()
		if loadedHandle != 0 {
			_ = windows.FreeLibrary(loadedHandle)
			loadedHandle = 0
			loadedPath = ""
		}
	})
}

func TestEnsureLoadedExtractVerifyAndReuse(t *testing.T) {
	stateDir := t.TempDir()
	unloadDriverForTest(t)

	dllPath, err := EnsureLoaded(stateDir)
	if err != nil {
		t.Fatalf("EnsureLoaded failed: %v", err)
	}

	wantSubdir := fmt.Sprintf("wintun-%s-%s-%s", WintunVersion, runtime.GOARCH, embeddedHash8())
	wantPath := filepath.Join(stateDir, "drivers", wantSubdir, "wintun.dll")
	if dllPath != wantPath {
		t.Fatalf("EnsureLoaded path = %q, want %q", dllPath, wantPath)
	}

	gotBytes, err := os.ReadFile(dllPath)
	if err != nil {
		t.Fatalf("read extracted dll: %v", err)
	}
	if !bytes.Equal(gotBytes, wintunDLL) {
		t.Fatal("extracted dll bytes differ from embedded wintunDLL")
	}

	// Verify golang.zx2c4.com/wintun's LoadLibraryEx("wintun.dll", ...) resolves
	// the already-loaded module by base filename without needing wintun.dll in
	// the executable directory or System32.
	const (
		loadSearchAppDir   = 0x00000200
		loadSearchSystem32 = 0x00000800
	)
	h2, err := windows.LoadLibraryEx("wintun.dll", 0, loadSearchAppDir|loadSearchSystem32)
	if err != nil {
		t.Fatalf("LoadLibraryEx(wintun.dll) failed to resolve preloaded module: %v", err)
	}
	defer windows.FreeLibrary(h2)
	if h2 != loadedHandle {
		t.Fatalf("LoadLibraryEx(wintun.dll) handle = %v, want preloaded %v", h2, loadedHandle)
	}

	// Calling EnsureLoaded again must reuse the existing verified file cleanly.
	infoBefore, err := os.Stat(dllPath)
	if err != nil {
		t.Fatalf("stat before reuse: %v", err)
	}
	dllPath2, err := EnsureLoaded(stateDir)
	if err != nil {
		t.Fatalf("second EnsureLoaded failed: %v", err)
	}
	if dllPath2 != dllPath {
		t.Fatalf("second EnsureLoaded path = %q, want %q", dllPath2, dllPath)
	}
	infoAfter, err := os.Stat(dllPath)
	if err != nil {
		t.Fatalf("stat after reuse: %v", err)
	}
	if !infoAfter.ModTime().Equal(infoBefore.ModTime()) {
		t.Fatalf("expected existing dll to be reused without rewriting")
	}
}

func TestEnsureLoadedRejectsTamperedDLL(t *testing.T) {
	stateDir := t.TempDir()
	unloadDriverForTest(t)

	dllPath, err := DriverPath(stateDir)
	if err != nil {
		t.Fatalf("DriverPath failed: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(dllPath), 0o755); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}
	tampered := append([]byte(nil), wintunDLL...)
	tampered[len(tampered)-1] ^= 0xff
	if err := os.WriteFile(dllPath, tampered, 0o644); err != nil {
		t.Fatalf("write tampered dll: %v", err)
	}

	gotPath, err := EnsureLoaded(stateDir)
	if !errors.Is(err, ErrDriverMismatch) {
		t.Fatalf("EnsureLoaded error = %v, want ErrDriverMismatch", err)
	}
	if gotPath != "" {
		t.Fatalf("EnsureLoaded returned path %q on mismatch, want empty", gotPath)
	}
	if loadedHandle != 0 {
		t.Fatalf("driver must not be loaded when bytes mismatch")
	}

	// Tampered file must not be overwritten.
	afterBytes, err := os.ReadFile(dllPath)
	if err != nil {
		t.Fatalf("read tampered dll after refusal: %v", err)
	}
	if !bytes.Equal(afterBytes, tampered) {
		t.Fatal("refused dll was unexpectedly modified")
	}
}

func TestEnsureLoadedConcurrent(t *testing.T) {
	stateDir := t.TempDir()
	unloadDriverForTest(t)

	const workers = 8
	var wg sync.WaitGroup
	paths := make([]string, workers)
	errs := make([]error, workers)
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			paths[idx], errs[idx] = EnsureLoaded(stateDir)
		}(i)
	}
	wg.Wait()

	for i := range workers {
		if errs[i] != nil {
			t.Fatalf("worker %d failed: %v", i, errs[i])
		}
		if paths[i] != paths[0] {
			t.Fatalf("worker %d path = %q, want %q", i, paths[i], paths[0])
		}
	}
}

func TestDriverPathLegacyFallback(t *testing.T) {
	p, err := DriverPath("")
	if err != nil {
		t.Fatalf("DriverPath(\"\") failed: %v", err)
	}
	if filepath.Base(p) != "wintun.dll" {
		t.Fatalf("legacy DriverPath base = %q, want wintun.dll", filepath.Base(p))
	}
	if strings.Contains(p, "drivers") {
		t.Fatalf("legacy DriverPath should point next to executable, got %q", p)
	}
	if !filepath.IsAbs(p) {
		t.Fatalf("legacy DriverPath should be absolute, got %q", p)
	}
}

func TestEnsureLoadedRelativeStateDirAndACL(t *testing.T) {
	root := t.TempDir()
	unloadDriverForTest(t)

	workDir := filepath.Join(root, "workdir")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatalf("mkdir workdir: %v", err)
	}
	t.Chdir(workDir)

	relStateDir := `..\relative-state`
	wantSubdir := fmt.Sprintf("wintun-%s-%s-%s", WintunVersion, runtime.GOARCH, embeddedHash8())
	wantPath, err := filepath.Abs(filepath.Join(root, "relative-state", "drivers", wantSubdir, "wintun.dll"))
	if err != nil {
		t.Fatalf("filepath.Abs: %v", err)
	}

	gotDriverPath, err := DriverPath(relStateDir)
	if err != nil {
		t.Fatalf("DriverPath(%q) failed: %v", relStateDir, err)
	}
	if !filepath.IsAbs(gotDriverPath) {
		t.Fatalf("DriverPath(%q) = %q, want absolute path", relStateDir, gotDriverPath)
	}
	if gotDriverPath != wantPath {
		t.Fatalf("DriverPath(%q) = %q, want %q", relStateDir, gotDriverPath, wantPath)
	}

	loaded, err := EnsureLoaded(relStateDir)
	if err != nil {
		t.Fatalf("EnsureLoaded(%q) failed: %v", relStateDir, err)
	}
	if !filepath.IsAbs(loaded) || loaded != wantPath {
		t.Fatalf("EnsureLoaded(%q) = %q, want %q", relStateDir, loaded, wantPath)
	}

	// Verify isolated driver directory and extracted DLL both received protected DACLs.
	for _, p := range []string{filepath.Dir(loaded), loaded} {
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatalf("GetNamedSecurityInfo(%q) failed: %v", p, err)
		}
		ctrl, _, err := sd.Control()
		if err != nil {
			t.Fatalf("sd.Control(%q) failed: %v", p, err)
		}
		if ctrl&windows.SE_DACL_PROTECTED == 0 {
			t.Fatalf("expected protected DACL on %q, got control=%#x sddl=%s", p, ctrl, sd.String())
		}
	}

	// Subsequent EnsureLoaded call with another stateDir must return the cached loadedPath.
	otherStateDir := filepath.Join(root, "other-state")
	reused, err := EnsureLoaded(otherStateDir)
	if err != nil {
		t.Fatalf("EnsureLoaded(%q) while already loaded failed: %v", otherStateDir, err)
	}
	if reused != loaded {
		t.Fatalf("EnsureLoaded cached path = %q, want %q", reused, loaded)
	}
}
