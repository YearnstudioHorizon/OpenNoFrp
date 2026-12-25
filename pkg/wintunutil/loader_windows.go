//go:build windows && (amd64 || arm64 || 386)

// Package wintunutil safely extracts, verifies, and preloads the embedded
// official Wintun DLL for both opennofrp-vpn and opennofrp-client.
package wintunutil

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"golang.org/x/sys/windows"

	"opennofrp/pkg/winsec"
)

var (
	loadMu       sync.Mutex
	loadedHandle windows.Handle
	loadedPath   string
)

func embeddedHash8() string {
	sum := sha256.Sum256(wintunDLL)
	return hex.EncodeToString(sum[:4])
}

// DriverPath returns the on-disk path where the embedded Wintun DLL will be
// extracted. When stateDir is empty, it falls back to wintun.dll next to the
// current executable for backward compatibility with opennofrp-vpn. When
// stateDir is non-empty, it uses a version/arch/hash-scoped subdirectory while
// keeping the DLL basename "wintun.dll" so golang.zx2c4.com/wintun's
// LoadLibraryEx("wintun.dll", ...) resolves the already-loaded module.
func DriverPath(stateDir string) (string, error) {
	trimmed := strings.TrimSpace(stateDir)
	if trimmed == "" {
		executable, err := os.Executable()
		if err != nil {
			return "", err
		}
		return filepath.Abs(filepath.Join(filepath.Dir(executable), "wintun.dll"))
	}
	dirName := fmt.Sprintf("wintun-%s-%s-%s", WintunVersion, runtime.GOARCH, embeddedHash8())
	return filepath.Abs(filepath.Join(trimmed, "drivers", dirName, "wintun.dll"))
}

// EnsureLoaded extracts (if missing), byte-verifies, and safely loads the
// embedded Wintun DLL into the current process. Existing files whose contents
// differ from the embedded binary are never overwritten and return
// ErrDriverMismatch.
func EnsureLoaded(stateDir string) (string, error) {
	loadMu.Lock()
	defer loadMu.Unlock()

	if loadedHandle != 0 {
		return loadedPath, nil
	}

	legacyMode := strings.TrimSpace(stateDir) == ""
	dllPath, err := DriverPath(stateDir)
	if err != nil {
		return "", err
	}

	if err := ensureExtracted(dllPath, wintunDLL, legacyMode); err != nil {
		return "", err
	}

	handle, err := windows.LoadLibraryEx(
		dllPath,
		0,
		windows.LOAD_LIBRARY_SEARCH_SYSTEM32,
	)
	if err != nil {
		return "", fmt.Errorf("load wintun driver %s: %w", dllPath, err)
	}
	loadedHandle = handle
	loadedPath = dllPath
	return dllPath, nil
}

func ensureExtracted(dllPath string, expected []byte, legacyMode bool) error {
	existing, err := os.ReadFile(dllPath)
	if err == nil {
		if !bytes.Equal(existing, expected) {
			return mismatchError(dllPath, legacyMode)
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}

	dir := filepath.Dir(dllPath)
	_, dirStatErr := os.Stat(dir)
	dirCreated := os.IsNotExist(dirStatErr)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if !legacyMode && dirCreated {
		if err := winsec.RestrictDir(dir); err != nil {
			return fmt.Errorf("restrict wintun driver dir %s: %w", dir, err)
		}
	}

	tmp, err := os.CreateTemp(dir, ".wintun-*.dll")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if _, err := tmp.Write(expected); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if !legacyMode {
		if err := winsec.RestrictFile(tmpPath); err != nil {
			return fmt.Errorf("restrict temp wintun driver %s: %w", tmpPath, err)
		}
	}
	if err := os.Rename(tmpPath, dllPath); err != nil {
		// Another process may have extracted and locked the exact same DLL concurrently.
		if recheck, rerr := os.ReadFile(dllPath); rerr == nil {
			if bytes.Equal(recheck, expected) {
				return nil
			}
			return mismatchError(dllPath, legacyMode)
		}
		return err
	}
	if !legacyMode {
		if err := winsec.RestrictFile(dllPath); err != nil {
			return fmt.Errorf("restrict wintun driver %s: %w", dllPath, err)
		}
	}
	return nil
}

func mismatchError(dllPath string, legacyMode bool) error {
	if legacyMode {
		return fmt.Errorf("程序目录已有不同版本的 wintun.dll，请将接入程序放到独立目录: %w", ErrDriverMismatch)
	}
	return fmt.Errorf("目标路径 %s 已有内容不一致的 wintun.dll，拒绝覆盖加载: %w", dllPath, ErrDriverMismatch)
}
