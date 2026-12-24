//go:build !windows

// Package winsec 提供跨平台私有文件与目录权限收敛能力。
package winsec

import (
	"fmt"
	"os"
)

// RestrictFile 将文件权限收敛为仅属主可读写（0600）。
func RestrictFile(path string) error {
	if path == "" {
		return fmt.Errorf("winsec: empty path")
	}
	return os.Chmod(path, 0o600)
}

// RestrictDir 将目录权限收敛为仅属主可访问（0700）。
func RestrictDir(path string) error {
	if path == "" {
		return fmt.Errorf("winsec: empty path")
	}
	return os.Chmod(path, 0o700)
}
