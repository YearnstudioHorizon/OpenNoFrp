package winsec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// EnsurePrivateDir 确保目录 path 存在；仅当该目录原本不存在、由本次调用新建时，
// 才通过 RestrictDir 收敛其权限，避免覆写已存在共享目录（如 /tmp、/etc/ssl
// 或共享数据盘目录）的原有权限或 NTFS ACL。
func EnsurePrivateDir(path string) error {
	if path == "" {
		return fmt.Errorf("winsec: empty path")
	}
	clean := filepath.Clean(path)
	info, err := os.Stat(clean)
	if err == nil {
		if !info.IsDir() {
			return fmt.Errorf("winsec: %s exists and is not a directory", clean)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("winsec: stat dir %s: %w", clean, err)
	}

	if err := os.MkdirAll(clean, 0o700); err != nil {
		return fmt.Errorf("winsec: create dir %s: %w", clean, err)
	}
	if err := RestrictDir(clean); err != nil {
		return err
	}
	return nil
}
