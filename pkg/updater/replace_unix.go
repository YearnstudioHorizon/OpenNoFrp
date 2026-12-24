//go:build !windows

package updater

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

func installExecutable(tmpPath, execPath string) error {
	if err := backupExecutable(execPath); err != nil {
		return err
	}

	// 在 Unix 上执行原子重命名替换 (即使原程序正在运行，inode 替换也是安全的)
	if err := os.Rename(tmpPath, execPath); err != nil {
		return fmt.Errorf("替换当前执行文件失败: %w (请确认是否有 sudo/管理员权限)", err)
	}
	return nil
}

func backupExecutable(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	backup, err := os.CreateTemp(filepath.Dir(path), ".opennofrp-backup-*")
	if err != nil {
		return err
	}
	defer os.Remove(backup.Name())
	if _, err := io.Copy(backup, f); err != nil {
		backup.Close()
		return err
	}
	if err := errors.Join(backup.Chmod(0755), backup.Sync(), backup.Close()); err != nil {
		return err
	}
	return os.Rename(backup.Name(), path+".bak")
}

// RestorePrevious is used when an in-process restart fails before exec.
func RestorePrevious(path string) error {
	return os.Rename(path+".bak", path)
}

// CleanupStaleBackup removes stale Windows-era side-shifted backup files.
// On non-Windows platforms this is a no-op.
func CleanupStaleBackup(execPath string) {}
