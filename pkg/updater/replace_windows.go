//go:build windows

package updater

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// installExecutable safely replaces a potentially running Windows executable:
// Windows forbids overwriting or deleting an active .exe image, but allows
// renaming it in the same directory.
func installExecutable(tmpPath, execPath string) error {
	backupPath := execPath + ".bak"
	if err := removeOrRotateFile(backupPath, execPath); err != nil {
		return fmt.Errorf("清理旧备份文件失败: %w (请确认是否有管理员权限)", err)
	}

	if err := os.Rename(execPath, backupPath); err != nil {
		return fmt.Errorf("备份当前执行文件失败: %w (请确认是否有管理员权限)", err)
	}

	if err := os.Rename(tmpPath, execPath); err != nil {
		if rollbackErr := os.Rename(backupPath, execPath); rollbackErr != nil {
			return fmt.Errorf("替换当前执行文件失败: %w (且回滚旧版本失败: %v)", err, rollbackErr)
		}
		return fmt.Errorf("替换当前执行文件失败（已回滚旧版本）: %w (请确认是否有管理员权限)", err)
	}
	return nil
}

// RestorePrevious restores execPath from execPath+".bak". If execPath is
// currently present (and potentially still briefly locked), it removes or
// side-shifts execPath to a stale .old.<timestamp> name first.
func RestorePrevious(execPath string) error {
	backupPath := execPath + ".bak"
	if _, err := os.Stat(backupPath); err != nil {
		return fmt.Errorf("备份文件不可用，无法回滚 %s: %w", backupPath, err)
	}

	if err := removeOrRotateFile(execPath, execPath); err != nil {
		return fmt.Errorf("清理待回滚的新执行文件 %s 失败: %w", execPath, err)
	}

	if err := os.Rename(backupPath, execPath); err != nil {
		return fmt.Errorf("恢复备份文件 %s 失败: %w", backupPath, err)
	}
	return nil
}

// CleanupStaleBackup removes leftover .old.<timestamp> files generated when a
// locked backup or failed replacement binary had to be moved aside. It keeps
// the latest .bak file intact for manual rollback.
func CleanupStaleBackup(execPath string) {
	if execPath == "" {
		return
	}
	dir := filepath.Dir(execPath)
	prefix := strings.ToLower(filepath.Base(execPath) + ".old.")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if strings.HasPrefix(strings.ToLower(entry.Name()), prefix) {
			_ = os.Remove(filepath.Join(dir, entry.Name()))
		}
	}
}

func removeOrRotateFile(targetPath, baseExecPath string) error {
	if _, err := os.Stat(targetPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}

	removeErr := os.Remove(targetPath)
	if removeErr == nil || errors.Is(removeErr, os.ErrNotExist) {
		return nil
	}

	// File may still be mapped by a running/exiting process; Windows allows
	// renaming it to a fresh path in the same directory.
	stalePath := fmt.Sprintf("%s.old.%d", baseExecPath, time.Now().UnixNano())
	if renameErr := os.Rename(targetPath, stalePath); renameErr != nil {
		return fmt.Errorf("remove %s (%v) and rotate to %s (%w)", targetPath, removeErr, stalePath, renameErr)
	}
	return nil
}
