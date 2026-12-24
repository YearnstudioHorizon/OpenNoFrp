//go:build windows

// Package winsec 提供跨平台私有文件与目录权限收敛能力。
// 在 Windows 上通过受保护的 NTFS DACL（PROTECTED_DACL）清除继承权限，
// 仅保留 LocalSystem、Administrators（以及非提权运行时的当前用户 SID）的完全控制权限。
package winsec

import (
	"fmt"
	"runtime"

	"golang.org/x/sys/windows"
)

// RestrictFile 收敛指定文件的 NTFS ACL，仅允许系统、管理员（及非提权时的当前用户）访问。
func RestrictFile(path string) error {
	return restrictPath(path, false)
}

// RestrictDir 收敛指定目录的 NTFS ACL，启用对象/容器继承（OICI）并阻断上级继承。
func RestrictDir(path string) error {
	return restrictPath(path, true)
}

func restrictPath(path string, isDir bool) error {
	if path == "" {
		return fmt.Errorf("winsec: empty path")
	}
	sddl, err := buildSDDL(isDir)
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("winsec: parse SDDL %q: %w", sddl, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("winsec: extract DACL: %w", err)
	}
	if dacl == nil {
		return fmt.Errorf("winsec: nil DACL from SDDL")
	}
	const secInfo = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, secInfo, nil, nil, dacl, nil)
	runtime.KeepAlive(sd)
	if err != nil {
		return fmt.Errorf("winsec: set ACL on %s: %w", path, err)
	}
	return nil
}

func buildSDDL(isDir bool) (string, error) {
	isPrivileged, userSID, err := currentProcessPrivilege()
	if err != nil {
		return "", err
	}
	inherit := ""
	if isDir {
		inherit = "OICI"
	}
	sddl := fmt.Sprintf("D:P(A;%s;FA;;;SY)(A;%s;FA;;;BA)", inherit, inherit)
	if !isPrivileged && userSID != "" {
		sddl += fmt.Sprintf("(A;%s;FA;;;%s)", inherit, userSID)
	}
	return sddl, nil
}

func currentProcessPrivilege() (isPrivileged bool, userSID string, err error) {
	tok, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return false, "", fmt.Errorf("winsec: open current process token: %w", err)
	}
	defer tok.Close()

	tu, err := tok.GetTokenUser()
	if err != nil {
		return false, "", fmt.Errorf("winsec: get token user: %w", err)
	}
	if tu.User.Sid != nil {
		userSID = tu.User.Sid.String()
		if tu.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
			return true, userSID, nil
		}
	}

	if tok.IsElevated() {
		adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
		if err == nil {
			if member, err := windows.Token(0).IsMember(adminSID); err == nil && member {
				return true, userSID, nil
			}
		}
	}

	return false, userSID, nil
}
