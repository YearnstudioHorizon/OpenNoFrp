//go:build windows

package config

import (
	"os"
	"path/filepath"
	"strings"
)

func programDataDir() string {
	if v := strings.TrimSpace(os.Getenv("ProgramData")); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("ALLUSERSPROFILE")); v != "" {
		return v
	}
	if sd := strings.TrimSpace(os.Getenv("SystemDrive")); sd != "" {
		sd = strings.TrimRight(sd, `\/`)
		if sd != "" {
			return filepath.Join(sd+`\`, "ProgramData")
		}
	}
	return `C:\ProgramData`
}

// DefaultConfigPath 返回 Windows 平台客户端配置文件的默认路径。
func DefaultConfigPath() string {
	return filepath.Join(programDataDir(), "OpenNoFrp", "client", "client.toml")
}

// DefaultStateDir 返回 Windows 平台客户端运行时状态目录的默认路径。
func DefaultStateDir() string {
	return filepath.Join(programDataDir(), "OpenNoFrp", "client")
}

// DefaultLogFile 返回 Windows 平台客户端默认日志文件路径。
func DefaultLogFile() string {
	return filepath.Join(programDataDir(), "OpenNoFrp", "client", "logs", "client.log")
}
