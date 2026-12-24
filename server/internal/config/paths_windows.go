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
	return `C:\ProgramData`
}

func programFilesDir() string {
	if v := strings.TrimSpace(os.Getenv("ProgramFiles")); v != "" {
		return v
	}
	return `C:\Program Files`
}

// DefaultConfigPath 返回 Windows 下服务端配置文件的默认路径。
func DefaultConfigPath() string {
	return filepath.Join(programDataDir(), "OpenNoFrp", "server", "server.toml")
}

// DefaultDataDir 返回 Windows 下服务端持久化数据目录的默认路径。
func DefaultDataDir() string {
	return filepath.Join(programDataDir(), "OpenNoFrp", "server")
}

// DefaultClientBinDir 返回 Windows 下预编译客户端二进制目录的默认路径。
func DefaultClientBinDir() string {
	return filepath.Join(programFilesDir(), "OpenNoFrp", "server", "client-bins")
}

// DefaultLogFile 返回 Windows 示例配置中的默认日志文件路径。
func DefaultLogFile() string {
	return filepath.Join(programDataDir(), "OpenNoFrp", "server", "logs", "server.log")
}

// DefaultPanelTLSCertPath 返回 Windows 示例配置中面板 HTTPS 证书的默认路径。
func DefaultPanelTLSCertPath() string {
	return filepath.Join(DefaultDataDir(), "panel.crt")
}

// DefaultPanelTLSKeyPath 返回 Windows 示例配置中面板 HTTPS 私钥的默认路径。
func DefaultPanelTLSKeyPath() string {
	return filepath.Join(DefaultDataDir(), "panel.key")
}

func applyLegacyPaths(string, *Config) {}
