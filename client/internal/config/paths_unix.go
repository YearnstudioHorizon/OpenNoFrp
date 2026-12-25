//go:build !windows

package config

// DefaultConfigPath 返回非 Windows 平台客户端配置文件的默认路径。
func DefaultConfigPath() string {
	return "/etc/opennofrp-client/client.toml"
}

// DefaultStateDir 返回非 Windows 平台客户端运行时状态目录的默认路径。
func DefaultStateDir() string {
	return "/var/lib/opennofrp-client"
}

// DefaultLogFile 返回非 Windows 平台客户端默认日志文件路径（为空表示 stdout）。
func DefaultLogFile() string {
	return ""
}
