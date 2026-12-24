//go:build !windows

package config

import "path/filepath"

// DefaultConfigPath 返回服务端配置文件的平台默认路径。
func DefaultConfigPath() string {
	return "/etc/opennofrp-server/server.toml"
}

// DefaultDataDir 返回服务端持久化数据目录的平台默认路径。
func DefaultDataDir() string {
	return "/var/lib/opennofrp-server"
}

// DefaultClientBinDir 返回预编译客户端二进制目录的平台默认路径。
func DefaultClientBinDir() string {
	return "/opt/opennofrp-server/client-bins"
}

// DefaultLogFile 返回示例配置中的默认日志文件路径。
func DefaultLogFile() string {
	return "/var/log/opennofrp/server.log"
}

// DefaultPanelTLSCertPath 返回示例配置中面板 HTTPS 证书的默认路径。
func DefaultPanelTLSCertPath() string {
	return "/etc/opennofrp-server/panel.crt"
}

// DefaultPanelTLSKeyPath 返回示例配置中面板 HTTPS 私钥的默认路径。
func DefaultPanelTLSKeyPath() string {
	return "/etc/opennofrp-server/panel.key"
}

func applyLegacyPaths(path string, cfg *Config) {
	if filepath.Clean(path) == "/etc/opennofrp/server.toml" {
		if cfg.Server.DBPath == "" {
			cfg.Server.DBPath = "/var/lib/opennofrp/opennofrp.db"
		}
		if cfg.Server.TLSCertPath == "" {
			cfg.Server.TLSCertPath = "/var/lib/opennofrp/server.crt"
		}
		if cfg.Server.TLSKeyPath == "" {
			cfg.Server.TLSKeyPath = "/var/lib/opennofrp/server.key"
		}
		if cfg.Server.ACMECacheDir == "" {
			cfg.Server.ACMECacheDir = "/var/lib/opennofrp/acme"
		}
	}
}
