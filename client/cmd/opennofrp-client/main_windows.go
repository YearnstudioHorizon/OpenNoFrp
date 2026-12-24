//go:build windows

// Command opennofrp-client 是 OpenNoFrp 本地 Client 的入口程序（Windows 版）。
// 支持控制台前台运行与 Windows SCM 服务托管、基于 Wintun + gVisor 的透明 TCP 源 IP 保留，
// 以及带健康检查和自动回滚的在线自更新。
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows/svc"

	"opennofrp/client/internal/config"
	"opennofrp/client/internal/controlconn"
	"opennofrp/client/internal/rulesync"
	"opennofrp/pkg/logutil"
	"opennofrp/pkg/protocol"
	"opennofrp/pkg/tempvpn"
	"opennofrp/pkg/updater"
	"opennofrp/pkg/version"
	"opennofrp/pkg/winsec"
)

type clientOptions struct {
	configPath string
	stateDir   string
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "-v", "--version":
			fmt.Println(version.String("opennofrp-client"))
			return
		case "update":
			if err := updater.SelfUpdate(context.Background(), "opennofrp-client"); err != nil {
				fmt.Fprintf(os.Stderr, "更新失败: %v\n", err)
				os.Exit(1)
			}
			return
		case "init-config":
			runInitConfig(os.Args[2:])
			return
		case "service":
			if err := runServiceCommand(os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "service 命令执行失败: %v\n", err)
				os.Exit(1)
			}
			return
		case "_restart-service":
			if err := runRestartServiceHelper(os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "restart service helper failed: %v\n", err)
				os.Exit(1)
			}
			return
		}
	}

	if err := runClient(os.Args[1:]); err != nil {
		os.Exit(1)
	}
}

func runInitConfig(args []string) {
	fs := flag.NewFlagSet("init-config", flag.ExitOnError)
	path := fs.String("path", config.DefaultConfigPath(), "where to write the example config")
	_ = fs.Parse(args)

	if err := initConfigFile(*path); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("wrote example config to %s -- set server.addr and server.token, then you're done\n", *path)
}

func initConfigFile(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return errors.New("config path is empty")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := config.WriteExampleConfig(path); err != nil {
		return err
	}
	return winsec.RestrictFile(path)
}

func parseClientOptions(args []string) (clientOptions, error) {
	fs := flag.NewFlagSet("opennofrp-client", flag.ContinueOnError)
	configPath := fs.String("c", config.DefaultConfigPath(), "path to client.toml")
	stateDir := fs.String("state-dir", config.DefaultStateDir(), "directory for runtime state")
	if err := fs.Parse(args); err != nil {
		return clientOptions{}, err
	}
	return clientOptions{
		configPath: *configPath,
		stateDir:   *stateDir,
	}, nil
}

func resolveLogFile(cfgLogFile string, isService bool) string {
	logFile := strings.TrimSpace(cfgLogFile)
	if logFile == "" && isService {
		return config.DefaultLogFile()
	}
	return logFile
}

func openLogger(cfg *config.Config, isService bool) (*slog.Logger, io.Closer, error) {
	logFile := resolveLogFile(cfg.Log.File, isService)
	return logutil.NewLogger(cfg.Log.Level, logFile, !isService)
}

func resolveExecutable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		return resolved, nil
	}
	return filepath.Abs(exe)
}

func runClient(args []string) error {
	executable, execErr := resolveExecutable()
	if execErr == nil {
		updater.CleanupStaleBackup(executable)
	}

	opts, err := parseClientOptions(args)
	if err != nil {
		return err
	}

	isService, svcErr := svc.IsWindowsService()
	if svcErr == nil && isService {
		handler := &clientService{
			opts:       opts,
			executable: executable,
			execErr:    execErr,
		}
		if err := svc.Run(updater.WindowsClientServiceName, handler); err != nil {
			logBootstrapError(true, "failed to run Windows service", err)
			return err
		}
		return nil
	}

	baseCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCtx, stop := signal.NotifyContext(baseCtx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	return runClientSession(sigCtx, cancel, opts, executable, execErr, false, "", nil)
}

func runClientSession(
	ctx context.Context,
	cancel context.CancelFunc,
	opts clientOptions,
	executable string,
	execErr error,
	isService bool,
	serviceName string,
	readyCh chan<- struct{},
) error {
	cfg, err := config.Load(opts.configPath)
	if err != nil {
		logBootstrapError(isService, fmt.Sprintf("failed to load config %s", opts.configPath), err)
		return err
	}

	logger, logCloser, err := openLogger(cfg, isService)
	if err != nil {
		logBootstrapError(isService, "failed to initialize logger", err)
		return err
	}
	defer func() {
		_ = logCloser.Close()
	}()

	_ = os.Setenv("OPENNOFRP_CLIENT_CONFIG", opts.configPath)

	if err := os.MkdirAll(opts.stateDir, 0o700); err != nil {
		logger.Warn("failed to create state dir", "dir", opts.stateDir, "error", err)
	} else if err := winsec.RestrictDir(opts.stateDir); err != nil {
		logger.Warn("failed to restrict state dir ACL", "dir", opts.stateDir, "error", err)
	}

	rules := rulesync.New(logger, opts.stateDir)
	rules.StrictSourceIP = cfg.Server.StrictSourceIP
	var closeRulesOnce sync.Once
	closeRules := func() {
		closeRulesOnce.Do(func() {
			if err := rules.Close(); err != nil {
				logger.Warn("failed to clean up Windows source IP forwarding", "error", err)
			}
		})
	}
	defer closeRules()

	client := &controlconn.Client{
		Cfg:    cfg,
		Logger: logger,
		OnRules: func(rs []protocol.Rule) {
			rules.Apply(rs)
		},
		Handler:    rules.ServeStream,
		VPNHandler: tempvpn.ServeLoopback,
	}

	if execErr == nil && executable != "" {
		client.Update = func(ctx context.Context) (updater.Result, error) {
			return updater.SelfUpdateWithResult(ctx, "opennofrp-client")
		}
		client.Restart = func() error {
			if isService {
				targetService := strings.TrimSpace(serviceName)
				if targetService == "" {
					targetService = updater.WindowsClientServiceName
				}
				if err := spawnServiceRestartHelper(executable, targetService); err != nil {
					return errors.Join(err, updater.RestorePrevious(executable))
				}
				cancel()
				return nil
			}

			closeRules()
			cmd := exec.Command(executable, os.Args[1:]...)
			cmd.Stdin = os.Stdin
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
			if err := cmd.Start(); err != nil {
				return errors.Join(err, updater.RestorePrevious(executable))
			}
			if cmd.Process != nil {
				_ = cmd.Process.Release()
			}
			cancel()
			return nil
		}
	}

	if readyCh != nil {
		close(readyCh)
	}

	logger.Info("opennofrp-client starting",
		"config", opts.configPath,
		"state_dir", opts.stateDir,
		"service", isService,
		"version", version.Version,
	)
	client.Run(ctx)
	logger.Info("opennofrp-client stopped")
	return nil
}

func runRestartServiceHelper(args []string) error {
	fs := flag.NewFlagSet("_restart-service", flag.ContinueOnError)
	name := fs.String("name", updater.WindowsClientServiceName, "Windows service name")
	exe := fs.String("exe", "", "executable path for rollback")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return updater.RestartWindowsService(ctx, *name, *exe)
}

func logBootstrapError(isService bool, msg string, err error) {
	if isService {
		if bootLogger, closer, lerr := logutil.NewLogger("error", config.DefaultLogFile(), false); lerr == nil {
			bootLogger.Error(msg, "error", err)
			_ = closer.Close()
			return
		}
	}
	fmt.Fprintf(os.Stderr, "%s: %v\n", msg, err)
}
