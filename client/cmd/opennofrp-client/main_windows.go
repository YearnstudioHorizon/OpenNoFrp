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

func defaultServiceLogFile(stateDir string) string {
	if dir := strings.TrimSpace(stateDir); dir != "" {
		return filepath.Join(dir, "logs", "client.log")
	}
	return config.DefaultLogFile()
}

func updateRestartLogFile(stateDir string) string {
	if dir := strings.TrimSpace(stateDir); dir != "" {
		return filepath.Join(dir, "logs", "update-restart.log")
	}
	return filepath.Join(filepath.Dir(config.DefaultLogFile()), "update-restart.log")
}

func resolveLogFile(cfgLogFile, stateDir string, isService bool) string {
	logFile := strings.TrimSpace(cfgLogFile)
	if logFile == "" && isService {
		return defaultServiceLogFile(stateDir)
	}
	return logFile
}

func openLogger(cfg *config.Config, stateDir string, isService bool) (*slog.Logger, io.Closer, error) {
	logFile := resolveLogFile(cfg.Log.File, stateDir, isService)
	return logutil.NewLogger(cfg.Log.Level, logFile, !isService)
}

func ensureStateDir(stateDir string, logger *slog.Logger) {
	dir := strings.TrimSpace(stateDir)
	if dir == "" {
		return
	}
	_, statErr := os.Stat(dir)
	created := os.IsNotExist(statErr)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		if logger != nil {
			logger.Warn("failed to create state dir", "dir", dir, "error", err)
		}
		return
	}
	if created {
		if err := winsec.RestrictDir(dir); err != nil && logger != nil {
			logger.Warn("failed to restrict state dir ACL", "dir", dir, "error", err)
		}
	}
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
			logBootstrapError(true, opts.stateDir, "failed to run Windows service", err)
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
		logBootstrapError(isService, opts.stateDir, fmt.Sprintf("failed to load config %s", opts.configPath), err)
		return err
	}

	logger, logCloser, err := openLogger(cfg, opts.stateDir, isService)
	if err != nil {
		logBootstrapError(isService, opts.stateDir, "failed to initialize logger", err)
		return err
	}
	defer func() {
		_ = logCloser.Close()
	}()

	_ = os.Setenv("OPENNOFRP_CLIENT_CONFIG", opts.configPath)

	ensureStateDir(opts.stateDir, logger)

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
				helperLogPath := updateRestartLogFile(opts.stateDir)
				if err := spawnServiceRestartHelper(executable, targetService, helperLogPath, logger); err != nil {
					return errors.Join(err, updater.RestorePrevious(executable))
				}
				// 保持当前旧服务在线，等待 detached helper 通过 SCM 优雅发送 svc.Stop；
				// 即使新版 helper 启动崩溃或被拦截，旧服务仍保持在线不会永久失联。
				logger.Info("已启动 Windows 服务重启辅助进程，保持当前服务在线等待 SCM 优雅停止",
					"service", targetService,
					"helper_log", helperLogPath,
				)
				return nil
			}

			return restartForegroundProcess(
				executable,
				os.Args[1:],
				nil,
				updater.RestorePrevious,
				func() {
					closeRules()
					cancel()
				},
			)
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

func restartForegroundProcess(
	executable string,
	args []string,
	startFn func(*exec.Cmd) error,
	restoreFn func(string) error,
	onStarted func(),
) error {
	cmd := exec.Command(executable, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if startFn == nil {
		startFn = func(c *exec.Cmd) error { return c.Start() }
	}
	if err := startFn(cmd); err != nil {
		if restoreFn != nil {
			if rollbackErr := restoreFn(executable); rollbackErr != nil {
				return errors.Join(
					fmt.Errorf("启动新版本进程失败: %w", err),
					fmt.Errorf("回滚旧版本失败: %w", rollbackErr),
				)
			}
			return fmt.Errorf("启动新版本进程失败（已回滚旧版本，当前进程保持运行）: %w", err)
		}
		return fmt.Errorf("启动新版本进程失败: %w", err)
	}
	if cmd.Process != nil {
		_ = cmd.Process.Release()
	}
	if onStarted != nil {
		onStarted()
	}
	return nil
}

func runRestartServiceHelper(args []string) error {
	fs := flag.NewFlagSet("_restart-service", flag.ContinueOnError)
	name := fs.String("name", updater.WindowsClientServiceName, "Windows service name")
	exe := fs.String("exe", "", "executable path for rollback")
	if err := fs.Parse(args); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "[%s] starting service restart helper: service=%s exe=%s\n",
		time.Now().Format(time.RFC3339), *name, *exe)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := updater.RestartWindowsService(ctx, *name, *exe); err != nil {
		fmt.Fprintf(os.Stderr, "[%s] service restart helper failed: %v\n",
			time.Now().Format(time.RFC3339), err)
		return err
	}
	fmt.Fprintf(os.Stderr, "[%s] service restart helper succeeded: service=%s\n",
		time.Now().Format(time.RFC3339), *name)
	return nil
}

func logBootstrapError(isService bool, stateDir, msg string, err error) {
	if isService {
		if bootLogger, closer, lerr := logutil.NewLogger("error", defaultServiceLogFile(stateDir), false); lerr == nil {
			bootLogger.Error(msg, "error", err)
			_ = closer.Close()
			return
		}
	}
	fmt.Fprintf(os.Stderr, "%s: %v\n", msg, err)
}
