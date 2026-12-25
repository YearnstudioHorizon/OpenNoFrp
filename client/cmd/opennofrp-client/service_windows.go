//go:build windows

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
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"opennofrp/client/internal/config"
	"opennofrp/pkg/updater"
	"opennofrp/pkg/winsec"
)

const (
	windowsServiceDisplayName     = "OpenNoFrp Client"
	windowsServiceDescription     = "OpenNoFrp 内网穿透客户端服务"
	serviceControlTimeout         = 15 * time.Second
	servicePollInterval           = 250 * time.Millisecond
	servicePendingWaitHintMS      = 10000
	serviceStopCheckPointInterval = 2 * time.Second
)

type serviceManager interface {
	OpenService(name string) (managedService, error)
	CreateService(name, exepath string, c mgr.Config, args ...string) (managedService, error)
}

type managedService interface {
	Config() (mgr.Config, error)
	UpdateConfig(c mgr.Config) error
	SetRecoveryActions(recoveryActions []mgr.RecoveryAction, resetPeriod uint32) error
	SetRecoveryActionsOnNonCrashFailures(flag bool) error
	Delete() error
	Close() error
}

type realServiceManager struct {
	m *mgr.Mgr
}

func (r realServiceManager) OpenService(name string) (managedService, error) {
	return r.m.OpenService(name)
}

func (r realServiceManager) CreateService(name, exepath string, c mgr.Config, args ...string) (managedService, error) {
	return r.m.CreateService(name, exepath, c, args...)
}

type serviceCommand struct {
	Action     string
	Name       string
	ConfigPath string
	StateDir   string
}

func parseServiceCommand(args []string) (serviceCommand, error) {
	if len(args) == 0 {
		return serviceCommand{}, errors.New("用法: opennofrp-client service <install|uninstall|start|stop|status> [flags]")
	}
	action := strings.ToLower(strings.TrimSpace(args[0]))
	fs := flag.NewFlagSet("service "+action, flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	name := fs.String("name", updater.WindowsClientServiceName, "Windows service name")
	var configPath *string
	var stateDir *string

	switch action {
	case "install":
		configPath = fs.String("c", config.DefaultConfigPath(), "path to client.toml")
		stateDir = fs.String("state-dir", config.DefaultStateDir(), "directory for runtime state")
	case "uninstall", "start", "stop", "status":
	default:
		return serviceCommand{}, fmt.Errorf("不支持的 service 操作 %q（可选: install, uninstall, start, stop, status）", action)
	}

	if err := fs.Parse(args[1:]); err != nil {
		return serviceCommand{}, err
	}
	if fs.NArg() > 0 {
		return serviceCommand{}, fmt.Errorf("service %s 不接受多余参数: %s", action, strings.Join(fs.Args(), " "))
	}

	cmd := serviceCommand{
		Action: action,
		Name:   strings.TrimSpace(*name),
	}
	if cmd.Name == "" {
		return serviceCommand{}, errors.New("服务名 -name 不能为空")
	}
	if configPath != nil {
		cmd.ConfigPath = strings.TrimSpace(*configPath)
	}
	if stateDir != nil {
		cmd.StateDir = strings.TrimSpace(*stateDir)
	}
	return cmd, nil
}

func runServiceCommand(args []string) error {
	cmd, err := parseServiceCommand(args)
	if err != nil {
		return err
	}

	switch cmd.Action {
	case "install":
		return installWindowsService(cmd)
	case "uninstall":
		return uninstallWindowsService(cmd.Name)
	case "start":
		return startWindowsServiceCmd(cmd.Name)
	case "stop":
		return stopWindowsServiceCmd(cmd.Name)
	case "status":
		return statusWindowsServiceCmd(cmd.Name)
	default:
		return fmt.Errorf("不支持的 service 操作: %s", cmd.Action)
	}
}

func buildServiceBinaryPathName(execPath string, args ...string) string {
	cmd := syscall.EscapeArg(execPath)
	if !strings.HasPrefix(cmd, `"`) {
		cmd = `"` + cmd + `"`
	}
	for _, arg := range args {
		cmd += " " + syscall.EscapeArg(arg)
	}
	return cmd
}

func installWindowsService(cmd serviceCommand) error {
	execPath, err := resolveExecutable()
	if err != nil {
		return fmt.Errorf("解析当前可执行文件路径失败: %w", err)
	}

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("连接 Windows 服务管理器失败（请以管理员身份运行）: %w", err)
	}
	defer m.Disconnect()

	updated, cfgPath, stateDir, err := installWindowsServiceWithMgr(realServiceManager{m: m}, cmd, execPath)
	if err != nil {
		return err
	}

	verb := "已安装"
	if updated {
		verb = "已更新"
	}
	fmt.Printf("%s Windows 服务 %s (%s)\n  可执行文件: %s\n  配置文件: %s\n  状态目录: %s\n",
		verb, cmd.Name, windowsServiceDisplayName, execPath, cfgPath, stateDir)
	return nil
}

func installWindowsServiceWithMgr(m serviceManager, cmd serviceCommand, execPath string) (updated bool, cfgPath string, stateDir string, err error) {
	cfgPath = cmd.ConfigPath
	if cfgPath == "" {
		cfgPath = config.DefaultConfigPath()
	}
	if abs, absErr := filepath.Abs(cfgPath); absErr == nil {
		cfgPath = abs
	}
	stateDir = cmd.StateDir
	if stateDir == "" {
		stateDir = config.DefaultStateDir()
	}
	if abs, absErr := filepath.Abs(stateDir); absErr == nil {
		stateDir = abs
	}

	serviceArgs := []string{"-c", cfgPath, "-state-dir", stateDir}

	var s managedService
	existing, openErr := m.OpenService(cmd.Name)
	if openErr == nil {
		s = existing
		updated = true
		defer s.Close()

		cfg, cfgErr := s.Config()
		if cfgErr != nil {
			return false, cfgPath, stateDir, fmt.Errorf("读取已有服务 %s 配置失败: %w", cmd.Name, cfgErr)
		}
		if cfg.ServiceType == 0 {
			cfg.ServiceType = windows.SERVICE_WIN32_OWN_PROCESS
		}
		if cfg.ErrorControl == 0 {
			cfg.ErrorControl = mgr.ErrorNormal
		}
		cfg.BinaryPathName = buildServiceBinaryPathName(execPath, serviceArgs...)
		cfg.DisplayName = windowsServiceDisplayName
		cfg.Description = windowsServiceDescription
		cfg.StartType = mgr.StartAutomatic
		// 清空账号与密码字段使 ChangeServiceConfig 保留服务原有登录凭据。
		cfg.ServiceStartName = ""
		cfg.Password = ""
		if err := s.UpdateConfig(cfg); err != nil {
			return false, cfgPath, stateDir, fmt.Errorf("更新已有 Windows 服务 %s 配置失败: %w", cmd.Name, err)
		}
	} else if !errors.Is(openErr, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return false, cfgPath, stateDir, fmt.Errorf("检查 Windows 服务 %s 失败: %w", cmd.Name, openErr)
	} else {
		s, err = m.CreateService(
			cmd.Name,
			execPath,
			mgr.Config{
				DisplayName: windowsServiceDisplayName,
				Description: windowsServiceDescription,
				StartType:   mgr.StartAutomatic,
			},
			serviceArgs...,
		)
		if err != nil {
			return false, cfgPath, stateDir, fmt.Errorf("创建 Windows 服务 %s 失败: %w", cmd.Name, err)
		}
		defer s.Close()
	}

	recoveryActions := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
	}
	if err := s.SetRecoveryActions(recoveryActions, 86400); err != nil {
		if !updated {
			if delErr := s.Delete(); delErr != nil {
				return false, cfgPath, stateDir, errors.Join(
					fmt.Errorf("配置服务 %s 失败自动恢复策略失败: %w", cmd.Name, err),
					fmt.Errorf("清理半成品服务 %s 失败: %w", cmd.Name, delErr),
				)
			}
		}
		return false, cfgPath, stateDir, fmt.Errorf("配置服务 %s 失败自动恢复策略失败: %w", cmd.Name, err)
	}
	_ = s.SetRecoveryActionsOnNonCrashFailures(true)
	return updated, cfgPath, stateDir, nil
}

func uninstallWindowsService(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("连接 Windows 服务管理器失败（请以管理员身份运行）: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("打开 Windows 服务 %s 失败: %w", name, err)
	}
	defer s.Close()

	if err := waitStopService(s, name, serviceControlTimeout); err != nil {
		return err
	}
	if err := s.Delete(); err != nil {
		return fmt.Errorf("删除 Windows 服务 %s 失败: %w", name, err)
	}
	fmt.Printf("已停止并卸载 Windows 服务 %s\n", name)
	return nil
}

func startWindowsServiceCmd(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("连接 Windows 服务管理器失败（请以管理员身份运行）: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("打开 Windows 服务 %s 失败: %w", name, err)
	}
	defer s.Close()

	status, err := s.Query()
	if err != nil {
		return fmt.Errorf("查询服务 %s 状态失败: %w", name, err)
	}
	if status.State == svc.Running {
		fmt.Printf("服务 %s 已在运行中 (PID %d)\n", name, status.ProcessId)
		return nil
	}

	if err := s.Start(); err != nil {
		return fmt.Errorf("启动服务 %s 失败: %w", name, err)
	}

	deadline := time.Now().Add(serviceControlTimeout)
	for {
		status, err = s.Query()
		if err != nil {
			return fmt.Errorf("查询服务 %s 启动状态失败: %w", name, err)
		}
		if status.State == svc.Running {
			fmt.Printf("服务 %s 已启动 (PID %d)\n", name, status.ProcessId)
			return nil
		}
		if status.State == svc.Stopped {
			return fmt.Errorf("服务 %s 启动后立即退出 (win32_exit=%d, service_exit=%d)",
				name, status.Win32ExitCode, status.ServiceSpecificExitCode)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("等待服务 %s 启动超时（当前状态: %s）", name, formatServiceState(status.State))
		}
		time.Sleep(servicePollInterval)
	}
}

func stopWindowsServiceCmd(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("连接 Windows 服务管理器失败（请以管理员身份运行）: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("打开 Windows 服务 %s 失败: %w", name, err)
	}
	defer s.Close()

	if err := waitStopService(s, name, serviceControlTimeout); err != nil {
		return err
	}
	fmt.Printf("服务 %s 已停止\n", name)
	return nil
}

func queryWindowsServiceStatusReadOnly(name string) (svc.Status, error) {
	hMgr, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return svc.Status{}, fmt.Errorf("连接 Windows 服务管理器失败: %w", err)
	}
	defer windows.CloseServiceHandle(hMgr)

	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return svc.Status{}, fmt.Errorf("无效的服务名 %q: %w", name, err)
	}
	hSvc, err := windows.OpenService(hMgr, namePtr, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return svc.Status{}, fmt.Errorf("打开 Windows 服务 %s 失败: %w", name, err)
	}
	defer windows.CloseServiceHandle(hSvc)

	var raw windows.SERVICE_STATUS_PROCESS
	var needed uint32
	if err := windows.QueryServiceStatusEx(
		hSvc,
		windows.SC_STATUS_PROCESS_INFO,
		(*byte)(unsafe.Pointer(&raw)),
		uint32(unsafe.Sizeof(raw)),
		&needed,
	); err != nil {
		return svc.Status{}, fmt.Errorf("查询服务 %s 状态失败: %w", name, err)
	}
	return svc.Status{
		State:                   svc.State(raw.CurrentState),
		Accepts:                 svc.Accepted(raw.ControlsAccepted),
		CheckPoint:              raw.CheckPoint,
		WaitHint:                raw.WaitHint,
		ProcessId:               raw.ProcessId,
		Win32ExitCode:           raw.Win32ExitCode,
		ServiceSpecificExitCode: raw.ServiceSpecificExitCode,
	}, nil
}

func statusWindowsServiceCmd(name string) error {
	status, err := queryWindowsServiceStatusReadOnly(name)
	if err != nil {
		return err
	}
	if status.ProcessId != 0 {
		fmt.Printf("%s: %s (PID %d)\n", name, formatServiceState(status.State), status.ProcessId)
	} else {
		fmt.Printf("%s: %s\n", name, formatServiceState(status.State))
	}
	return nil
}

func waitStopService(s *mgr.Service, name string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	stopSent := false
	for {
		status, err := s.Query()
		if err != nil {
			return fmt.Errorf("查询服务 %s 状态失败: %w", name, err)
		}
		switch status.State {
		case svc.Stopped:
			return nil
		case svc.StopPending:
			stopSent = true
		case svc.StartPending, svc.ContinuePending, svc.PausePending:
		default:
			if !stopSent {
				if _, err := s.Control(svc.Stop); err != nil {
					if errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
						return nil
					}
					if !errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
						return fmt.Errorf("发送停止指令到服务 %s 失败: %w", name, err)
					}
				} else {
					stopSent = true
				}
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("等待服务 %s 停止超时（当前状态: %s）", name, formatServiceState(status.State))
		}
		time.Sleep(servicePollInterval)
	}
}

func formatServiceState(state svc.State) string {
	switch state {
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "start_pending"
	case svc.StopPending:
		return "stop_pending"
	case svc.Running:
		return "running"
	case svc.ContinuePending:
		return "continue_pending"
	case svc.PausePending:
		return "pause_pending"
	case svc.Paused:
		return "paused"
	default:
		return fmt.Sprintf("unknown(%d)", state)
	}
}

func openUpdateRestartLog(logPath string) (*os.File, error) {
	logPath = strings.TrimSpace(logPath)
	if logPath == "" {
		return nil, errors.New("empty helper log path")
	}
	dir := filepath.Dir(logPath)
	_, statErr := os.Stat(dir)
	dirCreated := os.IsNotExist(statErr)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if dirCreated {
		_ = winsec.RestrictDir(dir)
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	_ = winsec.RestrictFile(logPath)
	return f, nil
}

func spawnServiceRestartHelper(executable, serviceName, logPath string, logger *slog.Logger) error {
	return spawnDetachedCommandWithLog(
		executable,
		[]string{"_restart-service", "-name", serviceName, "-exe", executable},
		logPath,
		logger,
	)
}

func spawnDetachedCommandWithLog(executable string, args []string, logPath string, logger *slog.Logger) error {
	cmd := exec.Command(executable, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS,
		HideWindow:    true,
	}
	if logPath != "" {
		logFile, err := openUpdateRestartLog(logPath)
		if err != nil {
			if logger != nil {
				logger.Warn("无法打开更新重启辅助日志文件，将继续启动辅助进程", "path", logPath, "error", err)
			}
		} else {
			defer logFile.Close()
			cmd.Stdout = logFile
			cmd.Stderr = logFile
		}
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	if cmd.Process != nil {
		_ = cmd.Process.Release()
	}
	return nil
}

type clientService struct {
	opts         clientOptions
	executable   string
	execErr      error
	runSessionFn func(ctx context.Context, cancel context.CancelFunc, opts clientOptions, executable string, execErr error, isService bool, serviceName string, readyCh chan<- struct{}) error
}

func (s *clientService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{
		State:      svc.StartPending,
		CheckPoint: 1,
		WaitHint:   servicePendingWaitHintMS,
	}

	serviceName := updater.WindowsClientServiceName
	if len(args) > 0 && strings.TrimSpace(args[0]) != "" {
		serviceName = args[0]
	}

	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runFn := s.runSessionFn
	if runFn == nil {
		runFn = runClientSession
	}

	errCh := make(chan error, 1)
	readyCh := make(chan struct{})
	go func() {
		errCh <- runFn(runCtx, cancel, s.opts, s.executable, s.execErr, true, serviceName, readyCh)
	}()

	select {
	case <-readyCh:
		changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}
	case err := <-errCh:
		if err != nil {
			return false, 1
		}
		return false, 0
	}

	for {
		select {
		case err := <-errCh:
			changes <- svc.Status{
				State:      svc.StopPending,
				CheckPoint: 1,
				WaitHint:   servicePendingWaitHintMS,
			}
			if err != nil {
				return false, 1
			}
			return false, 0
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				checkPoint := uint32(1)
				changes <- svc.Status{
					State:      svc.StopPending,
					CheckPoint: checkPoint,
					WaitHint:   servicePendingWaitHintMS,
				}
				cancel()
				ticker := time.NewTicker(serviceStopCheckPointInterval)
				defer ticker.Stop()
				for {
					select {
					case err := <-errCh:
						if err != nil {
							return false, 1
						}
						return false, 0
					case <-ticker.C:
						checkPoint++
						changes <- svc.Status{
							State:      svc.StopPending,
							CheckPoint: checkPoint,
							WaitHint:   servicePendingWaitHintMS,
						}
					}
				}
			}
		}
	}
}
