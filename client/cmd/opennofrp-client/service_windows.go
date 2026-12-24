//go:build windows

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"opennofrp/client/internal/config"
	"opennofrp/pkg/updater"
)

const (
	windowsServiceDisplayName = "OpenNoFrp Client"
	windowsServiceDescription = "OpenNoFrp 内网穿透客户端服务"
	serviceControlTimeout     = 15 * time.Second
	servicePollInterval       = 250 * time.Millisecond
)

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

func installWindowsService(cmd serviceCommand) error {
	execPath, err := resolveExecutable()
	if err != nil {
		return fmt.Errorf("解析当前可执行文件路径失败: %w", err)
	}
	cfgPath := cmd.ConfigPath
	if cfgPath == "" {
		cfgPath = config.DefaultConfigPath()
	}
	if abs, err := filepath.Abs(cfgPath); err == nil {
		cfgPath = abs
	}
	stateDir := cmd.StateDir
	if stateDir == "" {
		stateDir = config.DefaultStateDir()
	}
	if abs, err := filepath.Abs(stateDir); err == nil {
		stateDir = abs
	}

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("连接 Windows 服务管理器失败（请以管理员身份运行）: %w", err)
	}
	defer m.Disconnect()

	if existing, err := m.OpenService(cmd.Name); err == nil {
		_ = existing.Close()
		return fmt.Errorf("服务 %s 已存在，如需重新安装请先执行 service uninstall", cmd.Name)
	}

	s, err := m.CreateService(
		cmd.Name,
		execPath,
		mgr.Config{
			DisplayName: windowsServiceDisplayName,
			Description: windowsServiceDescription,
			StartType:   mgr.StartAutomatic,
		},
		"-c", cfgPath,
		"-state-dir", stateDir,
	)
	if err != nil {
		return fmt.Errorf("创建 Windows 服务 %s 失败: %w", cmd.Name, err)
	}
	defer s.Close()

	recoveryActions := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
	}
	if err := s.SetRecoveryActions(recoveryActions, 86400); err != nil {
		return fmt.Errorf("配置服务 %s 失败自动恢复策略失败: %w", cmd.Name, err)
	}
	_ = s.SetRecoveryActionsOnNonCrashFailures(true)

	fmt.Printf("已安装 Windows 服务 %s (%s)\n  可执行文件: %s\n  配置文件: %s\n  状态目录: %s\n",
		cmd.Name, windowsServiceDisplayName, execPath, cfgPath, stateDir)
	return nil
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

func statusWindowsServiceCmd(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("连接 Windows 服务管理器失败: %w", err)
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

func spawnServiceRestartHelper(executable, serviceName string) error {
	cmd := exec.Command(executable, "_restart-service", "-name", serviceName, "-exe", executable)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS,
		HideWindow:    true,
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
	opts       clientOptions
	executable string
	execErr    error
}

func (s *clientService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	serviceName := updater.WindowsClientServiceName
	if len(args) > 0 && strings.TrimSpace(args[0]) != "" {
		serviceName = args[0]
	}

	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	readyCh := make(chan struct{})
	go func() {
		errCh <- runClientSession(runCtx, cancel, s.opts, s.executable, s.execErr, true, serviceName, readyCh)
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
			changes <- svc.Status{State: svc.StopPending}
			if err != nil {
				return false, 1
			}
			return false, 0
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				err := <-errCh
				if err != nil {
					return false, 1
				}
				return false, 0
			}
		}
	}
}
