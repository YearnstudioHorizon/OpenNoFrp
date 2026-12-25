//go:build windows

package updater

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

var (
	windowsServiceStopTimeout      = 15 * time.Second
	windowsServiceStartTimeout     = 15 * time.Second
	windowsServicePollInterval     = 250 * time.Millisecond
	windowsServiceHealthChecks     = 12 // 12 * 500ms = 6 seconds
	windowsServiceHealthTick       = 500 * time.Millisecond
	windowsServiceRestoreAttempts  = 5
	windowsServiceRestoreRetryWait = 200 * time.Millisecond
	windowsServiceRestoreFn        = RestorePrevious
)

type windowsServiceHandle interface {
	Query() (svc.Status, error)
	Control(c svc.Cmd) (svc.Status, error)
	Start(args ...string) error
	Config() (mgr.Config, error)
	Close() error
}

func maybeRestartInstalledService(ctx context.Context, component, execPath string) (bool, error) {
	serviceName := WindowsServiceName(component)
	if serviceName == "" {
		return false, nil
	}
	managed, err := isManagedWindowsServiceRunning(serviceName, execPath)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return false, nil
		}
		return false, err
	}
	if !managed {
		return false, nil
	}
	return true, RestartWindowsService(ctx, serviceName, execPath)
}

func isManagedWindowsServiceRunning(serviceName, execPath string) (bool, error) {
	m, err := mgr.Connect()
	if err != nil {
		return false, err
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	if err != nil {
		return false, err
	}
	defer s.Close()

	return isManagedWindowsServiceHandleRunning(s, execPath)
}

func isManagedWindowsServiceHandleRunning(s windowsServiceHandle, execPath string) (bool, error) {
	cfg, err := s.Config()
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return false, nil
		}
		return false, fmt.Errorf("query Windows service config: %w", err)
	}
	svcExe := extractWindowsServiceExecutable(cfg.BinaryPathName)
	if svcExe == "" || !sameWindowsPath(svcExe, execPath) {
		return false, nil
	}

	status, err := s.Query()
	if err != nil {
		return false, err
	}
	return status.State == svc.Running || status.State == svc.StartPending, nil
}

// RestartWindowsService stops a Windows SCM service, starts the newly
// installed executable, and monitors its PID stability for 6 seconds.
// If any step fails, it stops the service, restores execPath from execPath+".bak",
// restarts the previous version, and returns an error describing the rollback.
func RestartWindowsService(ctx context.Context, serviceName, execPath string) error {
	if strings.TrimSpace(serviceName) == "" {
		return errors.New("windows service name is empty")
	}

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect Windows SCM: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("open Windows service %s: %w", serviceName, err)
	}
	defer s.Close()

	return restartWindowsServiceHandle(ctx, s, serviceName, execPath)
}

func restartWindowsServiceHandle(ctx context.Context, s windowsServiceHandle, serviceName, execPath string) error {
	healthBudget := windowsServiceStopTimeout + windowsServiceStartTimeout +
		time.Duration(windowsServiceHealthChecks)*windowsServiceHealthTick + 5*time.Second
	healthCtx, cancelHealth := context.WithTimeout(context.WithoutCancel(ctx), healthBudget)
	defer cancelHealth()

	check := func() error {
		if err := stopWindowsService(healthCtx, s, serviceName, windowsServiceStopTimeout); err != nil {
			return err
		}
		pid, err := startWindowsService(healthCtx, s, serviceName, windowsServiceStartTimeout)
		if err != nil {
			return err
		}
		return verifyWindowsServiceHealth(healthCtx, s, serviceName, pid)
	}

	if err := check(); err != nil {
		rollbackBudget := windowsServiceStopTimeout + windowsServiceStartTimeout +
			time.Duration(windowsServiceRestoreAttempts)*windowsServiceRestoreRetryWait + 5*time.Second
		rollbackCtx, cancelRollback := context.WithTimeout(context.WithoutCancel(ctx), rollbackBudget)
		defer cancelRollback()

		if stopErr := stopWindowsServiceForRollback(rollbackCtx, s, serviceName, windowsServiceStopTimeout); stopErr != nil {
			return errors.Join(err, fmt.Errorf("rollback stop %s: %w", serviceName, stopErr))
		}
		if execPath == "" {
			cfg, cfgErr := s.Config()
			if cfgErr != nil {
				return errors.Join(err, fmt.Errorf("rollback query service %s config: %w", serviceName, cfgErr))
			}
			execPath = extractWindowsServiceExecutable(cfg.BinaryPathName)
			if execPath == "" {
				return errors.Join(err, fmt.Errorf("rollback resolve service %s executable: empty binary path", serviceName))
			}
		}
		if rollbackErr := restoreWindowsServiceExecutable(rollbackCtx, s, serviceName, execPath); rollbackErr != nil {
			return errors.Join(err, fmt.Errorf("rollback restore previous executable: %w", rollbackErr))
		}
		if _, restartErr := startWindowsService(rollbackCtx, s, serviceName, windowsServiceStartTimeout); restartErr != nil {
			return errors.Join(err, fmt.Errorf("rollback restart %s: %w", serviceName, restartErr))
		}
		return fmt.Errorf("previous executable restored and service %s restarted: %w", serviceName, err)
	}
	return nil
}

// stopWindowsServiceForRollback stops the service and confirms via a follow-up
// poll that SCM auto-recovery did not immediately relaunch it before rolling
// back the binary on disk.
func stopWindowsServiceForRollback(ctx context.Context, s windowsServiceHandle, serviceName string, timeout time.Duration) error {
	stopCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	for {
		if err := stopWindowsService(stopCtx, s, serviceName, timeout); err != nil {
			return err
		}
		timer := time.NewTimer(windowsServicePollInterval)
		select {
		case <-stopCtx.Done():
			timer.Stop()
			return fmt.Errorf("timed out confirming service %s stopped for rollback: %w", serviceName, stopCtx.Err())
		case <-timer.C:
		}
		status, err := s.Query()
		if err != nil {
			return fmt.Errorf("confirm service %s stopped before rollback: %w", serviceName, err)
		}
		if status.State == svc.Stopped {
			return nil
		}
	}
}

func restoreWindowsServiceExecutable(ctx context.Context, s windowsServiceHandle, serviceName, execPath string) error {
	attempts := windowsServiceRestoreAttempts
	if attempts < 1 {
		attempts = 1
	}
	var lastErr error
	for i := 0; i < attempts; i++ {
		if err := windowsServiceRestoreFn(execPath); err == nil {
			return nil
		} else {
			lastErr = err
		}
		if i+1 == attempts {
			break
		}
		if status, qErr := s.Query(); qErr == nil && status.State != svc.Stopped {
			_ = stopWindowsService(ctx, s, serviceName, windowsServiceStopTimeout)
		}
		timer := time.NewTimer(windowsServiceRestoreRetryWait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.Join(lastErr, ctx.Err())
		case <-timer.C:
		}
	}
	return lastErr
}

func stopWindowsService(ctx context.Context, s windowsServiceHandle, serviceName string, timeout time.Duration) error {
	stopCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stopSent := false
	var stopSentPID uint32
	ticker := time.NewTicker(windowsServicePollInterval)
	defer ticker.Stop()

	for {
		status, err := s.Query()
		if err != nil {
			return fmt.Errorf("query service %s state: %w", serviceName, err)
		}
		switch status.State {
		case svc.Stopped:
			return nil
		case svc.StopPending:
			stopSent = true
		case svc.StartPending, svc.ContinuePending, svc.PausePending:
			// Service is in a transitional state (possibly SCM auto-restarting);
			// clear stopSent so we issue Stop once it transitions to Running.
			stopSent = false
			stopSentPID = 0
		default:
			if !stopSent || (status.ProcessId != 0 && stopSentPID != 0 && status.ProcessId != stopSentPID) {
				if _, err := s.Control(svc.Stop); err != nil {
					if errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
						return nil
					}
					if !errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
						return fmt.Errorf("send stop to service %s: %w", serviceName, err)
					}
				} else {
					stopSent = true
					stopSentPID = status.ProcessId
				}
			}
		}

		select {
		case <-stopCtx.Done():
			return fmt.Errorf("timed out waiting for service %s to stop (last state=%d): %w", serviceName, status.State, stopCtx.Err())
		case <-ticker.C:
		}
	}
}

func startWindowsService(ctx context.Context, s windowsServiceHandle, serviceName string, timeout time.Duration) (uint32, error) {
	if err := s.Start(); err != nil {
		// SCM 2-second auto-recovery may have already started the service; treat
		// ERROR_SERVICE_ALREADY_RUNNING (1056) as started and query its PID below.
		if !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return 0, fmt.Errorf("start service %s: %w", serviceName, err)
		}
	}

	startCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ticker := time.NewTicker(windowsServicePollInterval)
	defer ticker.Stop()

	stoppedObservations := 0
	for {
		status, err := s.Query()
		if err != nil {
			return 0, fmt.Errorf("query service %s startup state: %w", serviceName, err)
		}
		switch status.State {
		case svc.Running:
			if status.ProcessId != 0 {
				return status.ProcessId, nil
			}
		case svc.Stopped:
			stoppedObservations++
			if stoppedObservations >= 2 {
				return 0, fmt.Errorf("service %s stopped unexpectedly during startup (win32_exit=%d, service_exit=%d)",
					serviceName, status.Win32ExitCode, status.ServiceSpecificExitCode)
			}
		}

		select {
		case <-startCtx.Done():
			return 0, fmt.Errorf("timed out waiting for service %s to enter running state (last state=%d): %w",
				serviceName, status.State, startCtx.Err())
		case <-ticker.C:
		}
	}
}

func verifyWindowsServiceHealth(ctx context.Context, s windowsServiceHandle, serviceName string, initialPID uint32) error {
	if initialPID == 0 {
		return fmt.Errorf("service %s reported invalid PID 0", serviceName)
	}
	ticker := time.NewTicker(windowsServiceHealthTick)
	defer ticker.Stop()

	for i := 0; i < windowsServiceHealthChecks; i++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
		status, err := s.Query()
		if err != nil {
			return fmt.Errorf("health check query service %s: %w", serviceName, err)
		}
		if status.State != svc.Running || status.ProcessId == 0 || status.ProcessId != initialPID {
			return fmt.Errorf("service %s did not remain healthy after update (state=%d, pid=%d, expected_pid=%d)",
				serviceName, status.State, status.ProcessId, initialPID)
		}
	}
	return nil
}

func extractWindowsServiceExecutable(binaryPathName string) string {
	s := strings.TrimSpace(binaryPathName)
	if s == "" {
		return ""
	}
	if s[0] == '"' {
		if end := strings.IndexByte(s[1:], '"'); end >= 0 {
			return s[1 : 1+end]
		}
		return strings.Trim(s, `"`)
	}
	lower := strings.ToLower(s)
	offset := 0
	for {
		idx := strings.Index(lower[offset:], ".exe")
		if idx < 0 {
			break
		}
		end := offset + idx + len(".exe")
		if end == len(s) || s[end] == ' ' || s[end] == '\t' {
			return s[:end]
		}
		offset = end
	}
	if fields := strings.Fields(s); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

func sameWindowsPath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	cleanA := filepath.Clean(a)
	cleanB := filepath.Clean(b)
	if evalA, err := filepath.EvalSymlinks(cleanA); err == nil {
		cleanA = evalA
	}
	if evalB, err := filepath.EvalSymlinks(cleanB); err == nil {
		cleanB = evalB
	}
	return strings.EqualFold(cleanA, cleanB)
}
