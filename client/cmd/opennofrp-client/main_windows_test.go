//go:build windows

package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"opennofrp/client/internal/config"
	"opennofrp/pkg/updater"
)

func TestInitConfigBackslashPath(t *testing.T) {
	base := t.TempDir()
	cfgPath := base + `\nested\subdir\client.toml`

	if err := initConfigFile(cfgPath); err != nil {
		t.Fatalf("initConfigFile(%q) failed: %v", cfgPath, err)
	}

	// Refuses to overwrite existing config.
	if err := initConfigFile(cfgPath); err == nil {
		t.Fatalf("initConfigFile(%q) should fail when file already exists", cfgPath)
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load(%q) failed: %v", cfgPath, err)
	}
	if cfg.Server.Addr != "YOUR_SERVER_IP" || cfg.Server.Port != 17000 {
		t.Fatalf("unexpected loaded example config: %+v", cfg.Server)
	}

	// Verify NTFS DACL was restricted by winsec.RestrictFile.
	sd, err := windows.GetNamedSecurityInfo(cfgPath, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%q) failed: %v", cfgPath, err)
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("sd.Control(%q) failed: %v", cfgPath, err)
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("expected protected DACL on %q, got control=%#x sddl=%s", cfgPath, ctrl, sd.String())
	}
}

func TestParseServiceCommand(t *testing.T) {
	t.Setenv("ProgramData", `D:\TestProgramData`)

	t.Run("install defaults", func(t *testing.T) {
		cmd, err := parseServiceCommand([]string{"install"})
		if err != nil {
			t.Fatalf("parseServiceCommand(install) failed: %v", err)
		}
		if cmd.Action != "install" || cmd.Name != updater.WindowsClientServiceName {
			t.Fatalf("unexpected command: %+v", cmd)
		}
		if want := `D:\TestProgramData\OpenNoFrp\client\client.toml`; cmd.ConfigPath != want {
			t.Fatalf("ConfigPath = %q, want %q", cmd.ConfigPath, want)
		}
		if want := `D:\TestProgramData\OpenNoFrp\client`; cmd.StateDir != want {
			t.Fatalf("StateDir = %q, want %q", cmd.StateDir, want)
		}
	})

	t.Run("install custom flags", func(t *testing.T) {
		cmd, err := parseServiceCommand([]string{
			"install",
			"-name", "CustomClientSvc",
			"-c", `D:\cfg\my.toml`,
			"-state-dir", `D:\state\client`,
		})
		if err != nil {
			t.Fatalf("parseServiceCommand(install custom) failed: %v", err)
		}
		if cmd.Name != "CustomClientSvc" || cmd.ConfigPath != `D:\cfg\my.toml` || cmd.StateDir != `D:\state\client` {
			t.Fatalf("unexpected custom install command: %+v", cmd)
		}
	})

	for _, action := range []string{"uninstall", "start", "stop", "status"} {
		t.Run(action, func(t *testing.T) {
			cmd, err := parseServiceCommand([]string{action, "-name", "MySvc"})
			if err != nil {
				t.Fatalf("parseServiceCommand(%s) failed: %v", action, err)
			}
			if cmd.Action != action || cmd.Name != "MySvc" {
				t.Fatalf("unexpected command: %+v", cmd)
			}
		})
	}

	invalidCases := [][]string{
		nil,
		{"unknown"},
		{"install", "extra-arg"},
		{"status", "-name", ""},
		{"start", "-bad-flag"},
		{"stop", "-c", `D:\cfg\client.toml`},
	}
	for _, args := range invalidCases {
		if cmd, err := parseServiceCommand(args); err == nil {
			t.Fatalf("parseServiceCommand(%v) unexpectedly succeeded: %+v", args, cmd)
		}
	}
}

func TestOpenLoggerServiceAndForegroundDefaults(t *testing.T) {
	programData := t.TempDir()
	t.Setenv("ProgramData", programData)
	defaultLogPath := filepath.Join(programData, "OpenNoFrp", "client", "logs", "client.log")

	t.Run("service mode with empty stateDir falls back to ProgramData log file", func(t *testing.T) {
		cfg := &config.Config{Log: config.LogConfig{Level: "info", File: ""}}
		logger, closer, err := openLogger(cfg, "", true)
		if err != nil {
			t.Fatalf("openLogger(service) failed: %v", err)
		}
		logger.Info("service-default-log-entry", "k", "v")
		if err := closer.Close(); err != nil {
			t.Fatalf("closer.Close failed: %v", err)
		}

		data, err := os.ReadFile(defaultLogPath)
		if err != nil {
			t.Fatalf("expected service log file at %q: %v", defaultLogPath, err)
		}
		if !strings.Contains(string(data), "service-default-log-entry") {
			t.Fatalf("log file missing expected entry: %q", string(data))
		}
	})

	t.Run("service mode derives log and bootstrap error log from custom non-C stateDir", func(t *testing.T) {
		customStateDir := filepath.Join(t.TempDir(), "custom-state")
		unusedProgramData := filepath.Join(t.TempDir(), "unused-programdata")
		t.Setenv("ProgramData", unusedProgramData)

		wantLogPath := filepath.Join(customStateDir, "logs", "client.log")
		wantRestartLogPath := filepath.Join(customStateDir, "logs", "update-restart.log")
		if got := defaultServiceLogFile(customStateDir); got != wantLogPath {
			t.Fatalf("defaultServiceLogFile(%q) = %q, want %q", customStateDir, got, wantLogPath)
		}
		if got := updateRestartLogFile(customStateDir); got != wantRestartLogPath {
			t.Fatalf("updateRestartLogFile(%q) = %q, want %q", customStateDir, got, wantRestartLogPath)
		}

		cfg := &config.Config{Log: config.LogConfig{Level: "info", File: ""}}
		logger, closer, err := openLogger(cfg, customStateDir, true)
		if err != nil {
			t.Fatalf("openLogger(custom stateDir) failed: %v", err)
		}
		logger.Info("custom-statedir-service-log")
		if err := closer.Close(); err != nil {
			t.Fatalf("closer.Close failed: %v", err)
		}

		logBootstrapError(true, customStateDir, "bootstrap failure probe", errors.New("boom"))

		data, err := os.ReadFile(wantLogPath)
		if err != nil {
			t.Fatalf("expected stateDir-derived log file at %q: %v", wantLogPath, err)
		}
		if !strings.Contains(string(data), "custom-statedir-service-log") {
			t.Fatalf("stateDir log missing service entry: %q", string(data))
		}
		if !strings.Contains(string(data), "bootstrap failure probe") {
			t.Fatalf("stateDir log missing bootstrap error entry: %q", string(data))
		}

		unusedLog := filepath.Join(unusedProgramData, "OpenNoFrp", "client", "logs", "client.log")
		if _, err := os.Stat(unusedLog); !os.IsNotExist(err) {
			t.Fatalf("ProgramData log %q must not be created when -state-dir is set", unusedLog)
		}
	})

	t.Run("foreground mode with empty log file does not write default file", func(t *testing.T) {
		fgProgramData := t.TempDir()
		t.Setenv("ProgramData", fgProgramData)
		fgDefaultLog := filepath.Join(fgProgramData, "OpenNoFrp", "client", "logs", "client.log")

		cfg := &config.Config{Log: config.LogConfig{Level: "warn", File: ""}}
		logger, closer, err := openLogger(cfg, fgProgramData, false)
		if err != nil {
			t.Fatalf("openLogger(foreground) failed: %v", err)
		}
		if logger == nil || closer == nil {
			t.Fatalf("openLogger(foreground) returned nil logger or closer")
		}
		if err := closer.Close(); err != nil {
			t.Fatalf("closer.Close failed: %v", err)
		}
		if _, err := os.Stat(fgDefaultLog); !os.IsNotExist(err) {
			t.Fatalf("foreground mode should not create %q, stat err = %v", fgDefaultLog, err)
		}
	})

	t.Run("explicit log file honored in both modes", func(t *testing.T) {
		customPath := filepath.Join(t.TempDir(), "custom", "client.log")
		cfg := &config.Config{Log: config.LogConfig{Level: "debug", File: customPath}}
		logger, closer, err := openLogger(cfg, t.TempDir(), false)
		if err != nil {
			t.Fatalf("openLogger(explicit) failed: %v", err)
		}
		logger.Debug("explicit-log-entry")
		if err := closer.Close(); err != nil {
			t.Fatalf("closer.Close failed: %v", err)
		}
		data, err := os.ReadFile(customPath)
		if err != nil {
			t.Fatalf("expected explicit log file %q: %v", customPath, err)
		}
		if !strings.Contains(string(data), "explicit-log-entry") {
			t.Fatalf("explicit log missing expected entry: %q", string(data))
		}
	})
}

func TestParseClientOptionsAndServiceStateLabels(t *testing.T) {
	t.Setenv("ProgramData", `D:\OptsData`)
	opts, err := parseClientOptions(nil)
	if err != nil {
		t.Fatalf("parseClientOptions(nil) failed: %v", err)
	}
	if opts.configPath != `D:\OptsData\OpenNoFrp\client\client.toml` || opts.stateDir != `D:\OptsData\OpenNoFrp\client` {
		t.Fatalf("unexpected default options: %+v", opts)
	}

	opts, err = parseClientOptions([]string{"-c", `D:\a\client.toml`, "-state-dir", `D:\a\state`})
	if err != nil {
		t.Fatalf("parseClientOptions(custom) failed: %v", err)
	}
	if opts.configPath != `D:\a\client.toml` || opts.stateDir != `D:\a\state` {
		t.Fatalf("unexpected custom options: %+v", opts)
	}

	if got := formatServiceState(svc.Running); got != "running" {
		t.Fatalf("formatServiceState(Running) = %q, want running", got)
	}
	if got := formatServiceState(svc.Stopped); got != "stopped" {
		t.Fatalf("formatServiceState(Stopped) = %q, want stopped", got)
	}
}

func testHasProtectedDACL(t *testing.T, path string) bool {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%q) failed: %v", path, err)
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("sd.Control(%q) failed: %v", path, err)
	}
	return ctrl&windows.SE_DACL_PROTECTED != 0
}

func TestEnsureStateDirRestrictsOnlyNewDirectory(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	existing := t.TempDir()
	protectedBefore := testHasProtectedDACL(t, existing)
	ensureStateDir(existing, logger)
	if got := testHasProtectedDACL(t, existing); got != protectedBefore {
		t.Fatalf("existing stateDir protected DACL changed from %v to %v", protectedBefore, got)
	}

	fresh := filepath.Join(existing, "fresh-state-dir")
	ensureStateDir(fresh, logger)
	if !testHasProtectedDACL(t, fresh) {
		t.Fatalf("newly created stateDir %q must have protected DACL", fresh)
	}
}

type fakeManagedService struct {
	cfg            mgr.Config
	updateCalled   bool
	updatedCfg     mgr.Config
	recoveryCalled bool
	recoveryErr    error
	nonCrashSet    bool
	deleteCalled   bool
	closed         bool
}

func (f *fakeManagedService) Config() (mgr.Config, error) { return f.cfg, nil }
func (f *fakeManagedService) UpdateConfig(c mgr.Config) error {
	f.updateCalled = true
	f.updatedCfg = c
	f.cfg = c
	return nil
}
func (f *fakeManagedService) SetRecoveryActions([]mgr.RecoveryAction, uint32) error {
	f.recoveryCalled = true
	return f.recoveryErr
}
func (f *fakeManagedService) SetRecoveryActionsOnNonCrashFailures(flag bool) error {
	f.nonCrashSet = flag
	return nil
}
func (f *fakeManagedService) Delete() error { f.deleteCalled = true; return nil }
func (f *fakeManagedService) Close() error  { f.closed = true; return nil }

type fakeServiceManager struct {
	openSvc    *fakeManagedService
	openErr    error
	createSvc  *fakeManagedService
	createErr  error
	createArgs []string
	createCall int
}

func (m *fakeServiceManager) OpenService(string) (managedService, error) {
	if m.openErr != nil {
		return nil, m.openErr
	}
	return m.openSvc, nil
}

func (m *fakeServiceManager) CreateService(_ string, _ string, c mgr.Config, args ...string) (managedService, error) {
	m.createCall++
	m.createArgs = append([]string(nil), args...)
	if m.createErr != nil {
		return nil, m.createErr
	}
	m.createSvc.cfg = c
	return m.createSvc, nil
}

func TestInstallWindowsServiceIdempotentUpdateAndRollback(t *testing.T) {
	cmd := serviceCommand{
		Action:     "install",
		Name:       "OpenNoFrpClient",
		ConfigPath: `D:\OpenNoFrp\client.toml`,
		StateDir:   `D:\OpenNoFrp\state dir`,
	}
	execPath := `D:\OpenNoFrp\opennofrp-client.exe`

	t.Run("updates existing service config and refreshes recovery", func(t *testing.T) {
		existing := &fakeManagedService{
			cfg: mgr.Config{
				ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
				ErrorControl:     mgr.ErrorNormal,
				ServiceStartName: "LocalSystem",
				BinaryPathName:   `"D:\old\opennofrp-client.exe" -c D:\old\client.toml`,
			},
		}
		fm := &fakeServiceManager{openSvc: existing}

		updated, _, _, err := installWindowsServiceWithMgr(fm, cmd, execPath)
		if err != nil {
			t.Fatalf("installWindowsServiceWithMgr(existing) failed: %v", err)
		}
		if !updated {
			t.Fatal("expected updated=true for existing service")
		}
		if fm.createCall != 0 {
			t.Fatalf("CreateService called %d times for existing service, want 0", fm.createCall)
		}
		if !existing.updateCalled || !existing.recoveryCalled || !existing.nonCrashSet {
			t.Fatalf("expected UpdateConfig/SetRecoveryActions/SetRecoveryActionsOnNonCrashFailures all called: %+v", existing)
		}
		if existing.deleteCalled {
			t.Fatal("Delete must not be called on existing service")
		}
		wantBin := `"D:\OpenNoFrp\opennofrp-client.exe" -c D:\OpenNoFrp\client.toml -state-dir "D:\OpenNoFrp\state dir"`
		if existing.updatedCfg.BinaryPathName != wantBin {
			t.Fatalf("updated BinaryPathName = %q, want %q", existing.updatedCfg.BinaryPathName, wantBin)
		}
		if existing.updatedCfg.DisplayName != windowsServiceDisplayName || existing.updatedCfg.StartType != mgr.StartAutomatic {
			t.Fatalf("unexpected updated config metadata: %+v", existing.updatedCfg)
		}
		if existing.updatedCfg.ServiceStartName != "" || existing.updatedCfg.Password != "" {
			t.Fatalf("expected ServiceStartName and Password cleared to preserve existing logon account")
		}
	})

	t.Run("deletes newly created service if SetRecoveryActions fails", func(t *testing.T) {
		created := &fakeManagedService{recoveryErr: errors.New("recovery failed")}
		fm := &fakeServiceManager{
			openErr:   windows.ERROR_SERVICE_DOES_NOT_EXIST,
			createSvc: created,
		}

		_, _, _, err := installWindowsServiceWithMgr(fm, cmd, execPath)
		if err == nil {
			t.Fatal("expected error when SetRecoveryActions fails")
		}
		if fm.createCall != 1 {
			t.Fatalf("CreateService called %d times, want 1", fm.createCall)
		}
		if !created.deleteCalled {
			t.Fatal("expected newly created half-installed service to be deleted on SetRecoveryActions failure")
		}
	})

	t.Run("does not delete existing service if SetRecoveryActions fails", func(t *testing.T) {
		existing := &fakeManagedService{
			cfg:         mgr.Config{ServiceType: windows.SERVICE_WIN32_OWN_PROCESS},
			recoveryErr: errors.New("recovery failed"),
		}
		fm := &fakeServiceManager{openSvc: existing}

		if _, _, _, err := installWindowsServiceWithMgr(fm, cmd, execPath); err == nil {
			t.Fatal("expected error when SetRecoveryActions fails")
		}
		if existing.deleteCalled {
			t.Fatal("must not delete pre-existing service when SetRecoveryActions fails")
		}
	})
}

func TestQueryWindowsServiceStatusReadOnlyNoAdminRequired(t *testing.T) {
	// Querying a nonexistent service via SC_MANAGER_CONNECT + SERVICE_QUERY_STATUS
	// should reach SCM without ERROR_ACCESS_DENIED even as a standard user.
	_, err := queryWindowsServiceStatusReadOnly("OpenNoFrp-NonExistent-Status-Probe-9f8e")
	if err == nil {
		t.Fatal("expected error for nonexistent service")
	}
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("read-only status query failed with ACCESS_DENIED: %v", err)
	}
	if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		t.Fatalf("expected ERROR_SERVICE_DOES_NOT_EXIST, got: %v", err)
	}
}

func TestRestartForegroundProcessRollbackPreservesActiveState(t *testing.T) {
	t.Run("start failure rolls back without invoking onStarted", func(t *testing.T) {
		var restoredPath string
		onStartedCalled := false

		err := restartForegroundProcess(
			`D:\OpenNoFrp\opennofrp-client.exe`,
			[]string{"-c", `D:\OpenNoFrp\client.toml`},
			func(*exec.Cmd) error { return errors.New("bad image") },
			func(p string) error { restoredPath = p; return nil },
			func() { onStartedCalled = true },
		)
		if err == nil {
			t.Fatal("expected restart error when cmd.Start fails")
		}
		if restoredPath != `D:\OpenNoFrp\opennofrp-client.exe` {
			t.Fatalf("restoreFn path = %q, want executable path", restoredPath)
		}
		if onStartedCalled {
			t.Fatal("onStarted (closeRules/cancel) must NOT be called when cmd.Start fails")
		}
	})

	t.Run("start success invokes onStarted without rollback", func(t *testing.T) {
		restoreCalled := false
		onStartedCalled := false

		err := restartForegroundProcess(
			`D:\OpenNoFrp\opennofrp-client.exe`,
			[]string{"-c", `D:\OpenNoFrp\client.toml`},
			func(*exec.Cmd) error { return nil },
			func(string) error { restoreCalled = true; return nil },
			func() { onStartedCalled = true },
		)
		if err != nil {
			t.Fatalf("restartForegroundProcess unexpected error: %v", err)
		}
		if restoreCalled {
			t.Fatal("restoreFn must not be called when cmd.Start succeeds")
		}
		if !onStartedCalled {
			t.Fatal("onStarted must be called when cmd.Start succeeds")
		}
	})
}

func TestClientServiceExecuteReportsPendingWaitHintAndCheckPoint(t *testing.T) {
	s := &clientService{
		runSessionFn: func(ctx context.Context, _ context.CancelFunc, _ clientOptions, _ string, _ error, _ bool, _ string, readyCh chan<- struct{}) error {
			close(readyCh)
			<-ctx.Done()
			return nil
		},
	}

	reqCh := make(chan svc.ChangeRequest, 2)
	changes := make(chan svc.Status, 8)
	done := make(chan uint32, 1)
	go func() {
		_, code := s.Execute([]string{"OpenNoFrpClient"}, reqCh, changes)
		done <- code
	}()

	startStatus := <-changes
	if startStatus.State != svc.StartPending || startStatus.WaitHint != servicePendingWaitHintMS || startStatus.CheckPoint == 0 {
		t.Fatalf("unexpected StartPending status: %+v", startStatus)
	}
	runningStatus := <-changes
	if runningStatus.State != svc.Running {
		t.Fatalf("unexpected Running status: %+v", runningStatus)
	}

	reqCh <- svc.ChangeRequest{Cmd: svc.Stop}
	stopStatus := <-changes
	if stopStatus.State != svc.StopPending || stopStatus.WaitHint != servicePendingWaitHintMS || stopStatus.CheckPoint == 0 {
		t.Fatalf("unexpected StopPending status: %+v", stopStatus)
	}

	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("Execute exit code = %d, want 0", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Execute did not exit after svc.Stop")
	}
}

func TestSpawnDetachedCommandRedirectsOutputToLogFile(t *testing.T) {
	stateDir := t.TempDir()
	logPath := updateRestartLogFile(stateDir)
	cmdExe := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	if _, err := os.Stat(cmdExe); err != nil {
		t.Skipf("cmd.exe not found at %s", cmdExe)
	}

	if err := spawnDetachedCommandWithLog(cmdExe, []string{"/c", "echo detached-helper-ok"}, logPath, nil); err != nil {
		t.Fatalf("spawnDetachedCommandWithLog failed: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		data, err := os.ReadFile(logPath)
		if err == nil && strings.Contains(string(data), "detached-helper-ok") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("detached helper output did not appear in %q (err=%v, data=%q)", logPath, err, string(data))
		}
		time.Sleep(50 * time.Millisecond)
	}
}
