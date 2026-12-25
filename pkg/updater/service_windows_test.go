//go:build windows

package updater

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

type fakeWindowsService struct {
	mu           sync.Mutex
	state        svc.State
	pid          uint32
	config       mgr.Config
	configErr    error
	stopCalls    int
	startCalls   int
	onControl    func(s *fakeWindowsService, c svc.Cmd) (svc.Status, error)
	onStart      func(s *fakeWindowsService, call int) error
	onQuery      func(s *fakeWindowsService, queryNum int) (svc.Status, error)
	queryCounter int
}

func (f *fakeWindowsService) Query() (svc.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queryCounter++
	if f.onQuery != nil {
		return f.onQuery(f, f.queryCounter)
	}
	return svc.Status{State: f.state, ProcessId: f.pid}, nil
}

func (f *fakeWindowsService) Control(c svc.Cmd) (svc.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c == svc.Stop {
		f.stopCalls++
	}
	if f.onControl != nil {
		return f.onControl(f, c)
	}
	if c == svc.Stop {
		f.state = svc.Stopped
		f.pid = 0
	}
	return svc.Status{State: f.state, ProcessId: f.pid}, nil
}

func (f *fakeWindowsService) Start(args ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.startCalls++
	if f.onStart != nil {
		return f.onStart(f, f.startCalls)
	}
	f.state = svc.Running
	f.pid = uint32(100 + f.startCalls*100)
	return nil
}

func (f *fakeWindowsService) Config() (mgr.Config, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.configErr != nil {
		return mgr.Config{}, f.configErr
	}
	return f.config, nil
}

func (f *fakeWindowsService) Close() error { return nil }

func withFastWindowsServiceTimings(t *testing.T) {
	t.Helper()
	oldStop := windowsServiceStopTimeout
	oldStart := windowsServiceStartTimeout
	oldPoll := windowsServicePollInterval
	oldChecks := windowsServiceHealthChecks
	oldTick := windowsServiceHealthTick
	oldRestoreWait := windowsServiceRestoreRetryWait

	windowsServiceStopTimeout = 2 * time.Second
	windowsServiceStartTimeout = 2 * time.Second
	windowsServicePollInterval = 5 * time.Millisecond
	windowsServiceHealthChecks = 12
	windowsServiceHealthTick = 5 * time.Millisecond
	windowsServiceRestoreRetryWait = 5 * time.Millisecond

	t.Cleanup(func() {
		windowsServiceStopTimeout = oldStop
		windowsServiceStartTimeout = oldStart
		windowsServicePollInterval = oldPoll
		windowsServiceHealthChecks = oldChecks
		windowsServiceHealthTick = oldTick
		windowsServiceRestoreRetryWait = oldRestoreWait
	})
}

func TestExtractWindowsServiceExecutable(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{`"C:\Program Files\OpenNoFrp\opennofrp-client.exe" -c "C:\ProgramData\OpenNoFrp\client.toml"`, `C:\Program Files\OpenNoFrp\opennofrp-client.exe`},
		{`"C:\Program Files\OpenNoFrp\opennofrp-server.exe"`, `C:\Program Files\OpenNoFrp\opennofrp-server.exe`},
		{`C:\Program Files\OpenNoFrp\opennofrp-client.exe -c C:\ProgramData\OpenNoFrp\client.toml`, `C:\Program Files\OpenNoFrp\opennofrp-client.exe`},
		{`C:\OpenNoFrp\opennofrp-client.exe`, `C:\OpenNoFrp\opennofrp-client.exe`},
		{`D:\bin\opennofrp-client -c foo.toml`, `D:\bin\opennofrp-client`},
		{``, ``},
	}
	for _, tc := range tests {
		if got := extractWindowsServiceExecutable(tc.in); got != tc.want {
			t.Errorf("extractWindowsServiceExecutable(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRestartWindowsServiceHandleHealthy(t *testing.T) {
	withFastWindowsServiceTimings(t)
	dir := t.TempDir()
	execPath := filepath.Join(dir, "opennofrp-client.exe")
	newBytes := []byte("MZ-new-healthy")
	oldBytes := []byte("MZ-old-backup")
	if err := os.WriteFile(execPath, newBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(execPath+".bak", oldBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	stopPendingRemaining := 1
	startPendingRemaining := 1
	fake := &fakeWindowsService{
		state: svc.Running,
		pid:   100,
		onControl: func(s *fakeWindowsService, c svc.Cmd) (svc.Status, error) {
			if c == svc.Stop {
				s.state = svc.StopPending
			}
			return svc.Status{State: s.state, ProcessId: s.pid}, nil
		},
		onStart: func(s *fakeWindowsService, call int) error {
			s.state = svc.StartPending
			s.pid = 0
			return nil
		},
		onQuery: func(s *fakeWindowsService, _ int) (svc.Status, error) {
			if s.state == svc.StopPending {
				if stopPendingRemaining > 0 {
					stopPendingRemaining--
				} else {
					s.state = svc.Stopped
					s.pid = 0
				}
			} else if s.state == svc.StartPending {
				if startPendingRemaining > 0 {
					startPendingRemaining--
				} else {
					s.state = svc.Running
					s.pid = 200
				}
			}
			return svc.Status{State: s.state, ProcessId: s.pid}, nil
		},
	}

	if err := restartWindowsServiceHandle(context.Background(), fake, WindowsClientServiceName, execPath); err != nil {
		t.Fatalf("expected healthy restart to succeed, got: %v", err)
	}
	if fake.stopCalls != 1 || fake.startCalls != 1 {
		t.Fatalf("expected 1 stop and 1 start, got stop=%d start=%d", fake.stopCalls, fake.startCalls)
	}
	got, err := os.ReadFile(execPath)
	if err != nil || !bytes.Equal(got, newBytes) {
		t.Fatalf("execPath should retain new binary; got %q err=%v", got, err)
	}
}

func TestRestartWindowsServiceHandleRollbackOnCrash(t *testing.T) {
	withFastWindowsServiceTimings(t)
	dir := t.TempDir()
	execPath := filepath.Join(dir, "opennofrp-client.exe")
	newBytes := []byte("MZ-new-broken")
	oldBytes := []byte("MZ-old-working")
	if err := os.WriteFile(execPath, newBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(execPath+".bak", oldBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	runningQueriesAfterFirstStart := 0
	fake := &fakeWindowsService{
		state: svc.Running,
		pid:   100,
		onQuery: func(s *fakeWindowsService, _ int) (svc.Status, error) {
			if s.startCalls == 1 && s.state == svc.Running {
				runningQueriesAfterFirstStart++
				if runningQueriesAfterFirstStart >= 4 {
					s.state = svc.Stopped
					s.pid = 0
				}
			}
			return svc.Status{State: s.state, ProcessId: s.pid}, nil
		},
	}

	err := restartWindowsServiceHandle(context.Background(), fake, WindowsClientServiceName, execPath)
	if err == nil {
		t.Fatal("expected error when updated service crashes during health check")
	}
	if !strings.Contains(err.Error(), "previous executable restored") {
		t.Fatalf("expected rollback status in error, got: %v", err)
	}
	if fake.startCalls != 2 {
		t.Fatalf("expected 2 starts (new + rollback), got %d", fake.startCalls)
	}
	got, readErr := os.ReadFile(execPath)
	if readErr != nil || !bytes.Equal(got, oldBytes) {
		t.Fatalf("expected execPath to be restored to oldBytes; got %q err=%v", got, readErr)
	}
}

func TestRestartWindowsServiceHandleRollbackOnPIDChange(t *testing.T) {
	withFastWindowsServiceTimings(t)
	dir := t.TempDir()
	execPath := filepath.Join(dir, "opennofrp-server.exe")
	if err := os.WriteFile(execPath, []byte("MZ-crash-loop"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(execPath+".bak", []byte("MZ-stable-prev"), 0o755); err != nil {
		t.Fatal(err)
	}

	runningChecks := 0
	fake := &fakeWindowsService{
		state: svc.Running,
		pid:   100,
		onQuery: func(s *fakeWindowsService, _ int) (svc.Status, error) {
			if s.startCalls == 1 && s.state == svc.Running {
				runningChecks++
				if runningChecks >= 3 {
					// Simulate crash + SCM automatic restart with a different PID.
					s.pid = 999
				}
			}
			return svc.Status{State: s.state, ProcessId: s.pid}, nil
		},
	}

	err := restartWindowsServiceHandle(context.Background(), fake, WindowsServerServiceName, execPath)
	if err == nil {
		t.Fatal("expected error when service PID changes during health check")
	}
	if !strings.Contains(err.Error(), "previous executable restored") {
		t.Fatalf("expected rollback message, got: %v", err)
	}
	got, readErr := os.ReadFile(execPath)
	if readErr != nil || string(got) != "MZ-stable-prev" {
		t.Fatalf("expected rollback to restore previous binary, got %q err=%v", got, readErr)
	}
}

func TestRestartWindowsServiceHandleRollbackOnStartError(t *testing.T) {
	withFastWindowsServiceTimings(t)
	dir := t.TempDir()
	execPath := filepath.Join(dir, "opennofrp-client.exe")
	if err := os.WriteFile(execPath, []byte("MZ-bad-start"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(execPath+".bak", []byte("MZ-good-prev"), 0o755); err != nil {
		t.Fatal(err)
	}

	fake := &fakeWindowsService{
		state: svc.Running,
		pid:   100,
		onStart: func(s *fakeWindowsService, call int) error {
			if call == 1 {
				return errors.New("simulated start failure")
			}
			s.state = svc.Running
			s.pid = 300
			return nil
		},
	}

	err := restartWindowsServiceHandle(context.Background(), fake, WindowsClientServiceName, execPath)
	if err == nil {
		t.Fatal("expected error on Start failure")
	}
	if !strings.Contains(err.Error(), "previous executable restored") {
		t.Fatalf("expected rollback status, got: %v", err)
	}
	got, readErr := os.ReadFile(execPath)
	if readErr != nil || string(got) != "MZ-good-prev" {
		t.Fatalf("expected restored previous binary, got %q err=%v", got, readErr)
	}
}

func TestStartWindowsServiceAlreadyRunningRace(t *testing.T) {
	withFastWindowsServiceTimings(t)
	dir := t.TempDir()
	execPath := filepath.Join(dir, "opennofrp-client.exe")
	if err := os.WriteFile(execPath, []byte("MZ-new"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(execPath+".bak", []byte("MZ-old"), 0o755); err != nil {
		t.Fatal(err)
	}

	fake := &fakeWindowsService{
		state: svc.Running,
		pid:   100,
		onStart: func(s *fakeWindowsService, _ int) error {
			// Simulate SCM 2-second auto-recovery having already started the service.
			s.state = svc.Running
			s.pid = 456
			return windows.ERROR_SERVICE_ALREADY_RUNNING
		},
	}

	if err := restartWindowsServiceHandle(context.Background(), fake, WindowsClientServiceName, execPath); err != nil {
		t.Fatalf("expected ERROR_SERVICE_ALREADY_RUNNING race to succeed by querying PID, got: %v", err)
	}
	if fake.startCalls != 1 {
		t.Fatalf("expected 1 start call, got %d", fake.startCalls)
	}
	got, err := os.ReadFile(execPath)
	if err != nil || string(got) != "MZ-new" {
		t.Fatalf("expected new executable to remain active, got %q err=%v", got, err)
	}
}

func TestRestartWindowsServiceHandleRollbackStopsSCMAutoRestartAndRetriesRestore(t *testing.T) {
	withFastWindowsServiceTimings(t)
	dir := t.TempDir()
	execPath := filepath.Join(dir, "opennofrp-client.exe")
	if err := os.WriteFile(execPath, []byte("MZ-new-crash"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(execPath+".bak", []byte("MZ-old-good"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Simulate transient restore lock twice before succeeding on 3rd attempt.
	oldRestoreFn := windowsServiceRestoreFn
	restoreAttempts := 0
	windowsServiceRestoreFn = func(path string) error {
		restoreAttempts++
		if restoreAttempts < 3 {
			return windows.ERROR_SHARING_VIOLATION
		}
		return RestorePrevious(path)
	}
	t.Cleanup(func() { windowsServiceRestoreFn = oldRestoreFn })

	autoRestartInjected := false
	fake := &fakeWindowsService{
		state: svc.Running,
		pid:   100,
		onStart: func(s *fakeWindowsService, call int) error {
			if call == 1 {
				// First start fails; leave state Stopped initially.
				s.state = svc.Stopped
				s.pid = 0
				return errors.New("start failed")
			}
			s.state = svc.Running
			s.pid = 500
			return nil
		},
		onQuery: func(s *fakeWindowsService, _ int) (svc.Status, error) {
			// During rollback stop confirmation, simulate SCM 2s auto-restart popping the service back up once.
			if s.startCalls == 1 && !autoRestartInjected && s.state == svc.Stopped {
				autoRestartInjected = true
				s.state = svc.Running
				s.pid = 777
			}
			return svc.Status{State: s.state, ProcessId: s.pid}, nil
		},
	}

	err := restartWindowsServiceHandle(context.Background(), fake, WindowsClientServiceName, execPath)
	if err == nil || !strings.Contains(err.Error(), "previous executable restored") {
		t.Fatalf("expected rollback error message, got: %v", err)
	}
	if fake.stopCalls < 2 {
		t.Fatalf("expected rollback to stop the SCM auto-restarted service (stopCalls >= 2), got %d", fake.stopCalls)
	}
	if restoreAttempts != 3 {
		t.Fatalf("expected 3 restore attempts with retry, got %d", restoreAttempts)
	}
	got, readErr := os.ReadFile(execPath)
	if readErr != nil || string(got) != "MZ-old-good" {
		t.Fatalf("expected restored old binary, got %q err=%v", got, readErr)
	}
}

func TestIsManagedWindowsServiceHandleRunningConfigErrors(t *testing.T) {
	execPath := `D:\OpenNoFrp\opennofrp-client.exe`

	t.Run("non-access config error is returned and does not claim managed", func(t *testing.T) {
		fake := &fakeWindowsService{
			state:     svc.Running,
			pid:       123,
			configErr: errors.New("rpc server unavailable"),
		}
		managed, err := isManagedWindowsServiceHandleRunning(fake, execPath)
		if err == nil {
			t.Fatal("expected error when s.Config() fails with non-access/non-notfound error")
		}
		if managed {
			t.Fatal("expected managed=false when s.Config() fails")
		}
	})

	t.Run("access denied or missing service returns unmanaged without error", func(t *testing.T) {
		for _, cfgErr := range []error{windows.ERROR_ACCESS_DENIED, windows.ERROR_SERVICE_DOES_NOT_EXIST} {
			fake := &fakeWindowsService{
				state:     svc.Running,
				pid:       123,
				configErr: cfgErr,
			}
			managed, err := isManagedWindowsServiceHandleRunning(fake, execPath)
			if err != nil {
				t.Fatalf("expected nil error for %v, got %v", cfgErr, err)
			}
			if managed {
				t.Fatalf("expected managed=false for %v", cfgErr)
			}
		}
	})

	t.Run("empty or mismatched binary path refuses to claim managed", func(t *testing.T) {
		for _, binPath := range []string{"", `"D:\Other\other.exe" -c foo.toml`} {
			fake := &fakeWindowsService{
				state:  svc.Running,
				pid:    123,
				config: mgr.Config{BinaryPathName: binPath},
			}
			managed, err := isManagedWindowsServiceHandleRunning(fake, execPath)
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", binPath, err)
			}
			if managed {
				t.Fatalf("expected managed=false for %q", binPath)
			}
		}
	})

	t.Run("matching binary path and running state returns managed", func(t *testing.T) {
		fake := &fakeWindowsService{
			state:  svc.Running,
			pid:    123,
			config: mgr.Config{BinaryPathName: `"` + execPath + `" -c "D:\OpenNoFrp\client.toml"`},
		}
		managed, err := isManagedWindowsServiceHandleRunning(fake, execPath)
		if err != nil || !managed {
			t.Fatalf("expected managed=true, err=nil; got managed=%v err=%v", managed, err)
		}
	})
}

func TestReleasePowerShellScriptASTAndContract(t *testing.T) {
	psExe, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("powershell.exe not available")
	}

	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "release.ps1")
	if err := os.WriteFile(scriptPath, []byte(ReleasePowerShellScript), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Validate PowerShell AST has zero parse errors.
	parseScript := `
param([string]$Path)
$ErrorActionPreference = 'Stop'
$content = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
$tokens = $null
$errors = $null
[void][System.Management.Automation.Language.Parser]::ParseInput($content, [ref]$tokens, [ref]$errors)
if ($errors -and $errors.Count -gt 0) {
    $errors | ForEach-Object { Write-Error $_.ToString() }
    exit 1
}
Write-Output "AST_OK"
`
	parsePath := filepath.Join(dir, "check_ast.ps1")
	if err := os.WriteFile(parsePath, []byte(parseScript), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(psExe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", parsePath, "-Path", scriptPath).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "AST_OK") {
		t.Fatalf("PowerShell AST check failed: err=%v output=%s", err, string(out))
	}

	// 2. Validate runtime contract: TLS 1.2+, HTTPS-only URL check, manifest parsing,
	//    and immediate file deletion + error on size or SHA-256 mismatch.
	goodPayload := []byte("verified-windows-binary-payload")
	goodHash := fmt.Sprintf("%x", sha256.Sum256(goodPayload))
	manifestPath := filepath.Join(dir, "release-manifest.txt")
	manifestContent := fmt.Sprintf("%s %d opennofrp-client-windows-amd64.exe\n", goodHash, len(goodPayload))
	if err := os.WriteFile(manifestPath, []byte(manifestContent), 0o600); err != nil {
		t.Fatal(err)
	}
	goodFile := filepath.Join(dir, "good.exe")
	if err := os.WriteFile(goodFile, goodPayload, 0o600); err != nil {
		t.Fatal(err)
	}

	contractScript := `
param([string]$ReleaseScript, [string]$ManifestPath, [string]$GoodFile, [string]$BadSizeFile, [string]$BadHashFile)
$ErrorActionPreference = 'Stop'
. $ReleaseScript

# Check TLS 1.2 enabled
if (([int][Net.ServicePointManager]::SecurityProtocol -band 3072) -ne 3072) {
    throw "TLS 1.2 not enabled: $([Net.ServicePointManager]::SecurityProtocol)"
}

# Check HTTPS-only URL enforcement
$null = Assert-OpenNoFrpHttpsUrl -Url 'https://github.com/YearnstudioHorizon/OpenNoFrp'
$httpRejected = $false
try {
    $null = Assert-OpenNoFrpHttpsUrl -Url 'http://github.com/YearnstudioHorizon/OpenNoFrp'
} catch {
    $httpRejected = $true
}
if (-not $httpRejected) { throw "HTTP URL was not rejected" }

# Check manifest parsing and pure-.NET SHA-256 helper
$entry = Get-OpenNoFrpManifestAssetEntry -ManifestPath $ManifestPath -AssetName 'opennofrp-client-windows-amd64.exe'
if ($entry.Size -ne (Get-Item -LiteralPath $GoodFile).Length) { throw "Unexpected manifest size" }
$directHash = Get-OpenNoFrpFileSha256 -FilePath $GoodFile
if ($directHash -cne $entry.Sha256) { throw "Unexpected SHA-256 from Get-OpenNoFrpFileSha256: $directHash" }

# Valid asset passes integrity check
$null = Assert-OpenNoFrpAssetIntegrity -FilePath $GoodFile -ExpectedSha256 $entry.Sha256 -ExpectedSize $entry.Size

# Size mismatch fails AND deletes file
$sizeFailed = $false
try {
    $null = Assert-OpenNoFrpAssetIntegrity -FilePath $BadSizeFile -ExpectedSha256 $entry.Sha256 -ExpectedSize $entry.Size
} catch {
    $sizeFailed = $true
}
if (-not $sizeFailed) { throw "Size mismatch did not fail" }
if (Test-Path -LiteralPath $BadSizeFile) { throw "BadSizeFile was not deleted" }

# Hash mismatch fails AND deletes file
$hashFailed = $false
try {
    $null = Assert-OpenNoFrpAssetIntegrity -FilePath $BadHashFile -ExpectedSha256 $entry.Sha256 -ExpectedSize $entry.Size
} catch {
    $hashFailed = $true
}
if (-not $hashFailed) { throw "Hash mismatch did not fail" }
if (Test-Path -LiteralPath $BadHashFile) { throw "BadHashFile was not deleted" }

Write-Output "CONTRACT_OK"
`
	contractPath := filepath.Join(dir, "check_contract.ps1")
	if err := os.WriteFile(contractPath, []byte(contractScript), 0o600); err != nil {
		t.Fatal(err)
	}

	nonPS51ModuleDir := filepath.Join(dir, "non-ps51-modules")
	if err := os.MkdirAll(nonPS51ModuleDir, 0o755); err != nil {
		t.Fatal(err)
	}

	replaceEnv := func(base []string, key, value string) []string {
		out := make([]string, 0, len(base)+1)
		for _, kv := range base {
			if k, _, ok := strings.Cut(kv, "="); ok && strings.EqualFold(k, key) {
				continue
			}
			out = append(out, kv)
		}
		return append(out, key+"="+value)
	}

	envCases := []struct {
		name         string
		overridePath *string
	}{
		{name: "inherited_PSModulePath"},
		{name: "empty_PSModulePath", overridePath: new(string)},
		{name: "non_ps51_PSModulePath", overridePath: func() *string {
			v := nonPS51ModuleDir + `;C:\Program Files\PowerShell\7\Modules`
			return &v
		}()},
	}

	for _, tc := range envCases {
		t.Run(tc.name, func(t *testing.T) {
			caseBadSize := filepath.Join(dir, tc.name+"-bad-size.exe")
			if err := os.WriteFile(caseBadSize, []byte("short"), 0o600); err != nil {
				t.Fatal(err)
			}
			caseBadHash := filepath.Join(dir, tc.name+"-bad-hash.exe")
			if err := os.WriteFile(caseBadHash, bytes.Repeat([]byte("X"), len(goodPayload)), 0o600); err != nil {
				t.Fatal(err)
			}

			cmd := exec.Command(
				psExe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
				"-File", contractPath,
				"-ReleaseScript", scriptPath,
				"-ManifestPath", manifestPath,
				"-GoodFile", goodFile,
				"-BadSizeFile", caseBadSize,
				"-BadHashFile", caseBadHash,
			)
			if tc.overridePath != nil {
				cmd.Env = replaceEnv(os.Environ(), "PSModulePath", *tc.overridePath)
			}
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "CONTRACT_OK") {
				t.Fatalf("PowerShell contract test (%s) failed: err=%v output=%s", tc.name, err, string(out))
			}
		})
	}
}
