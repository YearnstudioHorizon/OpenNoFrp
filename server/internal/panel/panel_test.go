package panel

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"opennofrp/server/internal/listener"
	"opennofrp/server/internal/store"
)

var csrfRe = regexp.MustCompile(`name="csrf_token" value="([0-9a-f]+)"`)

func newTestPanel(t *testing.T, st *store.Store) *httptest.Server {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := New(st, logger, nil, "http://127.0.0.1", "127.0.0.1", 17000, "", t.TempDir())
	srv := httptest.NewServer(p.Handler())
	t.Cleanup(srv.Close)
	return srv
}

func noRedirectClient() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func login(t *testing.T, srv *httptest.Server) *http.Cookie {
	t.Helper()
	resp, err := noRedirectClient().PostForm(srv.URL+"/login", url.Values{"username": {"admin"}, "password": {"pass1234"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName && c.Value != "" {
			return c
		}
	}
	t.Fatalf("login did not set session cookie (status %d)", resp.StatusCode)
	return nil
}

func do(t *testing.T, method, u string, cookie *http.Cookie, form url.Values) (*http.Response, string) {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequest(method, u, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	resp, err := noRedirectClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func TestPanelCSRFAndPersistentSessions(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateAdmin(context.Background(), "admin", "pass1234"); err != nil {
		t.Fatal(err)
	}
	srv := newTestPanel(t, st)

	// 未登录访问被重定向到登录页
	if resp, _ := do(t, "GET", srv.URL+"/", nil, nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("unauthenticated GET / = %d", resp.StatusCode)
	}

	cookie := login(t, srv)
	resp, page := do(t, "GET", srv.URL+"/", cookie, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("GET / = %d", resp.StatusCode)
	}
	m := csrfRe.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("index page has no csrf_token field")
	}
	csrf := m[1]

	// 缺少或错误的 CSRF 令牌被拒绝
	if resp, _ := do(t, "POST", srv.URL+"/reserved/add", cookie, url.Values{"port": {"2222"}, "reason": {"x"}}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("POST without csrf = %d, want 403", resp.StatusCode)
	}
	if resp, _ := do(t, "POST", srv.URL+"/reserved/add", cookie, url.Values{"port": {"2222"}, "csrf_token": {strings.Repeat("0", len(csrf))}}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("POST with wrong csrf = %d, want 403", resp.StatusCode)
	}
	reserved, _ := st.ReservedPorts(context.Background())
	if _, ok := reserved[2222]; ok {
		t.Fatalf("reserved port added despite csrf failure")
	}

	// 正确的 CSRF 令牌被接受
	if resp, _ := do(t, "POST", srv.URL+"/reserved/add", cookie, url.Values{"port": {"2222"}, "reason": {"x"}, "csrf_token": {csrf}}); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("POST with csrf = %d, want 303", resp.StatusCode)
	}
	reserved, _ = st.ReservedPorts(context.Background())
	if _, ok := reserved[2222]; !ok {
		t.Errorf("reserved port not added with valid csrf")
	}

	// 会话持久化：新的 Panel 实例（模拟重启）仍认可该会话
	srv2 := newTestPanel(t, st)
	if resp, _ := do(t, "GET", srv2.URL+"/", cookie, nil); resp.StatusCode != 200 {
		t.Errorf("session not persisted across panel restart: %d", resp.StatusCode)
	}

	if resp, _ := do(t, "POST", srv2.URL+"/logout", cookie, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("logout without CSRF token = %d, want 403", resp.StatusCode)
	}
	// 退出登录后会话失效
	do(t, "POST", srv2.URL+"/logout", cookie, url.Values{"csrf_token": {csrf}})
	if resp, _ := do(t, "GET", srv.URL+"/", cookie, nil); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("session still valid after logout: %d", resp.StatusCode)
	}
}

func TestBootstrapRequiresTrustedHTTPS(t *testing.T) {
	p := &Panel{BaseURL: "https://panel.example.test"}
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/install_client.sh", nil)
	req.RemoteAddr = "127.0.0.1:15100"
	req.Header.Set("X-Forwarded-Proto", "https")
	if _, ok := p.bootstrapURL(httptest.NewRecorder(), req); ok {
		t.Fatal("forwarded scheme accepted from an unconfigured peer")
	}
	p.TrustedProxies, _ = listener.ParseTrustedProxies("127.0.0.1/32")
	base, ok := p.bootstrapURL(httptest.NewRecorder(), req)
	if !ok || base.Hostname() != "panel.example.test" {
		t.Fatalf("trusted HTTPS request rejected or wrong origin: %v", base)
	}
	p.BaseURL = "http://panel.example.test"
	if _, ok := p.bootstrapURL(httptest.NewRecorder(), req); ok {
		t.Fatal("bootstrap accepted a configured plaintext origin")
	}
}

func TestClientBootstrapScript(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "onboard.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	p := New(st, slog.Default(), nil, "https://panel.example.test", "", 17000, "SHA256"+strings.Repeat(":AB", 32), "")
	token, err := st.CreateRegisterToken(context.Background(), "test", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://panel.example.test/install_client.sh?token="+token.Token, nil)
	response := httptest.NewRecorder()
	p.Handler().ServeHTTP(response, req)
	script := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(script, "SERVER_HOST='panel.example.test'") ||
		!strings.Contains(script, "gh attestation verify") {
		t.Fatal("bootstrap script missed configured host or required release verification")
	}
	if bash, err := exec.LookPath("bash"); err == nil {
		cmd := exec.Command(bash, "-n")
		cmd.Stdin = strings.NewReader(script)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("bootstrap script has invalid shell syntax: %v: %s", err, output)
		}
	}
}

func TestHTTPPanelLoginAndManualOnboarding(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateAdmin(ctx, "admin", "pass1234"); err != nil {
		t.Fatal(err)
	}
	fp := "SHA256" + strings.Repeat(":AB", 32)
	p := New(st, slog.Default(), nil, "http://panel.example.test:8080", "", 17000, fp, "")
	srv := httptest.NewServer(p.Handler())
	defer srv.Close()

	cookie := login(t, srv)
	if cookie.Secure {
		t.Fatal("HTTP login issued a Secure cookie")
	}
	resp, page := do(t, "GET", srv.URL+"/onboard", cookie, nil)
	match := csrfRe.FindStringSubmatch(page)
	if resp.StatusCode != http.StatusOK || match == nil {
		t.Fatal("onboarding page is unavailable over HTTP")
	}
	resp, page = do(t, "POST", srv.URL+"/register-token", cookie, url.Values{"csrf_token": {match[1]}})
	for _, want := range []string{"[server]", "panel.example.test", "port = 17000", fp, "token = "} {
		if resp.StatusCode != http.StatusOK || !strings.Contains(page, want) {
			t.Fatalf("manual config is missing %q (HTTP %d)", want, resp.StatusCode)
		}
	}
	if strings.Contains(page, "/install_client.sh?token=") ||
		strings.Contains(page, "/install_client.ps1?token=") ||
		strings.Contains(page, "installcmd-windows") {
		t.Fatal("HTTP onboarding returned an executable bootstrap command")
	}
}

func assertPowerShellAST(t *testing.T, name, script string) {
	t.Helper()
	if strings.TrimSpace(script) == "" {
		t.Fatalf("%s is empty", name)
	}
	for i := 0; i < len(script); i++ {
		if script[i] > 127 {
			t.Fatalf("%s contains non-ASCII byte 0x%02x at offset %d (unsafe in PowerShell 5.1 without BOM)", name, script[i], i)
		}
	}
	psExe, err := exec.LookPath("powershell.exe")
	if err != nil {
		return
	}
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "target.ps1")
	if err := os.WriteFile(scriptPath, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	checker := `
param([string]$Path)
$ErrorActionPreference = 'Stop'
$content = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::ASCII)
$tokens = $null
$errors = $null
[void][System.Management.Automation.Language.Parser]::ParseInput($content, [ref]$tokens, [ref]$errors)
if ($errors -and $errors.Count -gt 0) {
    $errors | ForEach-Object { Write-Error $_.ToString() }
    exit 1
}
Write-Output 'AST_OK'
`
	checkerPath := filepath.Join(dir, "check_ast.ps1")
	if err := os.WriteFile(checkerPath, []byte(checker), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(psExe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", checkerPath, "-Path", scriptPath).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "AST_OK") {
		t.Fatalf("%s failed PowerShell AST check: err=%v output=%s", name, err, string(out))
	}
}

func TestEscapePowerShellSingleQuote(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "''"},
		{"panel.example.test", "'panel.example.test'"},
		{"a'b'c", "'a''b''c'"},
		{"$env:TEMP `\"$(whoami)\"", "'$env:TEMP `\"$(whoami)\"'"},
		{"a\u2018b", "'a\u2018\u2018b'"},
		{"a\u2019b", "'a\u2019\u2019b'"},
		{"a\u201ab", "'a\u201a\u201ab'"},
		{"a\u201bb", "'a\u201b\u201bb'"},
		{"x\u2018\u2019\u201a\u201b; Write-Host INJECTED", "'x\u2018\u2018\u2019\u2019\u201a\u201a\u201b\u201b; Write-Host INJECTED'"},
	}
	for _, tc := range cases {
		if got := escapePowerShellSingleQuote(tc.in); got != tc.want {
			t.Errorf("escapePowerShellSingleQuote(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	cmd := bootstrapPowerShellCommand("https://panel.example.test/install_client.ps1?token=abc'def")
	if !strings.Contains(cmd, "'https://panel.example.test/install_client.ps1?token=abc''def'") {
		t.Fatalf("bootstrapPowerShellCommand did not safely escape single quote: %s", cmd)
	}
	if strings.Contains(cmd, "(Get-Process -Id $PID).Path") {
		t.Fatalf("bootstrapPowerShellCommand must not invoke (Get-Process -Id $PID).Path (incompatible with PowerShell ISE): %s", cmd)
	}
	if !strings.Contains(cmd, "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $tmp") {
		t.Fatalf("bootstrapPowerShellCommand missing powershell.exe invocation: %s", cmd)
	}
	assertPowerShellAST(t, "bootstrapPowerShellCommand", cmd)

	// Verify Unicode single-quote variants cannot escape the literal in a real PowerShell parser.
	if psExe, err := exec.LookPath("powershell.exe"); err == nil {
		dir := t.TempDir()
		rawVal := "u\u2018\u2019\u201a\u201b; Write-Host INJECTED"
		escaped := escapePowerShellSingleQuote(rawVal)
		exprFile := filepath.Join(dir, "expr.ps1")
		// Write UTF-8 with BOM so PowerShell 5.1 reads Unicode quotes verbatim.
		content := append([]byte{0xEF, 0xBB, 0xBF}, []byte("$x = "+escaped+"\n")...)
		if err := os.WriteFile(exprFile, content, 0o600); err != nil {
			t.Fatal(err)
		}
		checker := `
param([string]$Path)
$ErrorActionPreference = 'Stop'
$src = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$tokens, [ref]$errors)
if ($errors -and $errors.Count -gt 0) {
    $errors | ForEach-Object { Write-Error $_.ToString() }
    exit 1
}
$stmts = @($ast.EndBlock.Statements)
if ($stmts.Count -ne 1) {
    Write-Error ("Expected 1 statement, got " + $stmts.Count)
    exit 1
}
Write-Output 'UNICODE_QUOTE_SAFE'
`
		checkerPath := filepath.Join(dir, "check_unicode_quote.ps1")
		if err := os.WriteFile(checkerPath, []byte(checker), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(psExe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", checkerPath, "-Path", exprFile).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "UNICODE_QUOTE_SAFE") {
			t.Fatalf("Unicode single-quote escape failed PowerShell parser verification: err=%v out=%s", err, string(out))
		}
	}
}

func TestHTTPSOnboardingProvidesWindowsCommand(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "https-panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateAdmin(ctx, "admin", "pass1234"); err != nil {
		t.Fatal(err)
	}
	fp := "SHA256" + strings.Repeat(":AB", 32)
	p := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, "https://panel.example.test", "", 17000, fp, "")
	p.TrustedProxies, _ = listener.ParseTrustedProxies("127.0.0.1/32")
	handler := p.Handler()

	// Login over trusted HTTPS proxy.
	loginReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/login", strings.NewReader(url.Values{"username": {"admin"}, "password": {"pass1234"}}.Encode()))
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginReq.Header.Set("X-Forwarded-Proto", "https")
	loginReq.RemoteAddr = "127.0.0.1:15101"
	loginResp := httptest.NewRecorder()
	handler.ServeHTTP(loginResp, loginReq)
	var cookie *http.Cookie
	for _, c := range loginResp.Result().Cookies() {
		if c.Name == sessionCookieName {
			cookie = c
			break
		}
	}
	if cookie == nil || !cookie.Secure {
		t.Fatalf("expected Secure session cookie over HTTPS, got %#v", cookie)
	}

	// Fetch /onboard to obtain CSRF token.
	onboardReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/onboard", nil)
	onboardReq.Header.Set("X-Forwarded-Proto", "https")
	onboardReq.RemoteAddr = "127.0.0.1:15102"
	onboardReq.AddCookie(cookie)
	onboardResp := httptest.NewRecorder()
	handler.ServeHTTP(onboardResp, onboardReq)
	match := csrfRe.FindStringSubmatch(onboardResp.Body.String())
	if onboardResp.Code != http.StatusOK || match == nil {
		t.Fatalf("GET /onboard failed: code=%d", onboardResp.Code)
	}

	// Generate one-time token and verify both Unix and Windows commands are rendered.
	tokReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/register-token", strings.NewReader(url.Values{"csrf_token": {match[1]}, "label": {"win-box"}}.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.Header.Set("X-Forwarded-Proto", "https")
	tokReq.RemoteAddr = "127.0.0.1:15103"
	tokReq.AddCookie(cookie)
	tokResp := httptest.NewRecorder()
	handler.ServeHTTP(tokResp, tokReq)
	page := tokResp.Body.String()
	for _, want := range []string{
		"/install_client.sh?token=",
		"/install_client.ps1?token=",
		`id="installcmd-windows"`,
		"Invoke-WebRequest",
		"finally",
	} {
		if tokResp.Code != http.StatusOK || !strings.Contains(page, want) {
			t.Fatalf("HTTPS onboarding missing %q (HTTP %d)", want, tokResp.Code)
		}
	}
}

func TestClientBootstrapPowerShellScript(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "onboard-ps1.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	realFP := "SHA256" + strings.Repeat(":AB", 32)
	attackerFP := "SHA256" + strings.Repeat(":00", 32)
	p := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, "https://panel.example.test", "", 17000, realFP, "")
	p.TrustedProxies, _ = listener.ParseTrustedProxies("127.0.0.1/32")
	handler := p.Handler()

	token, err := st.CreateRegisterToken(ctx, "win-client", time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Valid HTTPS request with attacker-supplied query fingerprint: must use server's real fingerprint.
	req := httptest.NewRequest(http.MethodGet, "https://panel.example.test/install_client.ps1?token="+token.Token+"&fingerprint="+attackerFP, nil)
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	script := resp.Body.String()
	if resp.Code != http.StatusOK {
		t.Fatalf("GET /install_client.ps1 = %d, want 200: %s", resp.Code, script)
	}
	for _, want := range []string{
		"$ServerHost = 'panel.example.test'",
		"$ServerPort = 17000",
		"$Token = '" + token.Token + "'",
		"$Fingerprint = '" + realFP + "'",
		"$BaseUrl = 'https://panel.example.test'",
		"Invoke-OpenNoFrpVerifiedDownload",
		"gh attestation verify",
		"OpenNoFrpClient",
		"icacls.exe",
		"$env:OPENNOFRP_INSTALL_DIR",
		"$env:OPENNOFRP_DATA_DIR",
		"$env:ProgramW6432",
		"GetUnresolvedProviderPathFromPSPath",
		"Resolve-SafeDirectoryPath",
		"StartsWith($normSysRoot",
		"Join-Path $DataDir ('client_credentials.toml' + $backupSuffix)",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("generated PowerShell install script missing %q", want)
		}
	}
	for _, forbidden := range []string{
		attackerFP,
		"(Get-Process -Id $PID).Path",
		"Join-Path $TmpDir 'client_credentials.toml",
		"Join-Path $TmpDir 'client.toml",
		"if (-not $serviceExists)",
	} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("generated PowerShell install script contains forbidden pattern %q", forbidden)
		}
	}
	assertPowerShellAST(t, "install_client.ps1", script)

	// 2. Non-HTTPS request is rejected.
	httpReq := httptest.NewRequest(http.MethodGet, "http://panel.example.test/install_client.ps1?token="+token.Token, nil)
	httpReq.RemoteAddr = "127.0.0.1:15104"
	httpResp := httptest.NewRecorder()
	handler.ServeHTTP(httpResp, httpReq)
	if httpResp.Code != http.StatusForbidden {
		t.Fatalf("plaintext GET /install_client.ps1 = %d, want 403", httpResp.Code)
	}

	// 3. Invalid token format is rejected with 400.
	badReq := httptest.NewRequest(http.MethodGet, "https://panel.example.test/install_client.ps1?token=bad..token!", nil)
	badResp := httptest.NewRecorder()
	handler.ServeHTTP(badResp, badReq)
	if badResp.Code != http.StatusBadRequest {
		t.Fatalf("bad token format = %d, want 400", badResp.Code)
	}

	// 4. Unknown token is rejected with 403.
	unknownReq := httptest.NewRequest(http.MethodGet, "https://panel.example.test/install_client.ps1?token=unknownToken123456", nil)
	unknownResp := httptest.NewRecorder()
	handler.ServeHTTP(unknownResp, unknownReq)
	if unknownResp.Code != http.StatusForbidden {
		t.Fatalf("unknown token = %d, want 403", unknownResp.Code)
	}

	// 5. Consumed token is rejected with 403.
	if _, err := st.ConsumeRegisterToken(ctx, token.Token, "client-1"); err != nil {
		t.Fatalf("ConsumeRegisterToken failed: %v", err)
	}
	usedReq := httptest.NewRequest(http.MethodGet, "https://panel.example.test/install_client.ps1?token="+token.Token, nil)
	usedResp := httptest.NewRecorder()
	handler.ServeHTTP(usedResp, usedReq)
	if usedResp.Code != http.StatusForbidden {
		t.Fatalf("consumed token = %d, want 403", usedResp.Code)
	}
}

func TestWindowsInstallScriptsAST(t *testing.T) {
	installPath := filepath.Join("..", "..", "..", "install", "windows-client-install.ps1")
	uninstallPath := filepath.Join("..", "..", "..", "install", "windows-client-uninstall.ps1")

	installBytes, err := os.ReadFile(installPath)
	if err != nil {
		t.Fatalf("read %s: %v", installPath, err)
	}
	installScript := string(installBytes)
	assertPowerShellAST(t, filepath.Base(installPath), installScript)
	for _, want := range []string{
		"GetUnresolvedProviderPathFromPSPath",
		"StartsWith($normSysRoot",
		"$env:ProgramW6432",
		"$env:ALLUSERSPROFILE",
		"$scriptParent = Split-Path -Path $PSScriptRoot -Parent",
		"if ($code -in @(301, 302, 303, 307, 308))",
		"$needsStop = $serviceExists -and ($svcInfo.State -ine 'Stopped')",
	} {
		if !strings.Contains(installScript, want) {
			t.Fatalf("windows-client-install.ps1 missing expected fix %q", want)
		}
	}
	if strings.Contains(installScript, "if (-not $serviceExists)") {
		t.Fatal("windows-client-install.ps1 must invoke 'service install' even when service already exists")
	}

	uninstallBytes, err := os.ReadFile(uninstallPath)
	if err != nil {
		t.Fatalf("read %s: %v", uninstallPath, err)
	}
	uninstallScript := string(uninstallBytes)
	assertPowerShellAST(t, filepath.Base(uninstallPath), uninstallScript)
	for _, want := range []string{
		"GetUnresolvedProviderPathFromPSPath",
		"StartsWith($normSysRoot",
		"$env:ProgramW6432",
		"Remove-ManagedPathSafe",
		"Test-SafeInstallDir",
		"server-pin.toml",
		"'client.log'",
		"$scRes.ExitCode -eq 1072",
	} {
		if !strings.Contains(uninstallScript, want) {
			t.Fatalf("windows-client-uninstall.ps1 missing expected fix %q", want)
		}
	}
	for _, forbidden := range []string{
		"-Recurse",
		"$leaf -ieq 'OpenNoFrp'",
		"opennofrp-client.log",
	} {
		if strings.Contains(uninstallScript, forbidden) {
			t.Fatalf("windows-client-uninstall.ps1 contains forbidden pattern %q", forbidden)
		}
	}
}
