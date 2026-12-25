// Package panel 实现了 OpenNoFrp Server 内嵌的 Web 管理界面。它由同一个
// 二进制程序提供服务（与控制监听器同进程、同端口命名空间，但使用独立端口），
// 并共享同一个 SQLite 存储。所有会修改规则的操作都会通过 OnRulesChanged
// 通知 Server 核心，以便立即对公网监听器和已连接的 Client 进行同步调整。
package panel

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"opennofrp/pkg/protocol"
	"opennofrp/pkg/updater"
	"opennofrp/pkg/version"
	"opennofrp/server/internal/config"
	"opennofrp/server/internal/listener"
	"opennofrp/server/internal/store"
)

//go:embed templates static
var templateFS embed.FS

// OnRulesChanged 在任何可能改变公网监听器集合、或改变某个 Client 应生效的
// 规则集的面板变更操作之后被调用。
type OnRulesChanged func()

type loginAttempt struct {
	failedCount int
	lockedUntil time.Time
	lastAttempt time.Time
	inFlight    bool
}

type Panel struct {
	Store   *store.Store
	Logger  *slog.Logger
	OnRules OnRulesChanged

	// BaseURL is the configured public HTTP or HTTPS panel origin.
	BaseURL        string
	TrustedProxies []*net.IPNet
	// ControlHost/ControlPort 标识客户端将要连接的控制端点；会被渲染进
	// 安装命令/脚本中。
	ControlHost string
	ControlPort int
	// Fingerprint 是服务端 TLS 证书的 SHA-256 指纹。
	Fingerprint string
	// ClientBinDir 用于提供 /dl/opennofrp-client-<os>-<arch> 下载
	ClientBinDir string
	// MigrationPaths 汇总一键迁移导出 bundle 所需的本地文件路径；为 nil 时
	// 面板不提供迁移功能（/migrate/data 返回 500）。
	MigrationPaths *MigrationPaths
	// ClientStatus 返回某个 Client 当前是否有活跃会话、其上报的版本与能力列表。
	// 由 Server 核心在构造后注入；为 nil 时面板回退为基于 LastSeen 的判断。
	ClientStatus func(clientID string) (online bool, version string, caps []string)
	UpdateClient func(context.Context, string) (string, error)
	// RuleStats 返回各规则的实时统计（活跃连接、流量、后端错误等），由 Server 核心注入；
	// 为 nil 时面板不显示统计，/metrics 只输出客户端在线状态。
	RuleStats func() []listener.RuleStats
	// MetricsToken 非空时，/metrics 允许使用 "Authorization: Bearer <token>" 免登录抓取
	// （供 Prometheus 使用）；为空时 /metrics 需要面板登录会话。
	MetricsToken string

	tmpl *template.Template

	mu                sync.Mutex
	passwordMu        sync.RWMutex
	loginAttempts     map[string]*loginAttempt // IP -> 登录失败限速
	captchaChallenges map[string]captchaChallenge
	captchaUsed       map[string]time.Time
	captchaHTTP       *http.Client
	loginSlots        chan struct{}
	captchaSlots      chan struct{}
	migrationSlot     chan struct{}
}

func New(st *store.Store, logger *slog.Logger, onRules OnRulesChanged, baseURL, controlHost string, controlPort int, fingerprint, clientBinDir string) *Panel {
	tpl := template.Must(template.New("").Funcs(template.FuncMap{
		// humanBytes 把字节数格式化为 B / KB / MB / GB / TB。
		"humanBytes": func(n uint64) string {
			const unit = 1024
			if n < unit {
				return fmt.Sprintf("%d B", n)
			}
			div, exp := uint64(unit), 0
			for v := n / unit; v >= unit && exp < 3; v /= unit {
				div *= unit
				exp++
			}
			return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGT"[exp])
		},
		// ruleStat 按规则 ID 取统计；不存在时返回零值。
		"ruleStat": func(m map[int64]listener.RuleStats, id int64) listener.RuleStats {
			return m[id]
		},
	}).ParseFS(templateFS, "templates/*"))
	return &Panel{
		Store: st, Logger: logger, OnRules: onRules,
		BaseURL: baseURL, ControlHost: controlHost, ControlPort: controlPort,
		Fingerprint: fingerprint, ClientBinDir: clientBinDir, tmpl: tpl,
		loginAttempts:     map[string]*loginAttempt{},
		captchaChallenges: map[string]captchaChallenge{},
		captchaUsed:       map[string]time.Time{},
		loginSlots:        make(chan struct{}, 8),
		captchaSlots:      make(chan struct{}, 8),
		migrationSlot:     make(chan struct{}, 1),
		captchaHTTP:       &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
}

// Handler 返回面板的根 http.Handler。
func (p *Panel) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /login", p.handleLoginGet)
	mux.HandleFunc("POST /login", p.handleLoginPost)
	mux.HandleFunc("GET /captcha/image", p.handleCaptchaImage)

	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			csrf, ok := p.sessionCSRF(r)
			if !ok {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
			// 所有会修改状态的 POST 请求都必须携带与会话绑定的 CSRF 令牌。
			if r.Method == http.MethodPost && !checkCSRF(r, csrf) {
				p.Logger.Warn("panel: rejected request with invalid csrf token", "path", r.URL.Path, "remote", r.RemoteAddr)
				http.Error(w, "invalid or missing CSRF token, please reload the page", http.StatusForbidden)
				return
			}
			h(w, r.WithContext(context.WithValue(r.Context(), csrfCtxKey{}, csrf)))
		}
	}

	mux.HandleFunc("POST /logout", auth(p.handleLogout))
	mux.HandleFunc("GET /{$}", auth(p.handleIndex))
	for _, page := range []string{"clients", "onboard", "reserved", "api-tokens", "account"} {
		mux.HandleFunc("GET /"+page, auth(p.handleWorkspace(page)))
	}
	mux.HandleFunc("POST /register-token", auth(p.handleCreateToken))
	mux.HandleFunc("GET /clients/{id}", auth(p.handleClientPage))
	mux.HandleFunc("GET /clients/{id}/rules/new", auth(p.handleClientPage))
	mux.HandleFunc("GET /clients/{id}/rules/{ruleID}/edit", auth(p.handleClientPage))
	mux.HandleFunc("POST /clients/{id}/rules", auth(p.handleCreateRule))
	mux.HandleFunc("POST /clients/{id}/rename", auth(p.handleRenameClient))
	mux.HandleFunc("POST /clients/{id}/delete", auth(p.handleDeleteClient))
	mux.HandleFunc("POST /clients/{id}/update", auth(p.handleUpdateClient))
	mux.HandleFunc("POST /rules/{id}/edit", auth(p.handleEditRule))
	mux.HandleFunc("POST /rules/{id}/toggle", auth(p.handleToggleRule))
	mux.HandleFunc("POST /rules/{id}/delete", auth(p.handleDeleteRule))
	mux.HandleFunc("POST /reserved/add", auth(p.handleAddReserved))
	mux.HandleFunc("POST /reserved/remove", auth(p.handleRemoveReserved))
	mux.HandleFunc("POST /admin/password", auth(p.handleChangePassword))
	mux.HandleFunc("POST /migration-token", auth(p.handleCreateMigrationToken))
	mux.HandleFunc("GET /migrate.sh", p.handleMigrateScript)
	mux.HandleFunc("GET /migrate/data", p.handleMigrateData)
	mux.HandleFunc("GET /security", auth(p.handleSecurityGet))
	mux.HandleFunc("GET /vpn", auth(p.handleVPNGet))
	mux.Handle("POST /vpn", http.MaxBytesHandler(auth(p.handleVPNCreate), 8<<10))
	mux.HandleFunc("POST /vpn/{id}/revoke", auth(p.handleVPNRevoke))
	mux.HandleFunc("GET /vpn/download/{platform}", auth(p.handleVPNDownload))
	mux.Handle("POST /security/captcha", http.MaxBytesHandler(auth(p.handleCaptchaSettings), 16<<10))
	mux.HandleFunc("GET /api/check-update", auth(p.handleCheckUpdate))
	// /metrics 自行鉴权：面板登录会话或 Bearer MetricsToken。
	mux.HandleFunc("GET /metrics", p.handleMetrics)
	// REST API（Bearer API 令牌鉴权，见 api.go）与面板内的令牌管理。
	p.registerAPI(mux)
	mux.HandleFunc("POST /api-tokens", auth(p.handleCreateAPIToken))
	mux.HandleFunc("POST /api-tokens/{id}/delete", auth(p.handleDeleteAPIToken))
	mux.HandleFunc("GET /install_client.sh", p.handleInstallScript)
	mux.HandleFunc("GET /install_client.ps1", p.handleInstallScriptPS1)
	mux.HandleFunc("GET /dl/{name}", p.handleDownload)
	static, _ := fs.Sub(templateFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(static))))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		if p.secureRequest(r) {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		mux.ServeHTTP(w, r)
	})
}

// ---- 认证 -----------------------------------------------------------------

const (
	sessionCookieName = "onfr_session"
	sessionTTL        = 12 * time.Hour
)

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// hashSessionToken 返回会话 Cookie 的 SHA-256 哈希；数据库中只保存该哈希。
func hashSessionToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

// sessionCSRF 返回当前请求所属会话的 CSRF 令牌；未登录或会话已过期时 ok 为 false。
func (p *Panel) sessionCSRF(r *http.Request) (string, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return "", false
	}
	csrf, _, ok, err := p.Store.GetPanelSession(r.Context(), hashSessionToken(c.Value))
	if err != nil {
		p.Logger.Warn("panel: load session failed", "error", err)
		return "", false
	}
	return csrf, ok
}

func (p *Panel) authed(r *http.Request) bool {
	_, ok := p.sessionCSRF(r)
	return ok
}

// csrfCtxKey 是请求上下文中保存当前会话 CSRF 令牌的键。
type csrfCtxKey struct{}

// csrfFrom 返回 auth 中间件放入请求上下文的 CSRF 令牌（供模板渲染隐藏字段）。
func csrfFrom(r *http.Request) string {
	s, _ := r.Context().Value(csrfCtxKey{}).(string)
	return s
}

// checkCSRF 校验表单字段 csrf_token 或请求头 X-CSRF-Token 是否与会话令牌一致。
func checkCSRF(r *http.Request, want string) bool {
	if want == "" {
		return false
	}
	got := r.Header.Get("X-CSRF-Token")
	if got == "" {
		got = r.FormValue("csrf_token")
	}
	return got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// setSessionCookie 创建一个新的持久化会话（含独立的 CSRF 令牌）并下发 Cookie。
func (p *Panel) setSessionCookie(w http.ResponseWriter, r *http.Request) bool {
	tok := randomHex(32)
	csrf := randomHex(32)
	if err := p.Store.CreatePanelSession(r.Context(), hashSessionToken(tok), csrf, time.Now().Add(sessionTTL)); err != nil {
		p.Logger.Error("panel: create session failed", "error", err)
		http.Error(w, "无法创建会话", http.StatusInternalServerError)
		return false
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: tok, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: p.secureRequest(r), MaxAge: int(sessionTTL / time.Second),
	})
	return true
}

func (p *Panel) handleLoginGet(w http.ResponseWriter, r *http.Request) {
	p.renderLogin(w, r, "")
}

func (p *Panel) handleLoginPost(w http.ResponseWriter, r *http.Request) {
	select {
	case p.loginSlots <- struct{}{}:
		defer func() { <-p.loginSlots }()
	default:
		http.Error(w, "请稍后重试", http.StatusTooManyRequests)
		return
	}
	clientIP := p.requestIP(r)

	p.mu.Lock()
	now := time.Now()
	// 定期清理超过 15 分钟未活动的 IP 记录，防止内存泄漏和拒绝服务
	if len(p.loginAttempts) > 1024 {
		for ip, att := range p.loginAttempts {
			if !att.inFlight && now.Sub(att.lastAttempt) > 15*time.Minute && now.After(att.lockedUntil) {
				delete(p.loginAttempts, ip)
			}
		}
	}

	attempt, ok := p.loginAttempts[clientIP]
	if !ok {
		if len(p.loginAttempts) >= 4096 {
			p.mu.Unlock()
			http.Error(w, "请稍后重试", http.StatusTooManyRequests)
			return
		}
		attempt = &loginAttempt{}
		p.loginAttempts[clientIP] = attempt
	}
	attempt.lastAttempt = now
	if attempt.inFlight || now.Before(attempt.lockedUntil) {
		p.mu.Unlock()
		http.Error(w, "请稍后重试", http.StatusTooManyRequests)
		return
	}
	// 若前次锁定时间已到，重置失败计数
	if !attempt.lockedUntil.IsZero() && now.After(attempt.lockedUntil) {
		attempt.failedCount = 0
		attempt.lockedUntil = time.Time{}
	}
	attempt.inFlight = true
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		attempt.inFlight = false
		p.mu.Unlock()
	}()
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "登录请求无效", http.StatusBadRequest)
		return
	}
	if err := p.verifyCaptcha(r); err != nil {
		p.mu.Lock()
		attempt.lastAttempt = time.Now()
		attempt.failedCount++
		if attempt.failedCount >= 5 {
			attempt.lockedUntil = time.Now().Add(30 * time.Second)
		}
		p.mu.Unlock()
		p.renderLogin(w, r, "人机验证未通过或服务暂时不可用，请重新验证")
		return
	}

	// 2. 校验管理员账密 (store 内部恒定执行一次 bcrypt)
	p.passwordMu.RLock()
	defer p.passwordMu.RUnlock()
	okAuth, err := p.Store.VerifyAdmin(r.Context(), r.FormValue("username"), r.FormValue("password"))

	if err != nil || !okAuth {
		p.mu.Lock()
		attempt.lastAttempt = time.Now()
		attempt.failedCount++
		// 连续失败 5 次，锁定 30 秒
		if attempt.failedCount >= 5 {
			attempt.lockedUntil = time.Now().Add(30 * time.Second)
		}
		p.mu.Unlock()

		// 防御暴力破解延时惩罚 (300ms)
		time.Sleep(300 * time.Millisecond)

		p.renderLogin(w, r, friendlyMsg("invalid credentials"))
		return
	}

	// 3. 登录成功，重置失败尝试记录
	p.mu.Lock()
	delete(p.loginAttempts, clientIP)
	p.mu.Unlock()

	if !p.setSessionCookie(w, r) {
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (p *Panel) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		if err := p.Store.DeletePanelSession(r.Context(), hashSessionToken(c.Value)); err != nil {
			p.Logger.Warn("panel: delete session failed", "error", err)
		}
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: p.secureRequest(r)})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ---- 仪表盘 --------------------------------------------------------------

type clientRow struct {
	ID        string
	Name      string
	LastSeen  string
	Online    bool
	RuleCount int
}

// friendlyMsg 翻译重定向里携带的 err/ok 参数，输出用户可读的中文提示；
func friendlyMsg(s string) string {
	switch s {
	case "":
		return ""
	case "control endpoint unavailable":
		return "请在服务端配置 control_host 或 public_base_url，并确认控制通道的 TLS 指纹可用。"
	case "invalid credentials":
		return "用户名或密码错误"
	case "bad protocol":
		return "协议无效，仅支持 HTTP、TLS 透传、TCP、UDP 或 TCP+UDP 双栈"
	case "bad port":
		return "端口无效，请填写 1–65535 之间的数字"
	case "bad local ip":
		return "本地 IP 无效，请填写合法的 IPv4/IPv6 地址"
	case "bad path prefix":
		return "路径前缀无效，须以 / 开头且只含合法 URL 字符"
	case "offline page too large":
		return "自定义不可用页面过大（上限 64 KB）"
	case "rule saved":
		return "规则已保存"
	case "rule created":
		return "隧道已创建，启用状态已同步到内网机器"
	case "acme needs domain":
		return "自动证书（ACME）至少需要绑定一个非通配的精确域名"
	case "tls cert required":
		return "自定义证书模式需要同时填写 PEM 证书和私钥"
	case "bad tls cert":
		return "证书或私钥无法解析，或二者不匹配，请检查 PEM 内容"
	case "bad tls mode":
		return "HTTPS 模式无效"
	case "redirect needs domain":
		return "开启 HTTP→HTTPS 跳转需要绑定至少一个域名"
	case "api token revoked":
		return "API 令牌已吊销"
	case "missing api token":
		return "缺少 API 令牌，请使用 Authorization: Bearer <token>"
	case "invalid api token":
		return "API 令牌无效或已吊销"
	case "read-only api token":
		return "该 API 令牌为只读，不能执行修改操作"
	case "client not found":
		return "内网机器不存在"
	case "rule not found":
		return "规则不存在"
	case "bad request body":
		return "请求体无效，请提交 JSON 对象或表单"
	case "internal error":
		return "服务器内部错误"
	case "bad host rewrite":
		return "Host 改写无效，请填写域名、IP 或 域名:端口（如 internal.local:8080）"
	case "bad req headers":
		return "自定义请求头无效：每行一个 \"Name: Value\"（值留空表示删除），不能修改 Host/Connection 等逐跳头"
	case "bad resp headers":
		return "自定义响应头无效：每行一个 \"Name: Value\"（值留空表示删除），不能修改 Connection 等逐跳头"
	case "bad basic auth":
		return "Basic Auth 账户无效：每行一个 \"用户名:密码\"，用户名不能含空格"
	case "not found page too large":
		return "自定义 404 页面过大（上限 64 KB）"
	case "password too short":
		return "新密码须为 12 到 72 字节"
	case "invalid current password":
		return "当前旧密码错误，请重新输入"
	case "password changed":
		return "密码修改成功，所有已有登录会话已重新刷新"
	}
	if strings.HasPrefix(s, "bad ip source ") {
		return fmt.Sprintf("真实 IP 来源 %s 无效", strings.TrimPrefix(s, "bad ip source "))
	}
	if strings.HasPrefix(s, "bad trusted proxy ") {
		return fmt.Sprintf("可信代理 %s 无效，请填写 IP 或 CIDR（如 173.245.48.0/20）", strings.TrimPrefix(s, "bad trusted proxy "))
	}
	if strings.HasPrefix(s, "bad guard allow ") {
		return fmt.Sprintf("访问白名单条目 %s 无效，请填写 IP 或 CIDR（如 192.168.0.0/16）", strings.TrimPrefix(s, "bad guard allow "))
	}
	if strings.HasPrefix(s, "bad guard deny ") {
		return fmt.Sprintf("访问黑名单条目 %s 无效，请填写 IP 或 CIDR（如 203.0.113.0/24）", strings.TrimPrefix(s, "bad guard deny "))
	}
	if s == "bad port range" {
		return "端口段无效：结束端口须不小于起始端口，单条规则最多 1000 个端口，且映射后的本地端口不能超过 65535"
	}
	if s == "port range protocol" {
		return "端口段仅支持 TCP、UDP 或 TCP+UDP 规则"
	}
	if s == "bad proxy protocol" {
		return "Proxy Protocol 版本无效，仅支持关闭、v1 或 v2"
	}
	if s == "proxy protocol udp" {
		return "UDP 规则不支持 Proxy Protocol"
	}
	if s == "bad guard limit" {
		return "连接数 / 速率 / 带宽上限无效，请填写非负整数（留空或 0 表示不限制）"
	}
	if strings.HasPrefix(s, "bad ip allow ") {
		return fmt.Sprintf("IP 白名单条目 %s 无效，请填写 IP 或 CIDR（如 192.168.0.0/16）", strings.TrimPrefix(s, "bad ip allow "))
	}
	if strings.HasPrefix(s, "bad domain ") {
		return fmt.Sprintf("域名 %s 无效，请填写如 example.com 或 *.example.com 的域名", strings.TrimPrefix(s, "bad domain "))
	}
	if strings.HasPrefix(s, "http route conflicts with rule ") {
		return fmt.Sprintf("该端口上已有规则 #%s 使用了相同的域名（+ 路径前缀），或 HTTP/HTTPS 设置不一致", strings.TrimPrefix(s, "http route conflicts with rule "))
	}
	if strings.HasPrefix(s, "remote_port ") {
		if i := strings.Index(s, " is reserved ("); i > 0 && strings.HasSuffix(s, ")") {
			port := strings.TrimPrefix(s[:i], "remote_port ")
			reason := s[i+len(" is reserved (") : len(s)-1]
			return fmt.Sprintf("公网端口 %s 是保留端口（%s），不能用于转发", port, reason)
		}
		if strings.HasSuffix(s, " already used") {
			port := strings.TrimSuffix(strings.TrimPrefix(s, "remote_port "), " already used")
			return fmt.Sprintf("公网端口 %s 已被其他规则占用", port)
		}
	}
	return s
}

// workspaceData loads only the resources used by the current workspace page.
func (p *Panel) workspaceData(r *http.Request, page string) map[string]any {
	titles := map[string][2]string{
		"overview":   {"工作空间概览", "查看连接状态，快速进入需要的功能。"},
		"clients":    {"内网机器", "管理接入的机器，查看连接状态与转发规则。"},
		"onboard":    {"接入新机器", "生成一次性接入信息，连接你的内网机器。"},
		"reserved":   {"保留端口", "保护 SSH、面板等服务使用的端口。"},
		"api-tokens": {"API 令牌", "管理自动化程序的访问凭据。"},
		"account":    {"账号设置", "管理管理员账号的登录密码。"},
	}
	data := map[string]any{"Page": page, "PageTitle": titles[page][0], "PageDescription": titles[page][1],
		"Fingerprint": p.Fingerprint, "Version": version.Version, "CSRF": csrfFrom(r),
		"Error": friendlyMsg(r.URL.Query().Get("err")), "Notice": friendlyMsg(r.URL.Query().Get("ok"))}
	if page == "reserved" {
		data["Reserved"], _ = p.Store.ReservedPorts(r.Context())
	}
	if page == "api-tokens" {
		data["APITokens"] = p.apiTokenRows(r.Context())
	}
	if page != "overview" && page != "clients" {
		return data
	}
	clients, _ := p.Store.ListClients(r.Context())
	rows := []clientRow{}
	onlineCount, totalRules := 0, 0
	for _, c := range clients {
		rules, _ := p.Store.ListRulesForClient(r.Context(), c.ID)
		online, _, _ := p.clientStatus(c)
		lastSeen := "从未连接"
		if !c.LastSeenAt.IsZero() {
			lastSeen = c.LastSeenAt.Format("2006-01-02 15:04")
		}
		if online {
			onlineCount++
		}
		for _, rule := range rules {
			if rule.Enabled {
				totalRules++
			}
		}
		rows = append(rows, clientRow{ID: c.ID, Name: c.Name, LastSeen: lastSeen, Online: online, RuleCount: len(rules)})
	}
	data["Clients"], data["OnlineCount"], data["ClientCount"], data["TotalRules"] = rows, onlineCount, len(rows), totalRules
	return data
}

func (p *Panel) handleIndex(w http.ResponseWriter, r *http.Request) {
	p.tmpl.ExecuteTemplate(w, "index.html", p.workspaceData(r, "overview"))
}

func (p *Panel) handleWorkspace(page string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p.tmpl.ExecuteTemplate(w, "index.html", p.workspaceData(r, page))
	}
}

func (p *Panel) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	base, _ := config.ParsePublicBaseURL(p.BaseURL)
	host := p.controlHost(base)
	fp := strings.TrimSpace(p.Fingerprint)
	if host == "" || !validFingerprintRegex.MatchString(fp) {
		p.redirectErr(w, r, "/onboard?err=control+endpoint+unavailable")
		return
	}
	r.ParseForm()
	ttlMin, _ := strconv.Atoi(r.FormValue("ttl"))
	if ttlMin <= 0 {
		ttlMin = 60
	}
	tok, err := p.Store.CreateRegisterToken(r.Context(), r.FormValue("label"), time.Duration(ttlMin)*time.Minute)
	if err != nil {
		p.Logger.Error("panel: operation failed", "error", err)
		p.redirectErr(w, r, "/onboard?err="+url.QueryEscape("internal error"))
		return
	}
	data := p.workspaceData(r, "onboard")
	if base != nil && base.Scheme == "https" && p.secureRequest(r) {
		data["NewToken"] = bootstrapCommand(base.String() + "/install_client.sh?token=" + tok.Token)
		data["NewTokenWindows"] = bootstrapPowerShellCommand(base.String() + "/install_client.ps1?token=" + tok.Token)
	} else {
		data["ClientConfig"] = true
		data["NewToken"] = fmt.Sprintf("[server]\naddr = %q\nport = %d\ntoken = %q\nfingerprint = %q\n",
			host, p.ControlPort, tok.Token, fp)
	}
	p.tmpl.ExecuteTemplate(w, "index.html", data)
}

func (p *Panel) handleCheckUpdate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	info, err := updater.CheckUpdate(r.Context(), version.Version)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]any{
			"ok":              false,
			"error":           err.Error(),
			"current_version": version.Version,
		})
		return
	}
	json.NewEncoder(w).Encode(map[string]any{
		"ok":   true,
		"info": info,
	})
}

// handleMetrics 以 Prometheus 文本格式导出规则级统计与客户端在线状态。
func (p *Panel) handleMetrics(w http.ResponseWriter, r *http.Request) {
	ok := false
	if p.MetricsToken != "" {
		if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") &&
			subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(h, "Bearer ")), []byte(p.MetricsToken)) == 1 {
			ok = true
		}
	}
	if !ok && !p.authed(r) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="opennofrp-metrics"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	rules, err := p.Store.ListAllEnabledRules(r.Context())
	if err != nil {
		http.Error(w, "failed to list rules", http.StatusInternalServerError)
		return
	}
	labels := make(map[uint32]listener.RuleLabel, len(rules))
	for _, ru := range rules {
		labels[uint32(ru.ID)] = listener.RuleLabel{ClientID: ru.ClientID, Name: ru.Name, Protocol: ru.Protocol, Port: ru.RemotePort}
	}
	var stats []listener.RuleStats
	if p.RuleStats != nil {
		stats = p.RuleStats()
	}
	online := func(clientID string) bool {
		if p.ClientStatus == nil {
			return false
		}
		o, _, _ := p.ClientStatus(clientID)
		return o
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	listener.WritePrometheus(w, stats, labels, online)
}

// ---- 客户端页面 ----------------------------------------------------------

func (p *Panel) handleClientPage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	c, err := p.Store.GetClient(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	rules, _ := p.Store.ListRulesForClient(r.Context(), id)
	lastSeen := "从未连接"
	if !c.LastSeenAt.IsZero() {
		lastSeen = c.LastSeenAt.Format("2006-01-02 15:04")
	}
	online, clientVersion, caps := p.clientStatus(c)
	// 有 HTTP 规则且 Client 在线但不支持 dial_ack 时，在页面上提示升级。
	outdated := false
	if online && !protocol.HasCapability(caps, protocol.CapDialAck) {
		for _, ru := range rules {
			if ru.Protocol == "http" {
				outdated = true
				break
			}
		}
	}

	// Keep legacy edit links working while rendering a dedicated editor page.
	var editRule *store.Rule
	editID := r.PathValue("ruleID")
	if editID == "" {
		editID = r.URL.Query().Get("edit")
	}
	editorPage := strings.HasSuffix(r.URL.Path, "/rules/new") || editID != ""
	if editID != "" {
		eid, err := strconv.ParseInt(editID, 10, 64)
		if err != nil || eid <= 0 {
			http.NotFound(w, r)
			return
		}
		er, err := p.Store.GetRule(r.Context(), eid)
		if err != nil || er.ClientID != c.ID {
			http.NotFound(w, r)
			return
		}
		editRule = &er
	}
	pageTitle := "机器详情"
	if editorPage {
		pageTitle = "创建新隧道"
		if editRule != nil {
			pageTitle = "编辑隧道"
		}
	}

	// 规则实时统计（活跃连接、流量、后端错误），按规则 ID 索引供模板使用。
	statsByRule := map[int64]listener.RuleStats{}
	if p.RuleStats != nil {
		for _, s := range p.RuleStats() {
			statsByRule[int64(s.RuleID)] = s
		}
	}

	p.tmpl.ExecuteTemplate(w, "client.html", map[string]any{
		"Page": "clients", "PageTitle": pageTitle, "EditorPage": editorPage,
		"Stats": statsByRule,
		"Client": struct {
			ID, Name, LastSeen string
		}{ID: c.ID, Name: c.Name, LastSeen: lastSeen},
		"Online":          online,
		"ClientVersion":   clientVersion,
		"CanUpdateClient": online && p.UpdateClient != nil && protocol.HasCapability(caps, protocol.CapSelfUpdate),
		"Outdated":        outdated,
		"Rules":           rules,
		"EditRule":        editRule,
		"CSRF":            csrfFrom(r),
		"Error":           friendlyMsg(r.URL.Query().Get("err")),
		"Notice":          friendlyMsg(r.URL.Query().Get("ok")),
	})
}

var (
	validDomainRegex = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
	validPathRegex   = regexp.MustCompile(`^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$`)
)

// maxOfflinePageBytes 限制自定义“服务不可用”页面的大小。
const maxOfflinePageBytes = 64 * 1024

// parseRuleForm 从表单解析并校验一条规则（创建与编辑共用）。excludeID 为正在
// 编辑的规则 ID（创建时为 0）。返回的 errKey 非空时表示校验失败，可直接放入
// ?err= 参数，由 friendlyMsg 翻译。
func (p *Panel) parseRuleForm(r *http.Request, clientID string, excludeID int64) (store.Rule, string) {
	protocol := r.FormValue("protocol")
	if protocol != "tcp" && protocol != "udp" && protocol != "tcp+udp" && protocol != "http" && protocol != "tls" {
		return store.Rule{}, "bad protocol"
	}
	localPort, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("local_port")))
	remotePort, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("remote_port")))
	if localPort <= 0 || localPort > 65535 || remotePort <= 0 || remotePort > 65535 {
		return store.Rule{}, "bad port"
	}
	reserved, _ := p.Store.ReservedPorts(r.Context())
	if reason, isReserved := reserved[uint16(remotePort)]; isReserved {
		return store.Rule{}, fmt.Sprintf("remote_port %d is reserved (%s)", remotePort, reason)
	}
	localIP := strings.TrimSpace(r.FormValue("local_ip"))
	if localIP == "" {
		localIP = "127.0.0.1"
	}
	if net.ParseIP(localIP) == nil {
		return store.Rule{}, "bad local ip"
	}
	rule := store.Rule{
		ID: excludeID, ClientID: clientID, Name: strings.TrimSpace(r.FormValue("name")), Protocol: protocol,
		LocalIP: localIP, LocalPort: uint16(localPort), RemotePort: uint16(remotePort),
		PreserveSourceIP: r.FormValue("preserve_source_ip") == "1",
		Enabled:          r.FormValue("enabled") == "1",
	}
	if protocol == "http" {
		domains := store.SplitDomains(r.FormValue("domains"))
		for _, d := range domains {
			if len(d) > 253 || !validDomainRegex.MatchString(d) {
				return store.Rule{}, "bad domain " + d
			}
		}
		pathPrefix := store.NormalizePathPrefix(r.FormValue("path_prefix"))
		if !validPathRegex.MatchString(pathPrefix) {
			return store.Rule{}, "bad path prefix"
		}
		offlinePage := r.FormValue("offline_page")
		if len(offlinePage) > maxOfflinePageBytes {
			return store.Rule{}, "offline page too large"
		}
		rule.Domains = strings.Join(domains, ",")
		if pathPrefix != "/" {
			rule.PathPrefix = pathPrefix
		}
		rule.OfflinePage = offlinePage

		// 真实 IP 来源优先级：表单中按顺序提交多个 ip_sources 值（或单个逗号分隔值）。
		rawSources := strings.Join(r.Form["ip_sources"], ",")
		for _, s := range strings.FieldsFunc(rawSources, func(c rune) bool { return c == ',' || c == ' ' }) {
			known := false
			for _, k := range listener.KnownIPSources {
				if strings.EqualFold(s, k) {
					known = true
					break
				}
			}
			if !known {
				return store.Rule{}, "bad ip source " + s
			}
		}
		rule.IPSources = strings.Join(listener.ParseIPSources(rawSources), ",")

		trusted := strings.TrimSpace(r.FormValue("trusted_proxies"))
		if _, bad := listener.ParseTrustedProxies(trusted); len(bad) > 0 {
			return store.Rule{}, "bad trusted proxy " + bad[0]
		}
		rule.TrustedProxies = strings.Join(strings.FieldsFunc(trusted, func(c rune) bool {
			return c == ',' || c == ' ' || c == ';' || c == '\n' || c == '\r' || c == '\t'
		}), ",")

		// HTTPS：tls_mode = "" / "acme" / "custom"。
		tlsMode := strings.TrimSpace(r.FormValue("tls_mode"))
		switch tlsMode {
		case "":
		case "acme":
			hasExact := false
			for _, d := range domains {
				if !strings.HasPrefix(d, "*.") {
					hasExact = true
				}
			}
			if !hasExact {
				return store.Rule{}, "acme needs domain"
			}
		case "custom":
			certPEM := strings.TrimSpace(r.FormValue("tls_cert"))
			keyPEM := strings.TrimSpace(r.FormValue("tls_key"))
			if certPEM == "" && keyPEM == "" && excludeID > 0 {
				// 编辑时留空表示沿用已保存的证书。
				if old, err := p.Store.GetRule(r.Context(), excludeID); err == nil && old.TLSMode == "custom" {
					certPEM, keyPEM = old.TLSCert, old.TLSKey
				}
			}
			if certPEM == "" || keyPEM == "" {
				return store.Rule{}, "tls cert required"
			}
			if err := listener.ValidateCertPair(certPEM, keyPEM); err != nil {
				return store.Rule{}, "bad tls cert"
			}
			rule.TLSCert, rule.TLSKey = certPEM, keyPEM
		default:
			return store.Rule{}, "bad tls mode"
		}
		rule.TLSMode = tlsMode
		if tlsMode != "" && r.FormValue("redirect_https") == "1" {
			if len(domains) == 0 {
				return store.Rule{}, "redirect needs domain"
			}
			rule.RedirectHTTPS = "1"
		}

		// 路由选项：剥离前缀、Host 改写、自定义头、Basic Auth、IP 白名单、404 页面。
		if r.FormValue("strip_prefix") == "1" && rule.PathPrefix != "" {
			rule.StripPrefix = "1"
		}
		hostRewrite := strings.TrimSpace(r.FormValue("host_rewrite"))
		if hostRewrite != "" {
			h := hostRewrite
			if hh, port, err := net.SplitHostPort(hostRewrite); err == nil {
				if pn, err := strconv.Atoi(port); err != nil || pn <= 0 || pn > 65535 {
					return store.Rule{}, "bad host rewrite"
				}
				h = hh
			}
			if net.ParseIP(h) == nil && (len(h) > 253 || strings.HasPrefix(h, "*.") || !validDomainRegex.MatchString(strings.ToLower(h))) {
				return store.Rule{}, "bad host rewrite"
			}
		}
		rule.HostRewrite = hostRewrite
		reqHeaders := strings.TrimSpace(r.FormValue("req_headers"))
		if err := listener.ValidateHeaderOps(reqHeaders); err != nil {
			return store.Rule{}, "bad req headers"
		}
		rule.ReqHeaders = reqHeaders
		respHeaders := strings.TrimSpace(r.FormValue("resp_headers"))
		if err := listener.ValidateHeaderOps(respHeaders); err != nil {
			return store.Rule{}, "bad resp headers"
		}
		rule.RespHeaders = respHeaders

		// Basic Auth：每行 "user:password"；若密码部分已是 bcrypt 哈希（编辑时回显的
		// 已保存值）则原样保留，否则视为明文并哈希后保存。
		var authLines []string
		for _, line := range strings.Split(strings.ReplaceAll(r.FormValue("basic_auth"), "\r\n", "\n"), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			user, pass, ok := strings.Cut(line, ":")
			user = strings.TrimSpace(user)
			if !ok || user == "" || pass == "" || strings.ContainsAny(user, " \t") {
				return store.Rule{}, "bad basic auth"
			}
			if !(strings.HasPrefix(pass, "$2a$") || strings.HasPrefix(pass, "$2b$") || strings.HasPrefix(pass, "$2y$")) {
				h, err := listener.HashBasicAuthPassword(pass)
				if err != nil {
					return store.Rule{}, "bad basic auth"
				}
				pass = h
			}
			authLines = append(authLines, user+":"+pass)
		}
		basicAuth := strings.Join(authLines, "\n")
		if _, err := listener.ParseBasicAuth(basicAuth); err != nil {
			return store.Rule{}, "bad basic auth"
		}
		rule.BasicAuth = basicAuth

		ipAllow := strings.TrimSpace(r.FormValue("ip_allow"))
		if _, bad := listener.ParseTrustedProxies(ipAllow); len(bad) > 0 {
			return store.Rule{}, "bad ip allow " + bad[0]
		}
		rule.IPAllow = strings.Join(strings.FieldsFunc(ipAllow, func(c rune) bool {
			return c == ',' || c == ' ' || c == ';' || c == '\n' || c == '\r' || c == '\t'
		}), ",")

		notFoundPage := r.FormValue("not_found_page")
		if len(notFoundPage) > maxOfflinePageBytes {
			return store.Rule{}, "not found page too large"
		}
		rule.NotFoundPage = notFoundPage
	}
	if protocol == "tls" {
		// TLS 透传：只按 SNI 域名路由，不解密，证书由内网后端持有。
		domains := store.SplitDomains(r.FormValue("domains"))
		for _, d := range domains {
			if len(d) > 253 || !validDomainRegex.MatchString(d) {
				return store.Rule{}, "bad domain " + d
			}
		}
		rule.Domains = strings.Join(domains, ",")
	}
	// 规则级防护（所有协议通用）：黑白名单、单 IP 并发/速率上限、带宽上限。
	splitCIDRs := func(s string) string {
		return strings.Join(strings.FieldsFunc(s, func(c rune) bool {
			return c == ',' || c == ' ' || c == ';' || c == '\n' || c == '\r' || c == '\t'
		}), ",")
	}
	guardAllow := strings.TrimSpace(r.FormValue("guard_allow"))
	if _, bad := listener.ParseTrustedProxies(guardAllow); len(bad) > 0 {
		return store.Rule{}, "bad guard allow " + bad[0]
	}
	rule.GuardAllow = splitCIDRs(guardAllow)
	guardDeny := strings.TrimSpace(r.FormValue("guard_deny"))
	if _, bad := listener.ParseTrustedProxies(guardDeny); len(bad) > 0 {
		return store.Rule{}, "bad guard deny " + bad[0]
	}
	rule.GuardDeny = splitCIDRs(guardDeny)
	parseLimit := func(name string, max int) (int, bool) {
		v := strings.TrimSpace(r.FormValue(name))
		if v == "" {
			return 0, true
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > max {
			return 0, false
		}
		return n, true
	}
	var okLimit bool
	if rule.MaxConnsPerIP, okLimit = parseLimit("max_conns_per_ip", 1000000); !okLimit {
		return store.Rule{}, "bad guard limit"
	}
	if rule.ConnRatePerMin, okLimit = parseLimit("conn_rate_per_min", 1000000); !okLimit {
		return store.Rule{}, "bad guard limit"
	}
	if rule.BandwidthKBps, okLimit = parseLimit("bandwidth_kbps", 10000000); !okLimit {
		return store.Rule{}, "bad guard limit"
	}
	// Proxy Protocol v1/v2：Client 拨通后端后先写入 PROXY 头（tcp/http/tls 规则）。
	switch pp := strings.TrimSpace(r.FormValue("proxy_protocol")); pp {
	case "", "0":
	case "1", "2":
		if protocol == "udp" {
			return store.Rule{}, "proxy protocol udp"
		}
		rule.ProxyProtocol, _ = strconv.Atoi(pp)
	default:
		return store.Rule{}, "bad proxy protocol"
	}
	// 端口段规则：公网端口 remote_port..remote_port_end 依次映射到 local_port..（仅 tcp/udp/tcp+udp）。
	if v := strings.TrimSpace(r.FormValue("remote_port_end")); v != "" && v != "0" {
		end, err := strconv.Atoi(v)
		if err != nil || end < remotePort || end > 65535 {
			return store.Rule{}, "bad port range"
		}
		if end > remotePort {
			if protocol != "tcp" && protocol != "udp" && protocol != "tcp+udp" {
				return store.Rule{}, "port range protocol"
			}
			if end-remotePort+1 > 1000 || localPort+(end-remotePort) > 65535 {
				return store.Rule{}, "bad port range"
			}
			for port := remotePort; port <= end; port++ {
				if reason, isReserved := reserved[uint16(port)]; isReserved {
					return store.Rule{}, fmt.Sprintf("remote_port %d is reserved (%s)", port, reason)
				}
			}
			rule.RemotePortEnd = uint16(end)
		}
	}
	conflict, err := p.Store.RuleConflict(r.Context(), rule)
	if err != nil {
		return store.Rule{}, err.Error()
	}
	if conflict != nil {
		if (protocol == "http" && conflict.Protocol == "http") || (protocol == "tls" && conflict.Protocol == "tls") {
			return store.Rule{}, fmt.Sprintf("http route conflicts with rule %d", conflict.ID)
		}
		return store.Rule{}, fmt.Sprintf("remote_port %d already used", remotePort)
	}
	return rule, ""
}

func (p *Panel) handleCreateRule(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	clientID := r.PathValue("id")
	if _, err := p.Store.GetClient(r.Context(), clientID); err != nil {
		http.NotFound(w, r)
		return
	}
	rule, errKey := p.parseRuleForm(r, clientID, 0)
	if errKey != "" {
		p.redirectErr(w, r, "/clients/"+clientID+"/rules/new?err="+url.QueryEscape(errKey))
		return
	}
	if _, err := p.Store.CreateRule(r.Context(), rule); err != nil {
		p.Logger.Error("panel: operation failed", "error", err)
		p.redirectErr(w, r, "/clients/"+clientID+"/rules/new?err="+url.QueryEscape("internal error"))
		return
	}
	p.rulesChanged()
	http.Redirect(w, r, "/clients/"+clientID+"?ok=rule+created", http.StatusSeeOther)
}

// handleEditRule 覆盖一条现有规则的全部可变字段（ClientID 不可变）。
func (p *Panel) handleEditRule(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	id64, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	existing, err := p.Store.GetRule(r.Context(), id64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	rule, errKey := p.parseRuleForm(r, existing.ClientID, id64)
	if errKey != "" {
		p.redirectErr(w, r, fmt.Sprintf("/clients/%s/rules/%d/edit?err=%s", existing.ClientID, id64, url.QueryEscape(errKey)))
		return
	}
	if err := p.Store.UpdateRule(r.Context(), rule); err != nil {
		p.Logger.Error("panel: operation failed", "error", err)
		p.redirectErr(w, r, fmt.Sprintf("/clients/%s/rules/%d/edit?err=%s", existing.ClientID, id64, url.QueryEscape("internal error")))
		return
	}
	p.rulesChanged()
	http.Redirect(w, r, "/clients/"+existing.ClientID+"?ok=rule+saved", http.StatusSeeOther)
}

func (p *Panel) handleRenameClient(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	p.Store.RenameClient(r.Context(), r.PathValue("id"), r.FormValue("name"))
	http.Redirect(w, r, "/clients/"+r.PathValue("id"), http.StatusSeeOther)
}

func (p *Panel) handleDeleteClient(w http.ResponseWriter, r *http.Request) {
	p.Store.DeleteClient(r.Context(), r.PathValue("id"))
	p.rulesChanged()
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (p *Panel) handleToggleRule(w http.ResponseWriter, r *http.Request) {
	id64, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	rule, err := p.Store.GetRule(r.Context(), id64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := p.Store.SetRuleEnabled(r.Context(), id64, !rule.Enabled); err != nil {
		p.Logger.Warn("panel: cannot toggle rule", "id", id64, "error", err)
		p.redirectErr(w, r, "/clients/"+rule.ClientID+"?err=rule+toggle+failed")
		return
	}
	p.rulesChanged()
	http.Redirect(w, r, "/clients/"+rule.ClientID, http.StatusSeeOther)
}

func (p *Panel) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	id64, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	rule, err := p.Store.GetRule(r.Context(), id64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	p.Store.DeleteRule(r.Context(), id64)
	p.rulesChanged()
	http.Redirect(w, r, "/clients/"+rule.ClientID, http.StatusSeeOther)
}

func (p *Panel) handleAddReserved(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	port, _ := strconv.Atoi(r.FormValue("port"))
	if port > 0 && port <= 65535 {
		if err := p.Store.AddReservedPort(r.Context(), uint16(port), r.FormValue("reason")); err != nil {
			p.Logger.Error("panel: reserve port failed", "error", err)
			http.Error(w, "保存保留端口失败", http.StatusInternalServerError)
			return
		}
		p.rulesChanged()
	}
	http.Redirect(w, r, "/reserved", http.StatusSeeOther)
}

func (p *Panel) handleRemoveReserved(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	port, _ := strconv.Atoi(r.FormValue("port"))
	if port > 0 && port <= 65535 {
		p.Store.RemoveReservedPort(r.Context(), uint16(port))
	}
	http.Redirect(w, r, "/reserved", http.StatusSeeOther)
}

func (p *Panel) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	curPW := r.FormValue("current_password")
	newPW := r.FormValue("new_password")
	if len(newPW) < 12 || len(newPW) > 72 {
		p.redirectErr(w, r, "/account?err=password+too+short")
		return
	}

	p.passwordMu.Lock()
	defer p.passwordMu.Unlock()
	// 严格校验原密码
	ok, err := p.Store.SetAdminPasswordWithOld(r.Context(), curPW, newPW)
	if err != nil || !ok {
		p.redirectErr(w, r, "/account?err=invalid+current+password")
		return
	}

	// 为当前改密操作重新发放新 Session Cookie
	if !p.setSessionCookie(w, r) {
		return
	}
	http.Redirect(w, r, "/account?ok=password+changed", http.StatusSeeOther)
}

var (
	validFingerprintRegex = regexp.MustCompile(`^SHA256(:[0-9A-F]{2}){32}$`)
	validTokenRegex       = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
)

func escapeShellSingleQuote(s string) string {
	// 使用单引号包裹，并将内部的单引号替换为 '\''
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

var psSingleQuoteReplacer = strings.NewReplacer(
	"'", "''",
	"\u2018", "\u2018\u2018",
	"\u2019", "\u2019\u2019",
	"\u201a", "\u201a\u201a",
	"\u201b", "\u201b\u201b",
)

func escapePowerShellSingleQuote(s string) string {
	// PowerShell 词法器将 ASCII 单引号及 U+2018..U+201B 均视为单引号定界符，
	// 需各自双写转义以防引号逃逸。
	return "'" + psSingleQuoteReplacer.Replace(s) + "'"
}

func (p *Panel) handleInstallScript(w http.ResponseWriter, r *http.Request) {
	base, ok := p.bootstrapURL(w, r)
	if !ok {
		return
	}
	token := r.URL.Query().Get("token")
	if token == "" || len(token) > 64 || !validTokenRegex.MatchString(token) {
		http.Error(w, "missing or invalid token format", http.StatusBadRequest)
		return
	}

	// 强校验 Token 有效性：必须在数据库中存在且未过期、未消费
	valid, err := p.Store.CheckRegisterTokenValid(r.Context(), token)
	if err != nil || !valid {
		http.Error(w, "invalid or expired registration token", http.StatusForbidden)
		return
	}

	// HIGH-1 修复：绝不信任外部 query 传入的 fingerprint 参数，强制使用服务端自身的有效指纹
	fp := strings.TrimSpace(p.Fingerprint)
	if !validFingerprintRegex.MatchString(fp) {
		http.Error(w, "control certificate fingerprint unavailable", http.StatusServiceUnavailable)
		return
	}
	host := p.controlHost(base)

	w.Header().Set("Content-Type", "text/x-shellscript")
	fmt.Fprintf(w, clientInstallScriptTemplate,
		escapeShellSingleQuote(host),
		p.ControlPort,
		escapeShellSingleQuote(token),
		escapeShellSingleQuote(fp),
		escapeShellSingleQuote(base.String()),
		updater.ReleaseScript,
	)
}

func (p *Panel) handleInstallScriptPS1(w http.ResponseWriter, r *http.Request) {
	base, ok := p.bootstrapURL(w, r)
	if !ok {
		return
	}
	token := r.URL.Query().Get("token")
	if token == "" || len(token) > 64 || !validTokenRegex.MatchString(token) {
		http.Error(w, "missing or invalid token format", http.StatusBadRequest)
		return
	}

	// 强校验 Token 有效性：必须在数据库中存在且未过期、未消费
	valid, err := p.Store.CheckRegisterTokenValid(r.Context(), token)
	if err != nil || !valid {
		http.Error(w, "invalid or expired registration token", http.StatusForbidden)
		return
	}

	// 绝不信任外部 query 传入的 fingerprint 参数，强制使用服务端自身的有效指纹
	fp := strings.TrimSpace(p.Fingerprint)
	if !validFingerprintRegex.MatchString(fp) {
		http.Error(w, "control certificate fingerprint unavailable", http.StatusServiceUnavailable)
		return
	}
	host := p.controlHost(base)
	if host == "" || strings.ContainsAny(host, "\r\n") {
		http.Error(w, "control endpoint unavailable", http.StatusServiceUnavailable)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintf(w, clientInstallScriptPS1Template,
		escapePowerShellSingleQuote(host),
		p.ControlPort,
		escapePowerShellSingleQuote(token),
		escapePowerShellSingleQuote(fp),
		escapePowerShellSingleQuote(base.String()),
		updater.ReleasePowerShellScript,
	)
}

func (p *Panel) handleDownload(w http.ResponseWriter, r *http.Request) {
	if p.ClientBinDir == "" {
		http.NotFound(w, r)
		return
	}
	rawName := r.PathValue("name")
	name := filepath.Base(filepath.Clean(rawName))
	if name == "." || name == "/" || name == "" || strings.Contains(rawName, "/") || strings.Contains(rawName, "\\") {
		http.NotFound(w, r)
		return
	}
	filePath := filepath.Join(p.ClientBinDir, name)
	info, err := os.Stat(filePath)
	if err != nil || !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	http.ServeFile(w, r, filePath)
}

// ---- 辅助函数 -------------------------------------------------------------

// clientStatus 返回 Client 的在线状态、版本与能力。优先使用 Server 核心注入的实时
// 会话信息；未注入时回退为基于 LastSeen（2 分钟内）的判断。
func (p *Panel) clientStatus(c store.Client) (bool, string, []string) {
	if p.ClientStatus != nil {
		return p.ClientStatus(c.ID)
	}
	return !c.LastSeenAt.IsZero() && time.Since(c.LastSeenAt) < 2*time.Minute, "", nil
}

func (p *Panel) rulesChanged() {
	if p.OnRules != nil {
		p.OnRules()
	}
}

func (p *Panel) redirectErr(w http.ResponseWriter, r *http.Request, url string) {
	http.Redirect(w, r, url, http.StatusSeeOther)
}

func (p *Panel) proxyTrusted(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	for _, network := range p.TrustedProxies {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func (p *Panel) secureRequest(r *http.Request) bool {
	return r.TLS != nil || (p.proxyTrusted(r) && r.Header.Get("X-Forwarded-Proto") == "https")
}

func (p *Panel) requestIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if p.proxyTrusted(r) {
		if ip := net.ParseIP(r.Header.Get("X-Real-IP")); ip != nil {
			return ip.String()
		}
	}
	return host
}

func (p *Panel) bootstrapURL(w http.ResponseWriter, r *http.Request) (*url.URL, bool) {
	u, err := config.ParsePublicBaseURL(p.BaseURL)
	if err != nil || u.Scheme != "https" || !p.secureRequest(r) {
		http.Error(w, "一键脚本和迁移下载需要 HTTPS，请配置 HTTPS public_base_url", http.StatusForbidden)
		return nil, false
	}
	return u, true
}

func (p *Panel) controlHost(base *url.URL) string {
	if p.ControlHost != "" && p.ControlHost != "0.0.0.0" && p.ControlHost != "::" {
		return p.ControlHost
	}
	if base != nil {
		return base.Hostname()
	}
	return ""
}

func bootstrapCommand(raw string) string {
	return "(tmp=$(mktemp) && trap 'rm -f -- \"$tmp\"' EXIT && " +
		"status=$(curl --proto '=https' -fsS --max-filesize 1048576 --max-time 30 -w '%{http_code}' -o \"$tmp\" " +
		escapeShellSingleQuote(raw) + ") && [ \"$status\" = 200 ] && sudo bash \"$tmp\")"
}

func bootstrapPowerShellCommand(scriptURL string) string {
	return "& { $ErrorActionPreference='Stop'; " +
		"try { [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12 -bor 12288 } " +
		"catch { [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12 }; " +
		"$tmp=Join-Path ([IO.Path]::GetTempPath()) ('opennofrp-install-'+[Guid]::NewGuid().ToString('N')+'.ps1'); " +
		"try { Invoke-WebRequest -UseBasicParsing -Uri " + escapePowerShellSingleQuote(scriptURL) +
		" -OutFile $tmp -TimeoutSec 30 -MaximumRedirection 0; " +
		"$n=(Get-Item -LiteralPath $tmp).Length; if ($n -le 0 -or $n -gt 1048576) { throw 'Invalid installer size' }; " +
		"powershell.exe -NoProfile -ExecutionPolicy Bypass -File $tmp; " +
		"if ($LASTEXITCODE -ne 0) { throw ('Installer failed with exit code ' + $LASTEXITCODE) } } " +
		"finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue } }"
}

const clientInstallScriptTemplate = `#!/bin/bash
# OpenNoFrp internal-client one-time install script, generated by the
# admin panel. The --token baked below is SINGLE-USE: after this machine
# completes its first registration it persists permanent credentials to
# the client credentials file and any later copy of this command
# will fail to re-register a second machine.
# Supports Linux (systemd) and macOS (launchd).
set -euo pipefail
SERVER_HOST=%s
SERVER_PORT=%d
TOKEN=%s
FINGERPRINT=%s
BASE_URL=%s

OS_NAME="$(uname -s)"
case "$OS_NAME" in
  Linux)    PLATFORM=linux ;;
  Darwin)   PLATFORM=darwin ;;
  *) echo "[opennofrp] ERROR: unsupported OS: $OS_NAME" >&2; exit 1 ;;
esac

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    *) echo "unsupported arch: $(uname -m)" >&2; exit 1 ;;
  esac
}

ARCH="$(detect_arch)"
ASSET_NAME="opennofrp-client-$PLATFORM-$ARCH"
echo "[opennofrp] downloading client for $PLATFORM/$ARCH"
TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT
CLIENT_BIN="$TMP/opennofrp-client"

%s

release_metadata "$TMP"
download_release_asset "$ASSET_NAME" "$CLIENT_BIN" "$BASE_URL/dl/$ASSET_NAME"
chmod 0755 "$CLIENT_BIN"

write_client_config() {
  cat > "$1" <<EOF
[server]
addr = "$SERVER_HOST"
port = $SERVER_PORT
token = "$TOKEN"
fingerprint = "$FINGERPRINT"
heartbeat_interval_seconds = 10
reconnect_min_seconds = 1
reconnect_max_seconds = 60

[log]
level = "info"
EOF
  chmod 0600 "$1"
}

if [ "$PLATFORM" = "linux" ]; then
  if systemctl show -p ExecStart --value opennofrp-client.service 2>/dev/null | grep -Fq '/opt/opennofrp/opennofrp-client'; then
    echo "Legacy client installation detected. Follow the upgrade notes before installing." >&2
    exit 1
  fi
  for dir in /opt/opennofrp-client /etc/opennofrp-client /var/lib/opennofrp-client; do
    if [ -L "$dir" ]; then echo "Refusing symlink: $dir" >&2; exit 1; fi
    install -d -o root -g root -m 0700 "$dir"
  done
  if systemctl is-active --quiet opennofrp-client 2>/dev/null; then
    echo "[opennofrp] stopping running client service before upgrade..."
    systemctl stop opennofrp-client || true
  fi
  install -m 0755 "$CLIENT_BIN" /opt/opennofrp-client/opennofrp-client

  if [ -n "$TOKEN" ]; then
    echo "[opennofrp] applying new registration token and updating client configuration..."
    rm -f /etc/opennofrp-client/client_credentials.toml
    write_client_config /etc/opennofrp-client/client.toml
  elif [ ! -f /etc/opennofrp-client/client.toml ]; then
    write_client_config /etc/opennofrp-client/client.toml
  else
    echo "[opennofrp] existing /etc/opennofrp-client/client.toml kept (config preserved)"
  fi

  cat > /etc/systemd/system/opennofrp-client.service <<UNIT
[Unit]
Description=OpenNoFrp Client
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/opt/opennofrp-client/opennofrp-client -c /etc/opennofrp-client/client.toml -state-dir /var/lib/opennofrp-client
ExecStopPost=/opt/opennofrp-client/opennofrp-client tproxy-teardown -state-dir /var/lib/opennofrp-client
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
UNIT

  systemctl daemon-reload
  systemctl enable --now opennofrp-client
else
  # macOS: /Library/Application Support 布局 + launchd 系统级守护
  APP_DIR="/Library/Application Support/OpenNoFrp"
  PLIST="/Library/LaunchDaemons/org.opennofrp.client.plist"
  if [ -L "$APP_DIR" ]; then echo "Refusing symlink: $APP_DIR" >&2; exit 1; fi
  install -d -o root -g wheel -m 0700 "$APP_DIR"
  if launchctl list org.opennofrp.client >/dev/null 2>&1; then
    echo "[opennofrp] stopping running client service before upgrade..."
    launchctl bootout system/org.opennofrp.client 2>/dev/null || launchctl remove org.opennofrp.client 2>/dev/null || true
  fi
  install -m 0755 "$CLIENT_BIN" "$APP_DIR/opennofrp-client"

  if [ -n "$TOKEN" ]; then
    echo "[opennofrp] applying new registration token and updating client configuration..."
    rm -f "$APP_DIR/client_credentials.toml"
    write_client_config "$APP_DIR/client.toml"
  elif [ ! -f "$APP_DIR/client.toml" ]; then
    write_client_config "$APP_DIR/client.toml"
  else
    echo "[opennofrp] existing $APP_DIR/client.toml kept (config preserved)"
  fi

  cat > "$PLIST" <<UNIT
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>org.opennofrp.client</string>
  <key>ProgramArguments</key>
  <array>
    <string>$APP_DIR/opennofrp-client</string>
    <string>-c</string>
    <string>$APP_DIR/client.toml</string>
    <string>-state-dir</string>
    <string>$APP_DIR</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>2</integer>
  <key>StandardOutPath</key>
  <string>$APP_DIR/opennofrp-client.log</string>
  <key>StandardErrorPath</key>
  <string>$APP_DIR/opennofrp-client.log</string>
</dict>
</plist>
UNIT
  chmod 0644 "$PLIST"

  launchctl bootstrap system "$PLIST" 2>/dev/null || launchctl load -w "$PLIST"
  echo "[opennofrp] client installed and started (launchd: org.opennofrp.client)"
  echo "[opennofrp] note: macOS 支持 IPv4 回环后端的 IPv4 来源地址保留，需启用默认 PF 锚点"
  echo "[opennofrp] watch: tail -f \"$APP_DIR/opennofrp-client.log\""
  exit 0
fi

echo "[opennofrp] client installed and started"
echo "[opennofrp] watch: journalctl -u opennofrp-client -f"
`

const clientInstallScriptPS1Template = `# OpenNoFrp internal-client one-time install script for Windows, generated by
# the admin panel. The registration token baked below is SINGLE-USE: after this
# machine completes its first registration it persists permanent credentials to
# client_credentials.toml and any later copy will fail to re-register a second machine.
# Pure ASCII for reliable execution under Windows PowerShell 5.1 and PowerShell 7+.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ServerHost = %s
$ServerPort = %d
$Token = %s
$Fingerprint = %s
$BaseUrl = %s
$ServiceName = 'OpenNoFrpClient'
$HealthCheckSeconds = 8

function Write-Info {
    param([string]$Message)
    Write-Host "[opennofrp] $Message"
}

function Write-ErrMsg {
    param([string]$Message)
    [Console]::Error.WriteLine("[opennofrp] ERROR: $Message")
}

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-SystemToolPath {
    param([Parameter(Mandatory = $true)][string]$Name)
    if (-not [string]::IsNullOrWhiteSpace($env:SystemRoot)) {
        $candidate = Join-Path (Join-Path $env:SystemRoot 'System32') $Name
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return $candidate
        }
    }
    return $Name
}

function Invoke-NativeCommand {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$Arguments = @()
    )
    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = & $FilePath @Arguments 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    $text = ($output | ForEach-Object { $_.ToString() }) -join [Environment]::NewLine
    return [PSCustomObject]@{
        ExitCode = $code
        Output   = $text
    }
}

function Assert-NotReparsePoint {
    param([Parameter(Mandatory = $true)][string]$Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($null -ne $item) {
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing symbolic link or reparse point: $Path"
        }
    }
}

function Resolve-SafeDirectoryPath {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Label
    )
    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw "$Label path must not be empty."
    }
    if ($Path -match '^\\\\[.?]\\') {
        throw "Refusing device path for ${Label}: $Path"
    }
    $resolvedPsPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    $fullRaw = [System.IO.Path]::GetFullPath($resolvedPsPath)
    $full = $fullRaw.TrimEnd('\', '/')
    $root = [System.IO.Path]::GetPathRoot($fullRaw).TrimEnd('\', '/')
    if ([string]::IsNullOrWhiteSpace($full) -or $full -ieq $root) {
        throw "Refusing root directory for ${Label}: $full"
    }

    $winDirSpecial = ''
    try {
        $winDirSpecial = [System.Environment]::GetFolderPath([System.Environment+SpecialFolder]::Windows)
    } catch {
        $winDirSpecial = ''
    }
    foreach ($sysRoot in @($env:SystemRoot, $env:windir, $winDirSpecial)) {
        if ([string]::IsNullOrWhiteSpace($sysRoot)) {
            continue
        }
        $normSysRoot = [System.IO.Path]::GetFullPath($sysRoot).TrimEnd('\', '/')
        if ($full -ieq $normSysRoot -or $full.StartsWith($normSysRoot + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "Refusing Windows system directory for ${Label}: $full"
        }
    }

    $forbidden = @(
        $env:SystemRoot,
        $env:windir,
        $winDirSpecial,
        $env:ProgramFiles,
        $env:ProgramW6432,
        ${env:ProgramFiles(x86)},
        $env:ProgramData,
        $env:ALLUSERSPROFILE,
        $env:USERPROFILE,
        $env:PUBLIC,
        $env:TEMP,
        $env:TMP,
        [System.IO.Path]::GetTempPath()
    )
    foreach ($dir in $forbidden) {
        if ([string]::IsNullOrWhiteSpace($dir)) {
            continue
        }
        $normForbidden = [System.IO.Path]::GetFullPath($dir).TrimEnd('\', '/')
        if ($full -ieq $normForbidden) {
            throw "Refusing system directory for ${Label}: $full"
        }
    }

    Assert-NotReparsePoint -Path $full
    $parent = Split-Path -Path $full -Parent
    if (-not [string]::IsNullOrWhiteSpace($parent) -and ($parent.TrimEnd('\', '/') -ine $root)) {
        Assert-NotReparsePoint -Path $parent
    }
    return $full
}

function Get-WindowsGoArch {
    try {
        $osArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToUpperInvariant()
        switch ($osArch) {
            'X64'   { return 'amd64' }
            'ARM64' { return 'arm64' }
            'X86'   { return '386' }
        }
    } catch {
        # Fall back to environment variables on older .NET runtimes.
    }

    $rawArch = $env:PROCESSOR_ARCHITEW6432
    if ([string]::IsNullOrWhiteSpace($rawArch)) {
        $rawArch = $env:PROCESSOR_ARCHITECTURE
    }
    if ([string]::IsNullOrWhiteSpace($rawArch)) {
        throw 'Unable to detect Windows CPU architecture.'
    }
    switch ($rawArch.Trim().ToUpperInvariant()) {
        'AMD64' { return 'amd64' }
        'X64'   { return 'amd64' }
        'ARM64' { return 'arm64' }
        'X86'   { return '386' }
        default { throw "Unsupported Windows architecture: $rawArch" }
    }
}

function Format-TomlBasicString {
    param([string]$Value)
    if ($null -eq $Value) { return '""' }
    $escaped = $Value.Replace('\', '\\').Replace('"', '\"')
    return '"' + $escaped + '"'
}

function Protect-OpenNoFrpDataDir {
    param([Parameter(Mandatory = $true)][string]$Path)
    $icacls = Get-SystemToolPath -Name 'icacls.exe'
    $res = Invoke-NativeCommand -FilePath $icacls -Arguments @(
        $Path,
        '/inheritance:r',
        '/grant:r', '*S-1-5-18:(OI)(CI)F',
        '/grant:r', '*S-1-5-32-544:(OI)(CI)F'
    )
    if ($res.ExitCode -ne 0) {
        throw "Failed to tighten ACL on '$Path' (icacls exit $($res.ExitCode)): $($res.Output)"
    }
}

function Get-OpenNoFrpServiceInfo {
    param([Parameter(Mandatory = $true)][string]$Name)
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        return $null
    }
    $state = $svc.Status.ToString()
    [uint32]$procId = 0
    try {
        $cim = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'" -ErrorAction Stop
        if ($null -ne $cim) {
            if (-not [string]::IsNullOrWhiteSpace($cim.State)) {
                $state = $cim.State
            }
            if ($null -ne $cim.ProcessId) {
                $procId = [uint32]$cim.ProcessId
            }
        }
    } catch {
        # Fallback to ServiceController state when CIM is unavailable.
    }
    return [PSCustomObject]@{
        Name      = $Name
        State     = $state
        ProcessId = $procId
    }
}

function Stop-OpenNoFrpService {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [int]$TimeoutSeconds = 20
    )
    $info = Get-OpenNoFrpServiceInfo -Name $Name
    if ($null -eq $info) {
        return
    }
    $oldPid = $info.ProcessId
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $nextStopAttempt = [DateTime]::MinValue
    while ((Get-Date) -lt $deadline) {
        $cur = Get-OpenNoFrpServiceInfo -Name $Name
        if ($null -eq $cur -or $cur.State -ieq 'Stopped') {
            break
        }
        if ($cur.ProcessId -gt 0) {
            $oldPid = $cur.ProcessId
        }
        $isStopPending = ($cur.State -ieq 'StopPending' -or $cur.State -ieq 'Stop Pending')
        if (-not $isStopPending -and (Get-Date) -ge $nextStopAttempt) {
            Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
            $nextStopAttempt = (Get-Date).AddSeconds(2)
        }
        Start-Sleep -Milliseconds 250
    }
    $final = Get-OpenNoFrpServiceInfo -Name $Name
    if ($null -ne $final -and $final.State -ine 'Stopped') {
        throw "Timed out waiting for service '$Name' to stop (state=$($final.State))."
    }
    if ($oldPid -gt 0) {
        $procDeadline = (Get-Date).AddSeconds(5)
        while ((Get-Date) -lt $procDeadline) {
            if ($null -eq (Get-Process -Id $oldPid -ErrorAction SilentlyContinue)) {
                break
            }
            Start-Sleep -Milliseconds 200
        }
    }
}

function Test-OpenNoFrpServiceHealth {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [int]$Seconds = 8,
        [int]$StartTimeoutSeconds = 15
    )
    $startDeadline = (Get-Date).AddSeconds($StartTimeoutSeconds)
    [uint32]$initialPid = 0
    $stoppedCount = 0

    while ((Get-Date) -lt $startDeadline) {
        $info = Get-OpenNoFrpServiceInfo -Name $Name
        if ($null -eq $info) {
            return $false
        }
        if ($info.State -eq 'Running') {
            if ($info.ProcessId -gt 0) {
                $initialPid = $info.ProcessId
                break
            }
            Start-Sleep -Milliseconds 500
            $recheck = Get-OpenNoFrpServiceInfo -Name $Name
            if ($null -ne $recheck -and $recheck.State -eq 'Running') {
                $initialPid = $recheck.ProcessId
                break
            }
        } elseif ($info.State -eq 'Stopped') {
            $stoppedCount++
            if ($stoppedCount -ge 2) {
                return $false
            }
        }
        Start-Sleep -Milliseconds 500
    }

    $afterStart = Get-OpenNoFrpServiceInfo -Name $Name
    if ($null -eq $afterStart -or $afterStart.State -ne 'Running') {
        return $false
    }

    for ($i = 1; $i -le $Seconds; $i++) {
        Start-Sleep -Seconds 1
        $cur = Get-OpenNoFrpServiceInfo -Name $Name
        if ($null -eq $cur -or $cur.State -ne 'Running') {
            return $false
        }
        if ($initialPid -gt 0) {
            if ($cur.ProcessId -eq 0 -or $cur.ProcessId -ne $initialPid) {
                return $false
            }
            if ($null -eq (Get-Process -Id $initialPid -ErrorAction SilentlyContinue)) {
                return $false
            }
        }
    }
    return $true
}

if (-not (Test-IsAdministrator)) {
    Write-ErrMsg 'This installer must be run from an elevated Administrator PowerShell session.'
    exit 1
}

%s

$programFilesRoot = if (-not [string]::IsNullOrWhiteSpace($env:ProgramW6432)) {
    $env:ProgramW6432
} elseif (-not [string]::IsNullOrWhiteSpace($env:ProgramFiles)) {
    $env:ProgramFiles
} else {
    'C:\Program Files'
}
$programDataRoot = if (-not [string]::IsNullOrWhiteSpace($env:ProgramData)) {
    $env:ProgramData
} elseif (-not [string]::IsNullOrWhiteSpace($env:ALLUSERSPROFILE)) {
    $env:ALLUSERSPROFILE
} else {
    'C:\ProgramData'
}
$rawInstallDir = if (-not [string]::IsNullOrWhiteSpace($env:OPENNOFRP_INSTALL_DIR)) {
    $env:OPENNOFRP_INSTALL_DIR
} else {
    Join-Path $programFilesRoot 'OpenNoFrp\client'
}
$rawDataDir = if (-not [string]::IsNullOrWhiteSpace($env:OPENNOFRP_DATA_DIR)) {
    $env:OPENNOFRP_DATA_DIR
} else {
    Join-Path $programDataRoot 'OpenNoFrp\client'
}

try {
    $InstallDir = Resolve-SafeDirectoryPath -Path $rawInstallDir -Label 'InstallDir'
    $DataDir = Resolve-SafeDirectoryPath -Path $rawDataDir -Label 'DataDir'
} catch {
    Write-ErrMsg $_.Exception.Message
    exit 1
}

$BinaryDest = Join-Path $InstallDir 'opennofrp-client.exe'
$BinaryBak = "$BinaryDest.bak"
$BinaryNew = "$BinaryDest.new"
$ConfigFile = Join-Path $DataDir 'client.toml'
$CredFile = Join-Path $DataDir 'client_credentials.toml'

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ('opennofrp-onboard-' + [Guid]::NewGuid().ToString('N'))
$StageBin = Join-Path $TmpDir 'opennofrp-client.exe'
$backupSuffix = '.onboard-bak-' + [Guid]::NewGuid().ToString('N')
$ConfigBak = Join-Path $DataDir ('client.toml' + $backupSuffix)
$CredBak = Join-Path $DataDir ('client_credentials.toml' + $backupSuffix)

$swapStarted = $false
$rollbackDone = $false
$wasRunning = $false

function Invoke-OnboardRollback {
    if ($script:rollbackDone) { return }
    $script:rollbackDone = $true
    Write-ErrMsg 'Startup failed; rolling back to previous installation...'
    try {
        Stop-OpenNoFrpService -Name $ServiceName -TimeoutSeconds 20
    } catch {
        # Best effort stop during rollback.
    }
    if (Test-Path -LiteralPath $BinaryBak -PathType Leaf) {
        try { Move-Item -LiteralPath $BinaryBak -Destination $BinaryDest -Force } catch {}
    }
    if (Test-Path -LiteralPath $ConfigBak -PathType Leaf) {
        try { Copy-Item -LiteralPath $ConfigBak -Destination $ConfigFile -Force } catch {}
        Remove-Item -LiteralPath $ConfigBak -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $CredBak -PathType Leaf) {
        try { Copy-Item -LiteralPath $CredBak -Destination $CredFile -Force } catch {}
        Remove-Item -LiteralPath $CredBak -Force -ErrorAction SilentlyContinue
    }
    if ($script:wasRunning) {
        try { Start-Service -Name $ServiceName -ErrorAction SilentlyContinue } catch {}
    }
}

try {
    New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

    $Arch = Get-WindowsGoArch
    $AssetName = "opennofrp-client-windows-$Arch.exe"
    Write-Info "Downloading verified client for windows/$Arch..."
    $dl = Invoke-OpenNoFrpVerifiedDownload -AssetName $AssetName -DestinationPath $StageBin -ScratchDir $TmpDir -LocalBaseURL $BaseUrl
    Write-Info "Verified $AssetName ($($dl.Tag), $($dl.Size) bytes)"

    $verRes = Invoke-NativeCommand -FilePath $StageBin -Arguments @('version')
    $verText = $verRes.Output.Trim()
    if ($verRes.ExitCode -ne 0 -or -not $verText.StartsWith('opennofrp-client', [System.StringComparison]::Ordinal)) {
        throw "Downloaded binary failed 'version' check (exit=$($verRes.ExitCode), output='$verText')."
    }

    foreach ($p in @($InstallDir, $DataDir, $BinaryDest, $ConfigFile, $CredFile, $ConfigBak, $CredBak)) {
        Assert-NotReparsePoint -Path $p
    }
    if (-not (Test-Path -LiteralPath $InstallDir -PathType Container)) {
        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    }
    if (-not (Test-Path -LiteralPath $DataDir -PathType Container)) {
        New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
    }
    Assert-NotReparsePoint -Path $InstallDir
    Assert-NotReparsePoint -Path $DataDir
    Protect-OpenNoFrpDataDir -Path $DataDir

    $svcInfo = Get-OpenNoFrpServiceInfo -Name $ServiceName
    $serviceExists = ($null -ne $svcInfo)
    $wasRunning = $serviceExists -and (
        $svcInfo.State -ieq 'Running' -or
        $svcInfo.State -ieq 'StartPending' -or
        $svcInfo.State -ieq 'Start Pending' -or
        $svcInfo.State -ieq 'ContinuePending' -or
        $svcInfo.State -ieq 'Continue Pending'
    )
    $needsStop = $serviceExists -and ($svcInfo.State -ine 'Stopped')
    $hadOldBinary = Test-Path -LiteralPath $BinaryDest -PathType Leaf
    $hadOldConfig = Test-Path -LiteralPath $ConfigFile -PathType Leaf
    $hadOldCred = Test-Path -LiteralPath $CredFile -PathType Leaf

    if ($needsStop) {
        Write-Info "Stopping service '$ServiceName' (state=$($svcInfo.State)) before upgrade..."
        Stop-OpenNoFrpService -Name $ServiceName -TimeoutSeconds 20
    }

    if ($hadOldBinary -or $hadOldConfig -or $hadOldCred) {
        if ($hadOldBinary) {
            Remove-Item -LiteralPath $BinaryBak -Force -ErrorAction SilentlyContinue
            Copy-Item -LiteralPath $BinaryDest -Destination $BinaryBak -Force
        }
        # Keep credential/config backups inside ACL-hardened DataDir, never in TEMP.
        if ($hadOldConfig) {
            Copy-Item -LiteralPath $ConfigFile -Destination $ConfigBak -Force
        }
        if ($hadOldCred) {
            Copy-Item -LiteralPath $CredFile -Destination $CredBak -Force
        }
        $swapStarted = $true
    }

    Remove-Item -LiteralPath $BinaryNew -Force -ErrorAction SilentlyContinue
    Copy-Item -LiteralPath $StageBin -Destination $BinaryNew -Force
    Move-Item -LiteralPath $BinaryNew -Destination $BinaryDest -Force

    if (-not [string]::IsNullOrWhiteSpace($Token)) {
        Write-Info 'Applying new registration token and updating client configuration...'
        Remove-Item -LiteralPath $CredFile -Force -ErrorAction SilentlyContinue
        $tomlLines = @(
            '[server]',
            ('addr = ' + (Format-TomlBasicString -Value $ServerHost)),
            ('port = ' + $ServerPort),
            ('token = ' + (Format-TomlBasicString -Value $Token)),
            ('fingerprint = ' + (Format-TomlBasicString -Value $Fingerprint)),
            'heartbeat_interval_seconds = 10',
            'reconnect_min_seconds = 1',
            'reconnect_max_seconds = 60',
            '',
            '[log]',
            'level = "info"',
            ''
        )
        $tomlContent = $tomlLines -join [Environment]::NewLine
        [System.IO.File]::WriteAllText($ConfigFile, $tomlContent, (New-Object System.Text.UTF8Encoding($false)))
        Protect-OpenNoFrpDataDir -Path $DataDir
    } elseif (-not (Test-Path -LiteralPath $ConfigFile -PathType Leaf)) {
        $initRes = Invoke-NativeCommand -FilePath $BinaryDest -Arguments @('init-config', '-path', $ConfigFile)
        if ($initRes.ExitCode -ne 0) {
            throw "init-config failed (exit $($initRes.ExitCode)): $($initRes.Output)"
        }
        Protect-OpenNoFrpDataDir -Path $DataDir
    } else {
        Write-Info "Existing $ConfigFile kept (config preserved)"
    }

    if ($serviceExists) {
        Write-Info "Updating Windows service '$ServiceName' path and parameters..."
    } else {
        Write-Info "Installing Windows service '$ServiceName'..."
    }
    $regRes = Invoke-NativeCommand -FilePath $BinaryDest -Arguments @('service', 'install', '-name', $ServiceName, '-c', $ConfigFile, '-state-dir', $DataDir)
    if ($regRes.ExitCode -ne 0) {
        throw "Failed to install or update Windows service '$ServiceName' (exit $($regRes.ExitCode)): $($regRes.Output)"
    }

    Write-Info "Starting service '$ServiceName' and running ${HealthCheckSeconds}s health check..."
    Start-Service -Name $ServiceName -ErrorAction Stop
    if (-not (Test-OpenNoFrpServiceHealth -Name $ServiceName -Seconds $HealthCheckSeconds)) {
        throw "Service '$ServiceName' did not remain healthy for ${HealthCheckSeconds}s after startup."
    }

    $swapStarted = $false
    Remove-Item -LiteralPath $ConfigBak -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $CredBak -Force -ErrorAction SilentlyContinue
    Write-Info "Client installed and started (Windows service: $ServiceName)."
    Write-Info "Install dir: $InstallDir"
    Write-Info "Config path: $ConfigFile"
    Write-Info "Check status: Get-Service -Name $ServiceName"
} catch {
    Write-ErrMsg $_.Exception.Message
    if ($swapStarted -and -not $rollbackDone) {
        Invoke-OnboardRollback
    }
    exit 1
} finally {
    Remove-Item -LiteralPath $BinaryNew -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $ConfigBak -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $CredBak -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $TmpDir) {
        Remove-Item -LiteralPath $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
`
