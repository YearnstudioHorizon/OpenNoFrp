# 06 Windows 适配方案与运维手册

本文档说明 OpenNoFrp 在 Windows 平台上的架构实现、安装部署、原生服务托管、透明源 IP 保留机制与能力边界、在线自更新自动回滚流程及常见故障排查。

## 一、架构概览与三组件支持现状

OpenNoFrp 的 Windows 产物全部采用 `CGO_ENABLED=0` 纯 Go 静态单二进制构建，覆盖 `windows/amd64`、`windows/arm64` 与 `windows/386` 三个架构，**不依赖 WinSW、NSSM 等任何第三方服务包装器**。

| 组件 | Windows 发行产物 | 支持现状 | 运行与托管方式 |
|---|---|---|---|
| `opennofrp-client` | `opennofrp-client-windows-{amd64,arm64,386}.exe` | **完整支持** | 原生 Windows SCM 服务（`OpenNoFrpClient`）或控制台前台运行；支持 Wintun + gVisor 透明 IPv4 TCP 源 IP 保留、在线自更新自动回滚、临时 VPN 目标端 |
| `opennofrp-server` | `opennofrp-server-windows-{amd64,arm64,386}.exe` | **编译与运行支持** | 纯用户态前台运行（绝不触碰宿主机防火墙/路由/网卡）；已适配 Windows 默认路径（`%ProgramData%\OpenNoFrp\server`）、`pkg/winsec` NTFS ACL 收敛、`pkg/logutil` 日志轮转与 `update` 自更新；暂未内置 `service` 子命令或 PowerShell 服务端安装脚本（公网云主机仍推荐 Linux + systemd） |
| `opennofrp-vpn` | `opennofrp-vpn-windows-{amd64,arm64,386}.exe` | **完整支持** | 管理员 PowerShell 前台运行；复用共享 `pkg/wintunutil` 加载官方签名 Wintun `0.14.1` 驱动，路由固定使用 `10.203.0.1/32`（与客户端源 IP 保留网段隔离），详见 [临时 VPN](temporary-vpn.md) |

**客户端能力协商**：Windows 版 `opennofrp-client` 在握手时上报 `dial_ack`、`sni_hint`、`proxy_protocol`、`port_range`、`self_update` 与 `temporary_vpn`，不上报 `udp_spoof`（Windows 暂不支持透明 UDP 源 IP 保留）。

---

## 二、目录布局、安全模型与日志轮转

### 1. 默认目录布局（支持非 C 盘自定义安装）

程序目录与数据/状态目录分离，符合 Windows 最小权限模型：

| 类别 | 默认路径 | 存放内容 | 自定义方式 |
|---|---|---|---|
| 客户端安装目录 | `%ProgramW6432%\OpenNoFrp\client` 或 `%ProgramFiles%\OpenNoFrp\client`<br>（回退 `C:\Program Files\OpenNoFrp\client`） | `opennofrp-client.exe`、更新回滚备份 `opennofrp-client.exe.bak` | 安装脚本 `-InstallDir`；面板接入 `$env:OPENNOFRP_INSTALL_DIR` |
| 客户端数据/状态目录 | `%ProgramData%\OpenNoFrp\client`<br>（回退 `C:\ProgramData\OpenNoFrp\client`） | `client.toml`、`client_credentials.toml`、`server-pin.toml`、`drivers\wintun-0.14.1-<arch>-<hash8>\wintun.dll` | 安装脚本 `-DataDir`；面板接入 `$env:OPENNOFRP_DATA_DIR`；运行参数 `-c`、`-state-dir` |
| 客户端默认日志 | `<stateDir>\logs\client.log`<br>（默认 `%ProgramData%\OpenNoFrp\client\logs\client.log`） | 轮转日志 `client.log` 及 `.1` ~ `.3`，以及更新重启辅助日志 `update-restart.log` | 随 `-state-dir` / `-DataDir` 自动派生；亦可在 `client.toml` 中 `[log] file` 覆盖 |
| 服务端默认路径（参考） | 配置与数据 `%ProgramData%\OpenNoFrp\server`<br>客户端产物缓存 `%ProgramW6432%\OpenNoFrp\server\client-bins` 或 `%ProgramFiles%\OpenNoFrp\server\client-bins` | `server.toml`、SQLite 数据库、TLS 证书与私钥、初始密码、`logs\server.log` | 运行参数 `-c` 与 `server.toml` 配置项 |

> [!TIP]
> **安装到非 C 盘**：使用 `install/windows-client-install.ps1` 时传入 `-InstallDir` 与 `-DataDir`（例如 `D:\OpenNoFrp\client` 与 `D:\OpenNoFrp\data\client`）；使用管理面板 `/install_client.ps1` 一键接入时，也可预先设置 `$env:OPENNOFRP_INSTALL_DIR` 与 `$env:OPENNOFRP_DATA_DIR` 覆盖默认目录。当 `client.toml` 中 `[log] file` 留空时，Windows 服务模式默认日志会自动派生为 `<stateDir>\logs\client.log`（更新重启日志位于 `<stateDir>\logs\update-restart.log`），自动尊重自定义非 C 盘 `-state-dir` / `-DataDir`，无需额外修改 `[log] file`。

### 2. NTFS ACL 隔离（`pkg/winsec` + `icacls`）

Windows 不使用 POSIX `0600` 权限位，OpenNoFrp 通过双重机制隔离敏感配置、永久凭据、证书指纹与日志文件：

- **安装期（`icacls.exe`）**：安装脚本使用语言无关的 Well-Known SID 对数据目录执行：
  ```powershell
  icacls "<DataDir>" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F"
  ```
  移除上级目录继承，仅保留 `SYSTEM`（`S-1-5-18`）与 `Administrators`（`S-1-5-32-544`）的对象/容器继承完全控制权限。同时安装与卸载脚本均拒绝盘符根目录、系统目录及任何符号链接/重解析点（Reparse Point）。
- **运行期（`pkg/winsec`）**：客户端与服务端在写入配置、凭据（`client_credentials.toml`）、证书指纹（`server-pin.toml`）、状态目录及日志文件时，通过 Win32 `SetNamedSecurityInfo` 施加受保护 DACL（`PROTECTED_DACL_SECURITY_INFORMATION`）。在服务或管理员提权运行时仅保留 `LocalSystem` 与 `Administrators`；在非提权前台模式下自动追加当前用户 SID，避免用户锁死自身文件。

### 3. 按大小轮转的文件日志（`pkg/logutil`）

- 单个日志文件上限 **`10 MiB`**，最多保留 **`3` 个历史归档**（`client.log.1`、`client.log.2`、`client.log.3`），总占用约 `40 MiB` 上限，每次新创建日志文件都会自动施加 `winsec.RestrictFile`。
- **服务模式**：若 `client.toml` 中 `[log] file` 为空，自动输出到 `<stateDir>\logs\client.log`（默认 `%ProgramData%\OpenNoFrp\client\logs\client.log`，自动尊重自定义 `-state-dir` / `-DataDir`，不写 stdout）。
- **控制台前台模式**：`[log] file` 为空时输出到 stdout；配置 `file` 后同时输出到 stdout 与轮转日志文件。

---

## 三、安装、服务管理与卸载

### 1. 方式一：管理面板 HTTPS 一键接入（`/install_client.ps1`）

当服务端已配置 HTTPS `public_base_url` 且管理员通过 HTTPS 访问面板时，在 **「接入新机器」** 生成一次性注册令牌后，页面会直接提供 Windows 管理员 PowerShell 一键安装命令（指向 `/install_client.ps1?token=...`，纯 HTTP 访问会返回 `403`）。

在目标 Windows 机器上以**管理员身份**打开 PowerShell，粘贴并执行面板生成的命令即可（如需安装到非 C 盘，可在执行前设置 `$env:OPENNOFRP_INSTALL_DIR` 与 `$env:OPENNOFRP_DATA_DIR` 覆盖默认目录）。该流程会：

1. 使用 TLS 1.2+ 将一次性安装脚本下载至临时文件（限制最大 `1 MiB`、禁止重定向），校验大小后执行并在退出时删除临时文件；
2. 检测本机架构（`amd64` / `arm64` / `386`），通过 `gh attestation verify` 校验官方发布清单，按「服务端 `/dl/` → GitHub Release → 国内加速镜像 `mirror.yearnstudio.cn`」顺序下载并验证 SHA-256 与文件长度；
3. 校验新二进制 `version` 输出，校验并创建安装目录与数据目录（支持 `$env:OPENNOFRP_INSTALL_DIR` / `$env:OPENNOFRP_DATA_DIR` 自定义）并收紧数据目录的 NTFS ACL；
4. 写入携带一次性令牌和固定服务端证书指纹的 `client.toml`（清除过期 `client_credentials.toml`，且升级回滚用的旧配置与凭据备份仅留存在已加固 ACL 的数据目录内，不落盘到临时目录）；
5. 幂等安装或更新 Windows 服务 `OpenNoFrpClient`（指向当前安装路径与数据目录）并启动，持续执行 **8 秒 PID 稳定性健康检查**；若升级覆盖已有安装时启动失败，自动回滚旧二进制、配置与凭据。

> [!IMPORTANT]
> 面板一键接入与 `update` 自更新均依赖支持 `gh attestation verify` 的 [GitHub CLI (`gh`)](https://cli.github.com/)。建议安装到所有用户可见的系统路径（默认 `C:\Program Files\GitHub CLI\gh.exe`）。

### 2. 方式二：独立 PowerShell 安装/升级脚本（`install/windows-client-install.ps1`）

`install/windows-client-install.ps1` 采用纯 ASCII 编写，兼容 Windows PowerShell 5.1 与 PowerShell 7+，适合离线/本地二进制部署、自定义非 C 盘路径或手动升级（需在**管理员 PowerShell** 中运行）。

主要参数：

- `-Download`：从官方 Release 下载并校验最新（或 `-Tag vX.Y.Z` 指定）版本，可选 `-LocalBaseURL` 优先从服务端 `/dl/` 拉取；
- `-BinaryPath <路径>`：使用本地 `opennofrp-client.exe`（与 `-Download` 二选一）；
- `-InstallDir <路径>`：自定义程序目录（默认 `%ProgramFiles%\OpenNoFrp\client`）；
- `-DataDir <路径>`：自定义配置/状态目录（默认 `%ProgramData%\OpenNoFrp\client`）；
- `-ServiceName <名称>`：Windows 服务名（默认 `OpenNoFrpClient`）；
- `-HealthCheckSeconds <秒>`：升级后 PID 稳定性观察时长（默认 `8`）。

常用示例（PowerShell 5.1+）：

```powershell
# 1. 从官方 Release 验证并安装到默认路径
.\install\windows-client-install.ps1 -Download

# 2. 自定义安装到 D 盘（不占用 C 盘空间）
.\install\windows-client-install.ps1 -Download `
  -InstallDir 'D:\OpenNoFrp\client' `
  -DataDir 'D:\OpenNoFrp\data\client'

# 3. 使用本地二进制安装或带回滚保护升级
.\install\windows-client-install.ps1 -BinaryPath 'D:\downloads\opennofrp-client-windows-amd64.exe'
```

行为说明：
- **全新安装**：生成示例 `client.toml`（绝不覆盖已有配置）并注册 `OpenNoFrpClient` 服务，**不会自动启动**；请在填好 `server.addr`、`server.port`、`server.token`、`server.fingerprint` 后执行 `Start-Service -Name OpenNoFrpClient`。
- **已有安装升级**：先停止运行中的服务、备份旧二进制为 `.bak`、替换新文件，若升级前服务处于运行状态则自动启动并执行 8 秒健康检查；若失败则自动还原 `.bak` 并恢复旧服务运行。

### 3. 原生 Windows 服务管理命令

`opennofrp-client.exe` 内置 `service` 子命令，直接通过 Windows SCM（`golang.org/x/sys/windows/svc/mgr`）管理生命周期（修改类操作需管理员权限）：

```powershell
$exe = "$env:ProgramFiles\OpenNoFrp\client\opennofrp-client.exe"

# 注册或幂等更新服务（默认服务名 OpenNoFrpClient，自动启动，自动配置 2s/5s/10s 失败重启策略）
& $exe service install -c "$env:ProgramData\OpenNoFrp\client\client.toml" -state-dir "$env:ProgramData\OpenNoFrp\client"

# 启动 / 停止 / 查看状态 / 卸载服务
& $exe service start
& $exe service status
& $exe service stop
& $exe service uninstall
```

`service install` 支持**幂等更新**：若服务已存在，会原地更新可执行文件路径、`-c` / `-state-dir` 参数、启动类型与 `2s/5s/10s` 失败恢复策略（同时保留服务原有的登录账号凭据）；`service status` 仅申请只读状态查询权限，非管理员终端亦可查看。支持通过 `-name <服务名>` 指定非默认服务名；也可直接使用系统自带命令管理：

```powershell
Start-Service -Name OpenNoFrpClient
Stop-Service -Name OpenNoFrpClient
Restart-Service -Name OpenNoFrpClient
Get-Service -Name OpenNoFrpClient
```

> [!NOTE]
> 直接在前台执行 `opennofrp-client.exe -c <client.toml> -state-dir <dir>` 时，程序会自动识别当前为交互式控制台模式而非 SCM 服务模式，支持 `Ctrl+C` 优雅退出与资源清理。

### 4. 白名单卸载脚本（`install/windows-client-uninstall.ps1`）

卸载脚本采用**逐项白名单安全清理**（严禁递归删除目录，并逐级校验重解析点/Junction 防穿透），需要**管理员 PowerShell**：

1. 停止并删除指定服务（默认 `OpenNoFrpClient`，优先调用 `opennofrp-client.exe service uninstall`，必要时回退 `sc.exe delete`）；
2. **仅删除**命名防火墙规则 `OpenNoFrp-Inbound`（若存在），绝不重置或修改任何其他系统防火墙规则；
3. 校验 `-InstallDir` 非根目录/系统目录/重解析点且包含 `opennofrp-client.exe`（或 `.bak`）标记后，**逐项仅删除白名单内的受管文件**（`opennofrp-client.exe`、`opennofrp-client.exe.bak`、`opennofrp-client.exe.old.*`、`WINTUN-LICENSE.txt`、`wintun.dll`），仅在目录已完全为空时以非递归方式删除安装目录（以及空的 `OpenNoFrp` 父目录），避免误删用户自有文件或触发 NTFS Junction 穿透；
4. 默认**保留** `-DataDir`（配置、凭据与日志）；仅在显式传入 `-PurgeConfig` 且通过数据目录标记与重解析点校验后，逐项清理白名单内的受管文件与子目录（`client.toml`、`client_credentials.toml`、`server-pin.toml`、`logs\client.log*`、`logs\update-restart.log*`、`drivers\wintun-*\wintun.dll`），并在各目录均为空时安全移除空目录。

```powershell
# 卸载程序与服务，保留配置与凭据
.\install\windows-client-uninstall.ps1

# 卸载自定义盘符安装，并连同配置、凭据与日志一并清除
.\install\windows-client-uninstall.ps1 `
  -InstallDir 'D:\OpenNoFrp\client' `
  -DataDir 'D:\OpenNoFrp\data\client' `
  -PurgeConfig
```

---

## 四、透明源 IP 保留（`client/internal/windowssource`）与能力边界

### 1. 工作原理与系统隔离设计

Windows 没有 Linux 的 `IP_TRANSPARENT` / TPROXY 内核机制。`opennofrp-client` 在 `client/internal/windowssource` 中采用 **Wintun 虚拟网卡 + gVisor 用户态 TCP/IP 协议栈** 实现无需改造本地服务的透明 TCP 源 IP 保留：

1. **懒加载与退出清理**：只有当首条开启 `preserve_source_ip` 且符合条件的 TCP 流量到达时，才加载 Wintun 驱动并创建网卡与防火墙规则；若没有任何规则开启源 IP 保留，客户端不创建虚拟网卡、不触碰防火墙。服务停止或进程退出时自动关闭网卡并删除防火墙规则。
2. **共享驱动安全加载（`pkg/wintunutil`）**：内置官方签名 Wintun `0.14.1` 对应架构 DLL，解压到 `<stateDir>\drivers\wintun-0.14.1-<arch>-<hash8>\wintun.dll` 并收紧目录与文件 NTFS ACL，逐字节比对后使用 `LoadLibraryEx`（限定 `LOAD_LIBRARY_SEARCH_SYSTEM32`）加载；若磁盘已存在内容不一致的文件则拒绝覆盖并报错。
3. **Wintun 网卡与路由隔离**：创建名为 `OpenNoFrp-Src-<8位随机十六进制>`（MTU `1500`）的独立 Wintun 网卡，并通过 IP Helper API 配置：
   - **独立网段 `10.204.0.2/30`**：与临时 VPN 的 `10.203.0.0/24` 完全隔离，互不冲突；
   - **`SkipAsSource = true`**：防止 Windows 将 `10.204.0.2` 选作宿主机普通对外连接的默认源地址；
   - **Strong Host Model（`WeakHostSend = 0`、`WeakHostReceive = 0`）**：强制从 `10.204.0.2` 发出的本地服务回包严格从该 Wintun 网卡返回，发往 `10.204.0.2` 的流量仅在该网卡接收；
   - **高跃点数 `Metric = 9999` + 在链路由 `0.0.0.0/0`**：关闭自动跃点并设置 `Metric = 9999`，确保绝不抢占宿主机正常出网路由，同时保证 Strong Host 模式下的回包准确回到 Wintun；
   - **单条命名防火墙规则 `OpenNoFrp-Inbound`**：通过 `netsh advfirewall` 创建 `dir=in action=allow profile=any protocol=TCP localip=10.204.0.2`，仅放行发往该虚拟网卡 IP 的入站 TCP，启动前清理异常退出残留并在退出时精确删除。
4. **本地监听探测（`GetExtendedTcpTable`）**：每次伪装拨号前通过 `iphlpapi.dll` 的 `GetExtendedTcpTable` 同时查询 IPv4（`AF_INET`）与 IPv6（`AF_INET6`）监听表（`TCP_TABLE_OWNER_PID_LISTENER`，结果缓存 `2s`），识别目标端口是否监听在 IPv4 `0.0.0.0:<port>`、Windows IPv6 双栈 `[::]:<port>`（或 `::ffff:0.0.0.0:<port>`）以及虚拟网卡地址 `10.204.0.2:<port>`（或 `[::ffff:10.204.0.2]:<port>`）。若服务仅绑定回环地址（`127.0.0.1` / `::1`），直接快速判定不满足条件并回退，避免无谓的握手超时。
5. **用户态伪装建连（gVisor `netstack`）**：gVisor 协议栈开启 spoofing 与混杂模式（TTL=255），以公网访客真实 IPv4 地址为源地址（临时源端口）向 `10.204.0.2:<目标端口>` 发起标准 TCP 三次握手；本地服务 `accept()` 即可直接拿到访客真实公网 IP。

### 2. 能力边界与推荐方案

| 场景 | 透明源 IP 保留行为 | 建议与说明 |
|---|---|---|
| 管理员 / `LocalSystem` 运行 + 公网单播 IPv4 访客 + TCP 服务监听 `0.0.0.0`、Windows IPv6 双栈 `[::]`（或 `10.204.0.2`） | ✅ **透明保留真实源 IP** | 面板开启规则的「保留来源 IP」即可，规则 `local_ip` 可填 `127.0.0.1`、本机网卡 IPv4 地址或 `10.204.0.2`（不可填 `0.0.0.0`） |
| 仅监听 `127.0.0.1` / `::1` 的独占回环 TCP 服务 | ⚠️ **默认自动平滑回退普通转发**（`strict_source_ip = true` 时拒连） | Windows 不会把发往 `10.204.0.2` 的连接递交给仅绑定回环地址的监听套接字。建议将服务改为监听 `0.0.0.0`（或双栈 `[::]`），或对 TCP/HTTP/TLS 规则开启 **Proxy Protocol v1/v2**，或对 HTTP 规则读取 `X-Forwarded-For` / `X-Real-IP` |
| UDP 流量 / IPv6 访客 / 非公网单播访客 | ⚠️ **默认自动平滑回退普通转发**（`strict_source_ip = true` 时拒连） | Windows 客户端暂不支持 UDP 透明源 IP 保留与 IPv6 伪装 |
| 非管理员权限前台运行（或 Wintun 初始化失败） | ⚠️ **默认自动平滑回退普通转发**（`strict_source_ip = true` 时拒连） | 创建 Wintun 网卡与防火墙规则需要管理员权限；请以 `OpenNoFrpClient` 服务或管理员终端运行，或改用 Proxy Protocol / `X-Forwarded-For` |
| Windows Docker Desktop 容器 | ⚠️ **不支持宿主机侧跨 netns 穿透** | Docker Desktop 将容器运行在 WSL2 Linux 虚拟机中，Windows 宿主机无法使用 Linux `setns(2)` 进入容器网络命名空间。**推荐直接在 WSL2 Linux 中运行现有 Linux 版 `opennofrp-client`** |

> [!IMPORTANT]
> **严格模式（Fail-Closed）**：如果本地业务依赖真实源 IP 做访问控制、限流或封禁，且绝不能在降级时将流量误判为 `127.0.0.1`，请在 `client.toml` 的 `[server]` 段添加：
> ```toml
> strict_source_ip = true
> ```
> 开启后，任何请求了 `preserve_source_ip` 但不满足上述条件的连接都会被直接拒绝，而不会静默回退普通转发。

---

## 五、在线自更新与 SCM 6 秒健康检查自动回滚

### 1. 运行中 `.exe` 的安全替换机制（`pkg/updater`）

Windows 禁止删除或覆盖正在运行的 `.exe` 映像，但允许在同目录内将其重命名。执行命令行 `opennofrp-client.exe update` 或在管理面板点击 **「一键更新 Client」** 时：

1. 查询最新正式 GitHub Release，下载 `release-manifest.txt` 与 `release-attestation.jsonl`，调用 `gh attestation verify` 校验官方工作流发布证明；
2. 下载匹配本机架构的 `opennofrp-client-windows-<arch>.exe`（直连 GitHub 超时 `20s`，失败自动切换国内加速镜像 `https://mirror.yearnstudio.cn/`，超时 `180s`）；
3. 依次校验文件长度、SHA-256、Windows PE 文件头魔数（`MZ`），并运行 `<临时文件> version` 自检输出与目标版本一致；
4. 清理旧的 `.bak`（若旧 `.bak` 仍被进程占用，则侧移为 `opennofrp-client.exe.old.<时间戳>`，下次启动时由 `CleanupStaleBackup` 自动删除）；
5. 将当前运行中的 `opennofrp-client.exe` 重命名为 `opennofrp-client.exe.bak`，再将已校验的新二进制重命名为 `opennofrp-client.exe`（若第二步重命名失败，立即将 `.bak` 迁回）。

### 2. `_restart-service` 与 SCM 6 秒健康检查自动回滚

- **命令行本地更新（`opennofrp-client.exe update`）**：文件替换完成后，若检测到 `OpenNoFrpClient` 服务已注册、指向同一可执行文件且处于运行状态，更新器直接执行 SCM 重启与健康检查。
- **面板远程一键更新**：客户端替换文件后，通过控制流回报 `restarting` 并等待服务端确认（最多 `5s`），随后以脱离当前会话的隐藏进程方式拉起 `opennofrp-client.exe _restart-service -name OpenNoFrpClient -exe <当前路径>`（辅助进程输出记录到 `<stateDir>\logs\update-restart.log`），并保持当前旧服务在线等待辅助进程通过 SCM 发送优雅停止指令（若辅助进程启动失败则立即还原 `.bak` 防止失联；非服务前台运行模式下则先拉起新进程，确认启动成功后再关闭规则并退出，失败则回滚旧版继续运行）。
- **6 秒 PID 稳定性校验与回滚**：重启辅助逻辑先通过 SCM 停止旧服务（超时 `15s`）→ 启动新二进制（超时 `15s`）并记录 `initialPID` → 每 `500ms` 查询一次服务状态、连续 **`12` 次（共 `6` 秒）** 验证服务始终处于 `Running` 且 `ProcessId == initialPID`。若停止/启动失败或 6 秒内进程退出、崩溃重拉导致 PID 变化，自动停止服务、从 `.bak` 还原旧版 `.exe` 并重新启动旧版本服务。

### 3. `gh.exe` 系统 `PATH` 要求

`OpenNoFrpClient` 服务默认以 `LocalSystem`（`SYSTEM`）身份运行，**只能读取系统级环境变量 `PATH`**，无法访问当前登录用户的用户级 `PATH`（例如部分 Scoop 或用户级安装目录）。

更新器定位 `gh` 的顺序如下：
1. 当前进程 `PATH` 中的 `gh`；
2. `%ProgramFiles%\GitHub CLI\gh.exe`；
3. `%ProgramW6432%\GitHub CLI\gh.exe`；
4. `%ProgramFiles(x86)%\GitHub CLI\gh.exe`。

因此，请优先通过官方安装包或 `winget install --scope machine GitHub.cli` 安装到 `C:\Program Files\GitHub CLI\`；若安装在其他目录，请将其所在目录加入**系统环境变量 `PATH`**，并执行 `Restart-Service -Name OpenNoFrpClient` 使服务进程继承新环境变量。

---

## 六、常见问题排查清单

### 1. 权限不足（安装失败、服务操作报错或源 IP 保留降级）

- 确认终端标题栏带有「管理员」字样（可使用 `([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)` 检查，应返回 `True`）。
- 生产环境建议始终通过 `OpenNoFrpClient` Windows 服务运行（`LocalSystem` 默认具备所需权限）。

### 2. 开启了「保留来源 IP」，但本地服务看到的仍是 `127.0.0.1`

按以下顺序排查：

1. **检查本地服务监听地址**：
   ```powershell
   netstat -ano -p TCP | Select-String ":<你的服务端口>\s"
   ```
   若只看到 `127.0.0.1:<端口>`（或 `[::1]:<端口>`）而没有 `0.0.0.0:<端口>`、双栈 `[::]:<端口>`（或 `10.204.0.2:<端口>`），客户端会记录回退告警并改走普通转发。请调整本地服务监听 `0.0.0.0`（或双栈 `[::]`），或改用 Proxy Protocol / HTTP `X-Forwarded-For`。
2. **确认协议与访客地址**：仅支持 IPv4 TCP + 公网单播 IPv4 访客；UDP 或 IPv6 访客不会走 Wintun 源 IP 保留。
3. **检查防火墙规则 `OpenNoFrp-Inbound`**：
   ```powershell
   netsh advfirewall firewall show rule name="OpenNoFrp-Inbound"
   ```
   确认该规则存在且未被第三方杀毒/防火墙软件拦截（注意：规则在首个符合条件的源 IP 保留连接到达时懒加载创建）。
4. **查看客户端日志**：检索 `Windows 透明源 IP 保留` 或 `source IP preservation` 关键字确认具体回退原因。

### 3. 日志在哪里、如何实时查看？

- 服务模式默认日志位于 `<stateDir>\logs\client.log`（默认 `%ProgramData%\OpenNoFrp\client\logs\client.log`，因 NTFS ACL 仅允许 `SYSTEM` 和 `Administrators` 访问，需使用**管理员 PowerShell** 读取）：
  ```powershell
  Get-Content -Path "$env:ProgramData\OpenNoFrp\client\logs\client.log" -Tail 50 -Wait
  ```
- 若部署时自定义了 `-DataDir` / `-state-dir` 或在 `client.toml` 中显式设置了 `[log] file`，请改查对应路径；远程更新重启辅助日志位于同目录的 `update-restart.log`；将日志级别调为 `debug` 可查看每条连接的回退细节。

### 4. 如何避免任何文件落入 C 盘？

1. 使用 `install/windows-client-install.ps1` 时显式指定 `-InstallDir 'D:\OpenNoFrp\client'` 与 `-DataDir 'D:\OpenNoFrp\data\client'`；若使用管理面板 `/install_client.ps1` 一键接入，执行前先设置 `$env:OPENNOFRP_INSTALL_DIR = 'D:\OpenNoFrp\client'` 与 `$env:OPENNOFRP_DATA_DIR = 'D:\OpenNoFrp\data\client'`；
2. 服务模式默认日志（`<stateDir>\logs\client.log`）、更新重启日志（`<stateDir>\logs\update-restart.log`）以及 Wintun 驱动解压目录（`<stateDir>\drivers\...`）均自动派生自 `-state-dir` / `-DataDir`，无需额外在 `client.toml` 中手动覆盖 `[log] file`；在线自更新校验发布证明的临时目录也会优先使用 `$env:OPENNOFRP_UPDATER_TMPDIR` 或程序所在目录（不占用 C 盘系统临时目录）；
3. 后续升级或卸载时，同样传入对应的 `-InstallDir` 与 `-DataDir` 参数（或保持上述环境变量一致）。

### 5. 更新失败提示 `release attestation verification (GitHub CLI required)`

- 在管理员 PowerShell 运行 `gh --version` 与 `gh attestation --help`，确认 GitHub CLI 版本支持 `attestation verify`；
- 确认 `gh.exe` 位于 `C:\Program Files\GitHub CLI\gh.exe` 或已加入**系统 `PATH`**；修改环境变量后重启服务 `Restart-Service -Name OpenNoFrpClient`。

### 6. Wintun 驱动报 `wintun driver content mismatch`

- 客户端在 `<stateDir>\drivers\wintun-0.14.1-<arch>-<hash8>\wintun.dll` 校验内置驱动字节一致性，拒绝加载或覆盖被外部替换的 DLL；
- 停止 `OpenNoFrpClient` 服务，核查异常文件来源后删除该驱动子目录，再重新启动服务即可由程序重新安全解压。
