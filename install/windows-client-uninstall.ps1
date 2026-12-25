# OpenNoFrp Client Uninstaller for Windows.
# Pure ASCII for reliable execution under Windows PowerShell 5.1 and PowerShell 7+.
#
# Whitelist-only removal aligned with docs/02-risk-assessment / rollback checklist:
#   1. Stops and uninstalls the OpenNoFrpClient Windows service
#   2. Deletes ONLY the named Windows Firewall rule "OpenNoFrp-Inbound" if present
#      (never resets or touches any other firewall rules)
#   3. Removes ONLY whitelisted OpenNoFrp files in InstallDir after verifying it is not
#      a root/system/reparse-point directory and contains a valid marker binary; removes
#      InstallDir only when empty (never uses recursive directory removal)
#   4. Preserves DataDir (client.toml, credentials, state) by default unless -PurgeConfig
#      is set, in which case only whitelisted OpenNoFrp data files/subdirectories are removed

[CmdletBinding()]
param(
    [string]$InstallDir = $(if (-not [string]::IsNullOrWhiteSpace($env:ProgramW6432)) { Join-Path $env:ProgramW6432 'OpenNoFrp\client' } elseif (-not [string]::IsNullOrWhiteSpace($env:ProgramFiles)) { Join-Path $env:ProgramFiles 'OpenNoFrp\client' } else { 'C:\Program Files\OpenNoFrp\client' }),
    [string]$DataDir = $(if (-not [string]::IsNullOrWhiteSpace($env:ProgramData)) { Join-Path $env:ProgramData 'OpenNoFrp\client' } elseif (-not [string]::IsNullOrWhiteSpace($env:ALLUSERSPROFILE)) { Join-Path $env:ALLUSERSPROFILE 'OpenNoFrp\client' } else { 'C:\ProgramData\OpenNoFrp\client' }),
    [string]$ServiceName = 'OpenNoFrpClient',
    [switch]$PurgeConfig
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:FirewallRuleName = 'OpenNoFrp-Inbound'

function Write-Info {
    param([string]$Message)
    Write-Host "[opennofrp-uninstall] $Message"
}

function Write-WarnMsg {
    param([string]$Message)
    Write-Warning "[opennofrp-uninstall] $Message"
}

function Write-ErrMsg {
    param([string]$Message)
    [Console]::Error.WriteLine("[opennofrp-uninstall] ERROR: $Message")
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

function Remove-ManagedFileSafe {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [int]$MaxAttempts = 5,
        [int]$DelayMs = 500
    )
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($null -eq $item) {
        return $false
    }
    Assert-NotReparsePoint -Path $Path
    if ($item.PSIsContainer) {
        throw "Refusing unexpected directory where managed file was expected: $Path"
    }
    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        try {
            Remove-Item -LiteralPath $Path -Force -ErrorAction Stop
            return $true
        } catch {
            if ($attempt -eq $MaxAttempts) {
                throw
            }
            Start-Sleep -Milliseconds $DelayMs
        }
    }
    return $false
}

function Remove-EmptyDirectorySafe {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [int]$MaxAttempts = 5,
        [int]$DelayMs = 500
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        return $false
    }
    Assert-NotReparsePoint -Path $Path
    $remaining = @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop)
    if ($remaining.Count -gt 0) {
        return $false
    }
    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        try {
            Assert-NotReparsePoint -Path $Path
            [System.IO.Directory]::Delete($Path, $false)
            return $true
        } catch {
            if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
                return $true
            }
            $curRemaining = @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue)
            if ($curRemaining.Count -gt 0) {
                return $false
            }
            if ($attempt -eq $MaxAttempts) {
                throw
            }
            Start-Sleep -Milliseconds $DelayMs
        }
    }
    return $false
}

function Remove-EmptyOpenNoFrpParent {
    param([Parameter(Mandatory = $true)][string]$ChildPath)
    $parent = Split-Path -Path $ChildPath -Parent
    if ([string]::IsNullOrWhiteSpace($parent)) {
        return
    }
    $leaf = Split-Path -Path $parent -Leaf
    if ($leaf -ine 'OpenNoFrp') {
        return
    }
    if (Remove-EmptyDirectorySafe -Path $parent) {
        Write-Info "Removed empty parent directory: $parent"
    }
}

function Remove-ManagedPathSafe {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][ValidateSet('InstallDir', 'DataDir')][string]$Kind
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        return $false
    }
    Assert-NotReparsePoint -Path $Path

    if ($Kind -eq 'InstallDir') {
        $exactInstallFiles = @(
            'opennofrp-client.exe',
            'opennofrp-client.exe.bak',
            'WINTUN-LICENSE.txt',
            'wintun.dll'
        )
        $children = @(Get-ChildItem -LiteralPath $Path -File -Force -ErrorAction Stop)
        foreach ($child in $children) {
            $isManaged = $false
            foreach ($name in $exactInstallFiles) {
                if ($child.Name -ieq $name) {
                    $isManaged = $true
                    break
                }
            }
            if (-not $isManaged -and ($child.Name -imatch '^opennofrp-client\.exe\.old\..+$')) {
                $isManaged = $true
            }
            if ($isManaged) {
                Remove-ManagedFileSafe -Path $child.FullName | Out-Null
            }
        }

        if (Remove-EmptyDirectorySafe -Path $Path) {
            Write-Info "Removed empty install directory: $Path"
            Remove-EmptyOpenNoFrpParent -ChildPath $Path
            return $true
        }
        Write-WarnMsg "Install directory '$Path' still contains unmanaged files; leaving directory in place."
        return $false
    }

    # Kind -eq 'DataDir'
    foreach ($dataFile in @('client.toml', 'client_credentials.toml', 'server-pin.toml')) {
        $targetFile = Join-Path $Path $dataFile
        if ($null -ne (Get-Item -LiteralPath $targetFile -Force -ErrorAction SilentlyContinue)) {
            Remove-ManagedFileSafe -Path $targetFile | Out-Null
        }
    }

    $logsDir = Join-Path $Path 'logs'
    if ($null -ne (Get-Item -LiteralPath $logsDir -Force -ErrorAction SilentlyContinue)) {
        Assert-NotReparsePoint -Path $logsDir
        if (Test-Path -LiteralPath $logsDir -PathType Container) {
            $logFiles = @(Get-ChildItem -LiteralPath $logsDir -File -Force -ErrorAction Stop)
            foreach ($lf in $logFiles) {
                if (($lf.Name -imatch '^client\.log.*$') -or ($lf.Name -imatch '^update-restart\.log.*$')) {
                    Remove-ManagedFileSafe -Path $lf.FullName | Out-Null
                }
            }
            Remove-EmptyDirectorySafe -Path $logsDir | Out-Null
        }
    }

    $driversDir = Join-Path $Path 'drivers'
    if ($null -ne (Get-Item -LiteralPath $driversDir -Force -ErrorAction SilentlyContinue)) {
        Assert-NotReparsePoint -Path $driversDir
        if (Test-Path -LiteralPath $driversDir -PathType Container) {
            $driverSubDirs = @(Get-ChildItem -LiteralPath $driversDir -Directory -Force -ErrorAction Stop)
            foreach ($sub in $driverSubDirs) {
                if ($sub.Name -imatch '^wintun-.+$') {
                    Assert-NotReparsePoint -Path $sub.FullName
                    $dllPath = Join-Path $sub.FullName 'wintun.dll'
                    if ($null -ne (Get-Item -LiteralPath $dllPath -Force -ErrorAction SilentlyContinue)) {
                        Remove-ManagedFileSafe -Path $dllPath | Out-Null
                    }
                    Remove-EmptyDirectorySafe -Path $sub.FullName | Out-Null
                }
            }
            Remove-EmptyDirectorySafe -Path $driversDir | Out-Null
        }
    }

    if (Remove-EmptyDirectorySafe -Path $Path) {
        Write-Info "Removed empty data directory: $Path"
        Remove-EmptyOpenNoFrpParent -ChildPath $Path
        return $true
    }
    Write-WarnMsg "Data directory '$Path' still contains unmanaged files; leaving directory in place."
    return $false
}

function Stop-OpenNoFrpService {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [int]$TimeoutSeconds = 20
    )
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        return $false
    }

    [uint32]$oldPid = 0
    try {
        $cim = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
        if ($null -ne $cim -and $null -ne $cim.ProcessId) {
            $oldPid = [uint32]$cim.ProcessId
        }
    } catch {
        # Best-effort PID lookup.
    }

    if ($svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
        Write-Info "Stopping Windows service '$Name' (status=$($svc.Status))..."
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        $nextStopAttempt = [DateTime]::MinValue
        while ((Get-Date) -lt $deadline) {
            $cur = Get-Service -Name $Name -ErrorAction SilentlyContinue
            if ($null -eq $cur -or $cur.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
                break
            }
            if ($cur.Status -ne [System.ServiceProcess.ServiceControllerStatus]::StopPending -and (Get-Date) -ge $nextStopAttempt) {
                Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
                $nextStopAttempt = (Get-Date).AddSeconds(2)
            }
            Start-Sleep -Milliseconds 250
        }
        $after = Get-Service -Name $Name -ErrorAction SilentlyContinue
        if ($null -ne $after -and $after.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
            throw "Timed out waiting for service '$Name' to stop (status=$($after.Status))."
        }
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
    return $true
}

function Test-SafeInstallDir {
    param([Parameter(Mandatory = $true)][string]$Path)
    Assert-NotReparsePoint -Path $Path
    foreach ($marker in @('opennofrp-client.exe', 'opennofrp-client.exe.bak')) {
        $candidate = Join-Path $Path $marker
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            Assert-NotReparsePoint -Path $candidate
            return $true
        }
    }
    return $false
}

function Test-SafeDataDirForPurge {
    param([Parameter(Mandatory = $true)][string]$Path)
    Assert-NotReparsePoint -Path $Path
    foreach ($marker in @('client.toml', 'client_credentials.toml', 'server-pin.toml')) {
        $candidate = Join-Path $Path $marker
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            Assert-NotReparsePoint -Path $candidate
            return $true
        }
    }
    $logsDir = Join-Path $Path 'logs'
    if ($null -ne (Get-Item -LiteralPath $logsDir -Force -ErrorAction SilentlyContinue)) {
        Assert-NotReparsePoint -Path $logsDir
        if (Test-Path -LiteralPath $logsDir -PathType Container) {
            $clientLog = Join-Path $logsDir 'client.log'
            if (Test-Path -LiteralPath $clientLog -PathType Leaf) {
                Assert-NotReparsePoint -Path $clientLog
                return $true
            }
        }
    }
    return $false
}

# ----------------------------------------------------------------------
# Pre-flight validation
# ----------------------------------------------------------------------
if (-not (Test-IsAdministrator)) {
    Write-ErrMsg 'This uninstaller must be run from an elevated Administrator PowerShell session.'
    exit 1
}

if ($ServiceName -cnotmatch '^[A-Za-z0-9_.-]+$') {
    Write-ErrMsg "Invalid service name: $ServiceName"
    exit 1
}

try {
    $InstallDir = Resolve-SafeDirectoryPath -Path $InstallDir -Label 'InstallDir'
    $DataDir = Resolve-SafeDirectoryPath -Path $DataDir -Label 'DataDir'
} catch {
    Write-ErrMsg $_.Exception.Message
    exit 1
}

$installDirExists = Test-Path -LiteralPath $InstallDir -PathType Container
$binaryDest = Join-Path $InstallDir 'opennofrp-client.exe'
$hasMarkerBinary = $false
$hasMainBinary = $false

if ($installDirExists) {
    try {
        if (-not (Test-SafeInstallDir -Path $InstallDir)) {
            Write-ErrMsg "Refusing to remove '$InstallDir': marker file 'opennofrp-client.exe' (or 'opennofrp-client.exe.bak') not found."
            exit 1
        }
        $hasMarkerBinary = $true
        if (Test-Path -LiteralPath $binaryDest -PathType Leaf) {
            Assert-NotReparsePoint -Path $binaryDest
            $hasMainBinary = $true
        }
    } catch {
        Write-ErrMsg $_.Exception.Message
        exit 1
    }
}

if ($PurgeConfig -and (Test-Path -LiteralPath $DataDir -PathType Container)) {
    try {
        if (-not (Test-SafeDataDirForPurge -Path $DataDir)) {
            Write-ErrMsg "Refusing to purge '$DataDir': directory does not contain recognized OpenNoFrp client marker files."
            exit 1
        }
    } catch {
        Write-ErrMsg $_.Exception.Message
        exit 1
    }
}

try {
    # ------------------------------------------------------------------
    # 1. Stop and uninstall Windows service
    # ------------------------------------------------------------------
    $serviceFound = Stop-OpenNoFrpService -Name $ServiceName -TimeoutSeconds 20
    if ($serviceFound) {
        $uninstalled = $false
        if ($hasMainBinary) {
            Write-Info "Uninstalling service '$ServiceName' via opennofrp-client.exe..."
            $res = Invoke-NativeCommand -FilePath $binaryDest -Arguments @('service', 'uninstall', '-name', $ServiceName)
            if ($res.ExitCode -eq 0) {
                $uninstalled = $true
            } else {
                Write-WarnMsg "opennofrp-client.exe service uninstall returned exit $($res.ExitCode); falling back to sc.exe delete."
            }
        }
        if (-not $uninstalled -or ($null -ne (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue))) {
            $scExe = Get-SystemToolPath -Name 'sc.exe'
            Write-Info "Deleting service '$ServiceName' via sc.exe..."
            $scRes = Invoke-NativeCommand -FilePath $scExe -Arguments @('delete', $ServiceName)
            if ($scRes.ExitCode -eq 1072) {
                Write-WarnMsg "Service '$ServiceName' is marked for deletion (exit 1072); close any open Services/MMC console to complete removal."
            } elseif ($scRes.ExitCode -ne 0 -and $scRes.ExitCode -ne 1060) {
                throw "sc.exe delete '$ServiceName' failed (exit $($scRes.ExitCode)): $($scRes.Output)"
            }
        }

        $delDeadline = (Get-Date).AddSeconds(10)
        while ((Get-Date) -lt $delDeadline) {
            if ($null -eq (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) {
                break
            }
            Start-Sleep -Milliseconds 250
        }
        Write-Info "Service '$ServiceName' stopped and removed."
    } else {
        Write-Info "Windows service '$ServiceName' is not registered; skipping."
    }

    # ------------------------------------------------------------------
    # 2. Remove ONLY the named firewall rule OpenNoFrp-Inbound if present
    # ------------------------------------------------------------------
    $netsh = Get-SystemToolPath -Name 'netsh.exe'
    $showRule = Invoke-NativeCommand -FilePath $netsh -Arguments @(
        'advfirewall', 'firewall', 'show', 'rule', "name=$script:FirewallRuleName"
    )
    if ($showRule.ExitCode -eq 0) {
        Write-Info "Removing named firewall rule '$script:FirewallRuleName'..."
        $delRule = Invoke-NativeCommand -FilePath $netsh -Arguments @(
            'advfirewall', 'firewall', 'delete', 'rule', "name=$script:FirewallRuleName"
        )
        if ($delRule.ExitCode -ne 0) {
            throw "Failed to delete firewall rule '$script:FirewallRuleName' (exit $($delRule.ExitCode)): $($delRule.Output)"
        }
        Write-Info "Removed firewall rule '$script:FirewallRuleName'."
    } else {
        Write-Info "Firewall rule '$script:FirewallRuleName' not present; skipping."
    }

    # ------------------------------------------------------------------
    # 3. Whitelist-remove managed files in InstallDir
    # ------------------------------------------------------------------
    if ($installDirExists -and $hasMarkerBinary) {
        Write-Info "Removing managed OpenNoFrp files from install directory: $InstallDir"
        Remove-ManagedPathSafe -Path $InstallDir -Kind 'InstallDir' | Out-Null
    } else {
        Write-Info "Install directory '$InstallDir' not found; skipping."
    }

    # ------------------------------------------------------------------
    # 4. Preserve or whitelist-purge DataDir
    # ------------------------------------------------------------------
    if ($PurgeConfig) {
        if (Test-Path -LiteralPath $DataDir -PathType Container) {
            Write-Info "-PurgeConfig specified: removing managed OpenNoFrp files from data directory $DataDir"
            Remove-ManagedPathSafe -Path $DataDir -Kind 'DataDir' | Out-Null
        } else {
            Write-Info "Data directory '$DataDir' not found; skipping."
        }
    } else {
        Write-Info "Keeping config and state directory: $DataDir (pass -PurgeConfig to remove)."
    }

    Write-Info 'Uninstall complete.'
} catch {
    Write-ErrMsg $_.Exception.Message
    exit 1
}
