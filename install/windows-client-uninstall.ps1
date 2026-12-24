# OpenNoFrp Client Uninstaller for Windows.
# Pure ASCII for reliable execution under Windows PowerShell 5.1 and PowerShell 7+.
#
# Whitelist-only removal aligned with docs/02-risk-assessment / rollback checklist:
#   1. Stops and uninstalls the OpenNoFrpClient Windows service
#   2. Deletes ONLY the named Windows Firewall rule "OpenNoFrp-Inbound" if present
#      (never resets or touches any other firewall rules)
#   3. Removes InstallDir only after verifying it is not a root/system/reparse-point
#      directory and contains the opennofrp-client.exe marker binary
#   4. Preserves DataDir (client.toml, credentials, state) by default unless -PurgeConfig is set

[CmdletBinding()]
param(
    [string]$InstallDir = $(if ($env:ProgramFiles) { Join-Path $env:ProgramFiles 'OpenNoFrp\client' } else { 'C:\Program Files\OpenNoFrp\client' }),
    [string]$DataDir = $(if ($env:ProgramData) { Join-Path $env:ProgramData 'OpenNoFrp\client' } else { 'C:\ProgramData\OpenNoFrp\client' }),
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
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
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
    $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
    $root = [System.IO.Path]::GetPathRoot($full).TrimEnd('\')
    if ([string]::IsNullOrWhiteSpace($full) -or $full -ieq $root) {
        throw "Refusing root directory for ${Label}: $full"
    }

    $forbidden = @(
        $env:SystemRoot,
        $env:ProgramFiles,
        $env:ProgramW6432,
        ${env:ProgramFiles(x86)},
        $env:ProgramData,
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
        $normForbidden = [System.IO.Path]::GetFullPath($dir).TrimEnd('\')
        if ($full -ieq $normForbidden) {
            throw "Refusing system directory for ${Label}: $full"
        }
    }

    Assert-NotReparsePoint -Path $full
    $parent = Split-Path -Path $full -Parent
    if (-not [string]::IsNullOrWhiteSpace($parent) -and ($parent.TrimEnd('\') -ine $root)) {
        Assert-NotReparsePoint -Path $parent
    }
    return $full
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
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
        return
    }
    Assert-NotReparsePoint -Path $parent
    $remaining = @(Get-ChildItem -LiteralPath $parent -Force -ErrorAction SilentlyContinue)
    if ($remaining.Count -eq 0) {
        Remove-Item -LiteralPath $parent -Force
        Write-Info "Removed empty parent directory: $parent"
    }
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
        Write-Info "Stopping Windows service '$Name'..."
        Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        while ((Get-Date) -lt $deadline) {
            $cur = Get-Service -Name $Name -ErrorAction SilentlyContinue
            if ($null -eq $cur -or $cur.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
                break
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

function Test-SafeDataDirForPurge {
    param([Parameter(Mandatory = $true)][string]$Path)
    $leaf = Split-Path -Path $Path -Leaf
    $parentLeaf = Split-Path -Path (Split-Path -Path $Path -Parent) -Leaf
    if (($leaf -ieq 'client' -and $parentLeaf -ieq 'OpenNoFrp') -or ($leaf -ieq 'OpenNoFrp')) {
        return $true
    }
    foreach ($marker in @('client.toml', 'client_credentials.toml', 'opennofrp-client.log')) {
        if (Test-Path -LiteralPath (Join-Path $Path $marker) -PathType Leaf) {
            return $true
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

if ($installDirExists) {
    Assert-NotReparsePoint -Path $InstallDir
    if (-not (Test-Path -LiteralPath $binaryDest -PathType Leaf)) {
        Write-ErrMsg "Refusing to remove '$InstallDir': marker file 'opennofrp-client.exe' not found."
        exit 1
    }
    Assert-NotReparsePoint -Path $binaryDest
    $hasMarkerBinary = $true
}

if ($PurgeConfig -and (Test-Path -LiteralPath $DataDir -PathType Container)) {
    Assert-NotReparsePoint -Path $DataDir
    if (-not (Test-SafeDataDirForPurge -Path $DataDir)) {
        Write-ErrMsg "Refusing to purge '$DataDir': directory does not look like an OpenNoFrp client data directory."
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
        if ($hasMarkerBinary) {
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
            if ($scRes.ExitCode -ne 0 -and $scRes.ExitCode -ne 1060) {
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
    # 3. Remove validated InstallDir
    # ------------------------------------------------------------------
    if ($installDirExists -and $hasMarkerBinary) {
        Write-Info "Removing install directory: $InstallDir"
        $removed = $false
        for ($attempt = 1; $attempt -le 5; $attempt++) {
            try {
                Remove-Item -LiteralPath $InstallDir -Recurse -Force -ErrorAction Stop
                $removed = $true
                break
            } catch {
                if ($attempt -eq 5) {
                    throw
                }
                Start-Sleep -Milliseconds 500
            }
        }
        if ($removed) {
            Remove-EmptyOpenNoFrpParent -ChildPath $InstallDir
        }
    } else {
        Write-Info "Install directory '$InstallDir' not found; skipping."
    }

    # ------------------------------------------------------------------
    # 4. Preserve or purge DataDir
    # ------------------------------------------------------------------
    if ($PurgeConfig) {
        if (Test-Path -LiteralPath $DataDir -PathType Container) {
            Write-Info "-PurgeConfig specified: removing data directory $DataDir"
            Remove-Item -LiteralPath $DataDir -Recurse -Force
            Remove-EmptyOpenNoFrpParent -ChildPath $DataDir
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
