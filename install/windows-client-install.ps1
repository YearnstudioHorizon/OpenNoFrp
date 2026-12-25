# OpenNoFrp Client Installer / Upgrader for Windows.
# Pure ASCII for reliable execution under Windows PowerShell 5.1 and PowerShell 7+.
#
# What this script does:
#   1. Stages and verifies opennofrp-client.exe (from -BinaryPath or signed release -Download)
#   2. Creates install/data directories and restricts NTFS ACL on DataDir (SYSTEM + Administrators)
#   3. On fresh install: writes starter client.toml (never overwrites existing config) and
#      registers the Windows SCM service without auto-starting it
#   4. On upgrade: stops running service, backs up existing binary to .bak, swaps in the new
#      binary, restarts the service (if it was running), and runs an 8-second PID stability
#      health check with automatic rollback on failure
#
# What this script intentionally does NOT do:
#   - Modify unrelated Windows Firewall rules
#   - Overwrite an existing client.toml configuration file
#   - Follow symbolic links or reparse points for install/data directories

[CmdletBinding()]
param(
    [string]$BinaryPath = '',
    [switch]$Download,
    [string]$Tag = '',
    [string]$LocalBaseURL = '',
    [string]$InstallDir = $(if (-not [string]::IsNullOrWhiteSpace($env:ProgramW6432)) { Join-Path $env:ProgramW6432 'OpenNoFrp\client' } elseif (-not [string]::IsNullOrWhiteSpace($env:ProgramFiles)) { Join-Path $env:ProgramFiles 'OpenNoFrp\client' } else { 'C:\Program Files\OpenNoFrp\client' }),
    [string]$DataDir = $(if (-not [string]::IsNullOrWhiteSpace($env:ProgramData)) { Join-Path $env:ProgramData 'OpenNoFrp\client' } elseif (-not [string]::IsNullOrWhiteSpace($env:ALLUSERSPROFILE)) { Join-Path $env:ALLUSERSPROFILE 'OpenNoFrp\client' } else { 'C:\ProgramData\OpenNoFrp\client' }),
    [string]$ServiceName = 'OpenNoFrpClient',
    [int]$HealthCheckSeconds = 8
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-Info {
    param([string]$Message)
    Write-Host "[opennofrp-install] $Message"
}

function Write-WarnMsg {
    param([string]$Message)
    Write-Warning "[opennofrp-install] $Message"
}

function Write-ErrMsg {
    param([string]$Message)
    [Console]::Error.WriteLine("[opennofrp-install] ERROR: $Message")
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

function Protect-OpenNoFrpDataDir {
    param([Parameter(Mandatory = $true)][string]$Path)
    $icacls = Get-SystemToolPath -Name 'icacls.exe'
    # Restrict ACL to SYSTEM (*S-1-5-18) and Administrators (*S-1-5-32-544),
    # disabling inheritance so unprivileged local users cannot read tokens.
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
            $proc = Get-Process -Id $oldPid -ErrorAction SilentlyContinue
            if ($null -eq $proc) {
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
            # CIM might be unavailable; confirm via Get-Service once Running stabilizes.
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

# Load verified release download helpers:
# 1. Reuse already-loaded functions if present.
# 2. In a repository checkout, dot-source ../pkg/updater/release.ps1.
# 3. In standalone mode, define equivalent built-in verification functions.
if (-not (Get-Command -Name 'Invoke-OpenNoFrpVerifiedDownload' -CommandType Function -ErrorAction SilentlyContinue)) {
    $repoReleaseHelper = ''
    if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
        $scriptParent = Split-Path -Path $PSScriptRoot -Parent
        if (-not [string]::IsNullOrWhiteSpace($scriptParent)) {
            $candidateHelper = Join-Path $scriptParent 'pkg\updater\release.ps1'
            if (Test-Path -LiteralPath $candidateHelper -PathType Leaf) {
                $repoReleaseHelper = $candidateHelper
            }
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($repoReleaseHelper)) {
        . $repoReleaseHelper
    } else {
        $script:OpenNoFrpReleaseRepo = 'YearnstudioHorizon/OpenNoFrp'
        $script:OpenNoFrpMirrorPrefix = 'https://mirror.yearnstudio.cn/'
        $script:OpenNoFrpMaxApiBytes = 2097152
        $script:OpenNoFrpMaxMetadataBytes = 1048576
        $script:OpenNoFrpMaxAssetBytes = 209715200

        function Initialize-OpenNoFrpTls {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor 3072
            try {
                if ([Enum]::IsDefined([Net.SecurityProtocolType], 'Tls13')) {
                    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls13
                }
            } catch {
                # Keep TLS 1.2 on older Windows runtimes.
            }
        }

        Initialize-OpenNoFrpTls

        function Assert-OpenNoFrpHttpsUrl {
            param([Parameter(Mandatory = $true)][string]$Url)
            $uri = $null
            if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -ne 'https') {
                throw "Refusing non-HTTPS URL: $Url"
            }
            return $uri
        }

        function Resolve-OpenNoFrpGitHubCLI {
            foreach ($cmdName in @('gh.exe', 'gh')) {
                $cmd = Get-Command -Name $cmdName -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($cmd -and $cmd.Source -and (Test-Path -LiteralPath $cmd.Source -PathType Leaf)) {
                    return $cmd.Source
                }
            }
            $seen = @{}
            foreach ($base in @($env:ProgramFiles, $env:ProgramW6432, ${env:ProgramFiles(x86)})) {
                if ([string]::IsNullOrWhiteSpace($base)) { continue }
                $candidate = Join-Path (Join-Path $base 'GitHub CLI') 'gh.exe'
                $key = $candidate.ToLowerInvariant()
                if ($seen.ContainsKey($key)) { continue }
                $seen[$key] = $true
                if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                    return $candidate
                }
            }
            throw "GitHub CLI (gh.exe) with 'gh attestation verify' is required. Install GitHub CLI and retry."
        }

        function Invoke-OpenNoFrpHttpsDownload {
            param(
                [Parameter(Mandatory = $true)][string]$Url,
                [Parameter(Mandatory = $true)][string]$DestinationPath,
                [int64]$MaxBytes = 209715200,
                [int]$TimeoutSeconds = 180,
                [string]$Accept = ''
            )
            Initialize-OpenNoFrpTls
            $currentUri = Assert-OpenNoFrpHttpsUrl -Url $Url
            $resolvedDest = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DestinationPath)
            $destDir = Split-Path -Path $resolvedDest -Parent
            if ($destDir -and -not (Test-Path -LiteralPath $destDir -PathType Container)) {
                New-Item -ItemType Directory -Path $destDir -Force | Out-Null
            }

            $maxRedirects = 10
            $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
            $timeoutMs = [Math]::Max(1000, $TimeoutSeconds * 1000)
            $response = $null
            try {
                for ($hop = 0; $hop -le $maxRedirects; $hop++) {
                    $remainingMs = $timeoutMs - [int]$stopwatch.ElapsedMilliseconds
                    if ($remainingMs -le 0) {
                        throw "Download timed out after ${TimeoutSeconds}s: $Url"
                    }
                    $request = [System.Net.HttpWebRequest]::Create($currentUri)
                    $request.Method = 'GET'
                    $request.AllowAutoRedirect = $false
                    $request.UserAgent = 'OpenNoFrp-Updater'
                    $request.Timeout = [Math]::Min($remainingMs, 30000)
                    $request.ReadWriteTimeout = [Math]::Min($remainingMs, 30000)
                    if (-not [string]::IsNullOrWhiteSpace($Accept)) {
                        $request.Accept = $Accept
                    }
                    try {
                        $response = [System.Net.HttpWebResponse]$request.GetResponse()
                    } catch [System.Net.WebException] {
                        if ($_.Exception.Response -is [System.Net.HttpWebResponse]) {
                            $errResp = [System.Net.HttpWebResponse]$_.Exception.Response
                            $code = [int]$errResp.StatusCode
                            if ($code -in @(301, 302, 303, 307, 308)) {
                                $response = $errResp
                            } else {
                                $errResp.Dispose()
                                throw "HTTP $code downloading $($currentUri.AbsoluteUri)"
                            }
                        } else {
                            throw
                        }
                    }
                    $statusCode = [int]$response.StatusCode
                    if ($statusCode -in @(301, 302, 303, 307, 308)) {
                        $location = $response.Headers['Location']
                        $response.Dispose()
                        $response = $null
                        if ([string]::IsNullOrWhiteSpace($location)) {
                            throw "Redirect without Location header from $($currentUri.AbsoluteUri)"
                        }
                        if ($hop -eq $maxRedirects) {
                            throw "Too many redirects downloading $Url"
                        }
                        $nextUri = New-Object System.Uri($currentUri, $location)
                        $currentUri = Assert-OpenNoFrpHttpsUrl -Url $nextUri.AbsoluteUri
                        continue
                    }
                    if ($statusCode -ne 200) {
                        throw "Unexpected HTTP $statusCode downloading $($currentUri.AbsoluteUri)"
                    }
                    if ($response.ContentLength -gt $MaxBytes) {
                        throw "Download exceeds maximum allowed size ($MaxBytes bytes): $($currentUri.AbsoluteUri)"
                    }
                    $inStream = $null
                    $outStream = $null
                    try {
                        $inStream = $response.GetResponseStream()
                        $outStream = [System.IO.File]::Create($resolvedDest)
                        $buffer = New-Object byte[] 65536
                        [int64]$totalRead = 0
                        while ($true) {
                            if ($stopwatch.ElapsedMilliseconds -gt $timeoutMs) {
                                throw "Download timed out after ${TimeoutSeconds}s: $($currentUri.AbsoluteUri)"
                            }
                            $read = $inStream.Read($buffer, 0, $buffer.Length)
                            if ($read -le 0) { break }
                            $totalRead += $read
                            if ($totalRead -gt $MaxBytes) {
                                throw "Download exceeds maximum allowed size ($MaxBytes bytes): $($currentUri.AbsoluteUri)"
                            }
                            $outStream.Write($buffer, 0, $read)
                        }
                        $outStream.Flush()
                        if ($totalRead -le 0) {
                            throw "Download is empty: $($currentUri.AbsoluteUri)"
                        }
                    } finally {
                        if ($outStream) { $outStream.Dispose() }
                        if ($inStream) { $inStream.Dispose() }
                    }
                    return $resolvedDest
                }
            } catch {
                Remove-Item -LiteralPath $resolvedDest -Force -ErrorAction SilentlyContinue
                throw
            } finally {
                if ($response) { $response.Dispose() }
            }
        }

        function Get-OpenNoFrpLatestReleaseTag {
            param(
                [string]$Repo = $script:OpenNoFrpReleaseRepo,
                [Parameter(Mandatory = $true)][string]$ScratchDir
            )
            $apiUrl = "https://api.github.com/repos/$Repo/releases/latest"
            $apiFile = Join-Path $ScratchDir 'release-latest.json'
            Invoke-OpenNoFrpHttpsDownload -Url $apiUrl -DestinationPath $apiFile -MaxBytes $script:OpenNoFrpMaxApiBytes -TimeoutSeconds 20 -Accept 'application/vnd.github.v3+json' | Out-Null
            $raw = Get-Content -LiteralPath $apiFile -Raw -Encoding UTF8
            $json = $raw | ConvertFrom-Json
            $tagValue = ''
            if ($json -and $json.tag_name) {
                $tagValue = ([string]$json.tag_name).Trim()
            }
            if ($tagValue -cnotmatch '^v[0-9]+\.[0-9]+\.[0-9]+$') {
                throw "Unable to select a stable OpenNoFrp release tag (got '$tagValue')."
            }
            return $tagValue
        }

        function Test-OpenNoFrpManifestAttestation {
            param(
                [Parameter(Mandatory = $true)][string]$ManifestPath,
                [Parameter(Mandatory = $true)][string]$BundlePath,
                [Parameter(Mandatory = $true)][string]$Tag,
                [string]$Repo = $script:OpenNoFrpReleaseRepo
            )
            $ghBin = Resolve-OpenNoFrpGitHubCLI
            $resolvedManifest = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ManifestPath)
            $resolvedBundle = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BundlePath)
            $prevPrompt = $env:GH_PROMPT_DISABLED
            try {
                $env:GH_PROMPT_DISABLED = '1'
                $res = Invoke-NativeCommand -FilePath $ghBin -Arguments @(
                    'attestation', 'verify', $resolvedManifest,
                    '--hostname', 'github.com',
                    '--repo', $Repo,
                    '--bundle', $resolvedBundle,
                    '--signer-workflow', "$Repo/.github/workflows/release.yml",
                    '--source-ref', "refs/tags/$Tag",
                    '--deny-self-hosted-runners'
                )
            } finally {
                if ($null -eq $prevPrompt) {
                    Remove-Item Env:GH_PROMPT_DISABLED -ErrorAction SilentlyContinue
                } else {
                    $env:GH_PROMPT_DISABLED = $prevPrompt
                }
            }
            if ($res.ExitCode -ne 0) {
                throw "Release attestation verification failed (exit $($res.ExitCode)): $($res.Output)"
            }
            return $true
        }

        function Get-OpenNoFrpReleaseMetadata {
            param(
                [Parameter(Mandatory = $true)][string]$ScratchDir,
                [string]$Repo = $script:OpenNoFrpReleaseRepo,
                [string]$Tag = ''
            )
            if (-not (Test-Path -LiteralPath $ScratchDir -PathType Container)) {
                New-Item -ItemType Directory -Path $ScratchDir -Force | Out-Null
            }
            if ([string]::IsNullOrWhiteSpace($Tag)) {
                $Tag = Get-OpenNoFrpLatestReleaseTag -Repo $Repo -ScratchDir $ScratchDir
            } else {
                $Tag = $Tag.Trim()
                if ($Tag -cnotmatch '^v[0-9]+\.[0-9]+\.[0-9]+$') {
                    throw "Invalid OpenNoFrp release tag: $Tag"
                }
            }
            $releaseUrl = "https://github.com/$Repo/releases/download/$Tag"
            $manifestPath = Join-Path $ScratchDir 'release-manifest.txt'
            $bundlePath = Join-Path $ScratchDir 'release-attestation.jsonl'
            Invoke-OpenNoFrpHttpsDownload -Url "$releaseUrl/release-manifest.txt" -DestinationPath $manifestPath -MaxBytes $script:OpenNoFrpMaxMetadataBytes -TimeoutSeconds 20 | Out-Null
            Invoke-OpenNoFrpHttpsDownload -Url "$releaseUrl/release-attestation.jsonl" -DestinationPath $bundlePath -MaxBytes $script:OpenNoFrpMaxMetadataBytes -TimeoutSeconds 20 | Out-Null
            Test-OpenNoFrpManifestAttestation -ManifestPath $manifestPath -BundlePath $bundlePath -Tag $Tag -Repo $Repo | Out-Null
            return [PSCustomObject]@{
                Repo         = $Repo
                Tag          = $Tag
                ReleaseUrl   = $releaseUrl
                ManifestPath = $manifestPath
                BundlePath   = $bundlePath
            }
        }

        function Get-OpenNoFrpManifestAssetEntry {
            param(
                [Parameter(Mandatory = $true)][string]$ManifestPath,
                [Parameter(Mandatory = $true)][string]$AssetName
            )
            $entry = $null
            foreach ($line in (Get-Content -LiteralPath $ManifestPath -Encoding UTF8)) {
                $trimmed = $line.Trim()
                if ([string]::IsNullOrEmpty($trimmed)) { continue }
                $fields = $trimmed -split '\s+'
                if ($fields.Count -ne 3 -or $fields[2] -cne $AssetName) { continue }
                if ($null -ne $entry) {
                    throw "Duplicate release manifest entry for $AssetName"
                }
                $digest = $fields[0].ToLowerInvariant()
                $sizeText = $fields[1]
                if ($digest -cnotmatch '^[a-f0-9]{64}$' -or $sizeText -cnotmatch '^[1-9][0-9]{0,8}$') {
                    throw "Invalid release manifest entry for $AssetName"
                }
                [int64]$size = [int64]::Parse($sizeText, [System.Globalization.CultureInfo]::InvariantCulture)
                if ($size -lt 1 -or $size -gt $script:OpenNoFrpMaxAssetBytes) {
                    throw "Invalid release manifest asset size for ${AssetName}: $size"
                }
                $entry = [PSCustomObject]@{
                    AssetName = $AssetName
                    Sha256    = $digest
                    Size      = $size
                }
            }
            if ($null -eq $entry) {
                throw "Missing release manifest entry for $AssetName"
            }
            return $entry
        }

        function Get-OpenNoFrpFileSha256 {
            param(
                [Parameter(Mandatory = $true)][string]$FilePath
            )
            $resolvedPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($FilePath)
            $sha256 = $null
            $stream = $null
            try {
                $sha256 = [System.Security.Cryptography.SHA256]::Create()
                $stream = [System.IO.File]::OpenRead($resolvedPath)
                $hashBytes = $sha256.ComputeHash($stream)
                return ([System.BitConverter]::ToString($hashBytes)).Replace('-', '').ToLowerInvariant()
            } finally {
                if ($null -ne $stream) { $stream.Dispose() }
                if ($null -ne $sha256) { $sha256.Dispose() }
            }
        }

        function Assert-OpenNoFrpAssetIntegrity {
            param(
                [Parameter(Mandatory = $true)][string]$FilePath,
                [Parameter(Mandatory = $true)][string]$ExpectedSha256,
                [Parameter(Mandatory = $true)][int64]$ExpectedSize
            )
            if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
                throw "Downloaded asset not found: $FilePath"
            }
            $actualSize = (Get-Item -LiteralPath $FilePath).Length
            if ($actualSize -ne $ExpectedSize) {
                Remove-Item -LiteralPath $FilePath -Force -ErrorAction SilentlyContinue
                throw "Downloaded asset size mismatch (expected $ExpectedSize bytes, got $actualSize bytes); deleted unverified file."
            }
            $actualHash = Get-OpenNoFrpFileSha256 -FilePath $FilePath
            if ($actualHash -cne $ExpectedSha256.ToLowerInvariant()) {
                Remove-Item -LiteralPath $FilePath -Force -ErrorAction SilentlyContinue
                throw "Downloaded asset SHA-256 mismatch (expected $($ExpectedSha256.ToLowerInvariant()), got $actualHash); deleted unverified file."
            }
            return $true
        }

        function Invoke-OpenNoFrpVerifiedDownload {
            param(
                [Parameter(Mandatory = $true)][string]$AssetName,
                [Parameter(Mandatory = $true)][string]$DestinationPath,
                [string]$ScratchDir = '',
                [string]$LocalBaseURL = '',
                [string]$Repo = $script:OpenNoFrpReleaseRepo,
                [string]$Tag = '',
                [psobject]$Metadata = $null
            )
            Initialize-OpenNoFrpTls
            $ownScratch = $false
            if ([string]::IsNullOrWhiteSpace($ScratchDir)) {
                $ScratchDir = Join-Path ([System.IO.Path]::GetTempPath()) ('opennofrp-release-' + [Guid]::NewGuid().ToString('N'))
                New-Item -ItemType Directory -Path $ScratchDir -Force | Out-Null
                $ownScratch = $true
            }
            try {
                if ($null -eq $Metadata) {
                    $Metadata = Get-OpenNoFrpReleaseMetadata -ScratchDir $ScratchDir -Repo $Repo -Tag $Tag
                }
                $expected = Get-OpenNoFrpManifestAssetEntry -ManifestPath $Metadata.ManifestPath -AssetName $AssetName
                $sources = New-Object System.Collections.ArrayList
                if (-not [string]::IsNullOrWhiteSpace($LocalBaseURL)) {
                    $baseTrimmed = $LocalBaseURL.TrimEnd('/')
                    [void]$sources.Add([PSCustomObject]@{ Url = "$baseTrimmed/dl/$AssetName"; Timeout = 20 })
                }
                [void]$sources.Add([PSCustomObject]@{ Url = "$($Metadata.ReleaseUrl)/$AssetName"; Timeout = 20 })
                [void]$sources.Add([PSCustomObject]@{ Url = "$script:OpenNoFrpMirrorPrefix$($Metadata.ReleaseUrl)/$AssetName"; Timeout = 180 })

                $failures = New-Object System.Collections.ArrayList
                foreach ($src in $sources) {
                    try {
                        Remove-Item -LiteralPath $DestinationPath -Force -ErrorAction SilentlyContinue
                        Invoke-OpenNoFrpHttpsDownload -Url $src.Url -DestinationPath $DestinationPath -MaxBytes $script:OpenNoFrpMaxAssetBytes -TimeoutSeconds $src.Timeout | Out-Null
                        Assert-OpenNoFrpAssetIntegrity -FilePath $DestinationPath -ExpectedSha256 $expected.Sha256 -ExpectedSize $expected.Size | Out-Null
                        return [PSCustomObject]@{
                            Path      = $DestinationPath
                            AssetName = $AssetName
                            Tag       = $Metadata.Tag
                            Sha256    = $expected.Sha256
                            Size      = $expected.Size
                            SourceUrl = $src.Url
                        }
                    } catch {
                        Remove-Item -LiteralPath $DestinationPath -Force -ErrorAction SilentlyContinue
                        [void]$failures.Add("$($src.Url): $($_.Exception.Message)")
                    }
                }
                throw "Unable to obtain a verified release asset '$AssetName'. Attempts: $($failures -join '; ')"
            } finally {
                if ($ownScratch -and (Test-Path -LiteralPath $ScratchDir)) {
                    Remove-Item -LiteralPath $ScratchDir -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
        }
    }
}

# ----------------------------------------------------------------------
# Pre-flight validation
# ----------------------------------------------------------------------
if (-not (Test-IsAdministrator)) {
    Write-ErrMsg 'This installer must be run from an elevated Administrator PowerShell session.'
    exit 1
}

if ($ServiceName -cnotmatch '^[A-Za-z0-9_.-]+$') {
    Write-ErrMsg "Invalid service name: $ServiceName"
    exit 1
}

if ($HealthCheckSeconds -lt 1) {
    Write-ErrMsg 'HealthCheckSeconds must be at least 1.'
    exit 1
}

$hasBinaryPath = -not [string]::IsNullOrWhiteSpace($BinaryPath)
if ($hasBinaryPath -and $Download) {
    Write-ErrMsg 'Specify either -BinaryPath or -Download, not both.'
    exit 1
}
if (-not $hasBinaryPath -and -not $Download) {
    Write-ErrMsg 'Specify -BinaryPath <path-to-opennofrp-client.exe> or -Download.'
    exit 1
}

try {
    $InstallDir = Resolve-SafeDirectoryPath -Path $InstallDir -Label 'InstallDir'
    $DataDir = Resolve-SafeDirectoryPath -Path $DataDir -Label 'DataDir'
} catch {
    Write-ErrMsg $_.Exception.Message
    exit 1
}

$binaryDest = Join-Path $InstallDir 'opennofrp-client.exe'
$binaryBak = "$binaryDest.bak"
$binaryNew = "$binaryDest.new"
$configFile = Join-Path $DataDir 'client.toml'

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ('opennofrp-client-install-' + [Guid]::NewGuid().ToString('N'))
$stageBin = Join-Path $tmpDir 'opennofrp-client.exe'

$swapStarted = $false
$rollbackDone = $false
$wasRunning = $false

function Invoke-UpgradeRollback {
    if ($script:rollbackDone) {
        return
    }
    $script:rollbackDone = $true
    Write-ErrMsg 'Upgrade health check or swap failed. Rolling back to previous binary...'
    try {
        Stop-OpenNoFrpService -Name $ServiceName -TimeoutSeconds 20
    } catch {
        Write-WarnMsg "Stop service during rollback reported: $($_.Exception.Message)"
    }
    if (Test-Path -LiteralPath $binaryBak -PathType Leaf) {
        try {
            Move-Item -LiteralPath $binaryBak -Destination $binaryDest -Force
            Write-Info "Restored previous binary: $binaryDest"
        } catch {
            Write-ErrMsg "Failed to restore backup binary '$binaryBak': $($_.Exception.Message)"
        }
    }
    if ($script:wasRunning) {
        try {
            Start-Service -Name $ServiceName -ErrorAction Stop
            if (Test-OpenNoFrpServiceHealth -Name $ServiceName -Seconds $HealthCheckSeconds) {
                Write-Info "Rollback complete. Previous version of service '$ServiceName' is running."
            } else {
                Write-ErrMsg "Previous version of service '$ServiceName' failed health check after rollback."
            }
        } catch {
            Write-ErrMsg "Failed to restart service '$ServiceName' after rollback: $($_.Exception.Message)"
        }
    }
}

try {
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null

    # ------------------------------------------------------------------
    # 1. Stage and verify the candidate binary (service untouched)
    # ------------------------------------------------------------------
    if ($Download) {
        $arch = Get-WindowsGoArch
        $assetName = "opennofrp-client-windows-$arch.exe"
        Write-Info "Downloading verified release asset '$assetName'..."
        $dl = Invoke-OpenNoFrpVerifiedDownload `
            -AssetName $assetName `
            -DestinationPath $stageBin `
            -ScratchDir $tmpDir `
            -LocalBaseURL $LocalBaseURL `
            -Tag $Tag
        Write-Info "Verified '$assetName' ($($dl.Tag), $($dl.Size) bytes) from $($dl.SourceUrl)"
    } else {
        $resolvedBinaryPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BinaryPath)
        if (-not (Test-Path -LiteralPath $resolvedBinaryPath -PathType Leaf)) {
            throw "Binary not found at '$resolvedBinaryPath'."
        }
        Assert-NotReparsePoint -Path $resolvedBinaryPath
        $srcItem = Get-Item -LiteralPath $resolvedBinaryPath -Force
        if ($srcItem.Length -le 0) {
            throw "Binary at '$resolvedBinaryPath' is empty."
        }
        Copy-Item -LiteralPath $resolvedBinaryPath -Destination $stageBin -Force
    }

    $verRes = Invoke-NativeCommand -FilePath $stageBin -Arguments @('version')
    $verText = $verRes.Output.Trim()
    if ($verRes.ExitCode -ne 0 -or -not $verText.StartsWith('opennofrp-client', [System.StringComparison]::Ordinal)) {
        throw "Candidate binary failed 'version' verification (exit=$($verRes.ExitCode), output='$verText')."
    }
    Write-Info "Verified candidate binary: $verText"

    # ------------------------------------------------------------------
    # 2. Ensure directories and tighten DataDir ACL
    # ------------------------------------------------------------------
    Assert-NotReparsePoint -Path $InstallDir
    Assert-NotReparsePoint -Path $DataDir
    if (-not (Test-Path -LiteralPath $InstallDir -PathType Container)) {
        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    }
    if (-not (Test-Path -LiteralPath $DataDir -PathType Container)) {
        New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
    }
    Assert-NotReparsePoint -Path $InstallDir
    Assert-NotReparsePoint -Path $DataDir
    Assert-NotReparsePoint -Path $binaryDest
    Assert-NotReparsePoint -Path $configFile

    Protect-OpenNoFrpDataDir -Path $DataDir
    Write-Info "Hardened NTFS ACL on $DataDir (SYSTEM + Administrators only)."

    # ------------------------------------------------------------------
    # 3. Inspect existing installation and service state
    # ------------------------------------------------------------------
    $isUpgrade = Test-Path -LiteralPath $binaryDest -PathType Leaf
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

    if ($isUpgrade) {
        Write-Info "Existing binary detected at $binaryDest; performing upgrade with rollback protection."
        if ($needsStop) {
            Write-Info "Stopping service '$ServiceName' (state=$($svcInfo.State))..."
            Stop-OpenNoFrpService -Name $ServiceName -TimeoutSeconds 20
        }

        Remove-Item -LiteralPath $binaryBak -Force -ErrorAction SilentlyContinue
        Copy-Item -LiteralPath $binaryDest -Destination $binaryBak -Force
        Write-Info "Backed up previous binary to $binaryBak"
        $swapStarted = $true

        Remove-Item -LiteralPath $binaryNew -Force -ErrorAction SilentlyContinue
        Copy-Item -LiteralPath $stageBin -Destination $binaryNew -Force
        Move-Item -LiteralPath $binaryNew -Destination $binaryDest -Force
        Write-Info "Installed updated binary to $binaryDest"

        if (-not (Test-Path -LiteralPath $configFile -PathType Leaf)) {
            Write-Info "Writing starter config to $configFile"
            $initRes = Invoke-NativeCommand -FilePath $binaryDest -Arguments @('init-config', '-path', $configFile)
            if ($initRes.ExitCode -ne 0) {
                throw "init-config failed (exit $($initRes.ExitCode)): $($initRes.Output)"
            }
        } else {
            Write-Info "Preserving existing configuration file: $configFile"
        }

        if ($serviceExists) {
            Write-Info "Updating Windows service '$ServiceName' path and parameters..."
        } else {
            Write-Info "Registering Windows service '$ServiceName'..."
        }
        $regRes = Invoke-NativeCommand -FilePath $binaryDest -Arguments @('service', 'install', '-name', $ServiceName, '-c', $configFile, '-state-dir', $DataDir)
        if ($regRes.ExitCode -ne 0) {
            throw "Service registration/update failed (exit $($regRes.ExitCode)): $($regRes.Output)"
        }

        if ($wasRunning) {
            Write-Info "Starting service '$ServiceName' and running ${HealthCheckSeconds}s stability check..."
            Start-Service -Name $ServiceName -ErrorAction Stop
            if (-not (Test-OpenNoFrpServiceHealth -Name $ServiceName -Seconds $HealthCheckSeconds)) {
                throw "Service '$ServiceName' did not remain healthy for ${HealthCheckSeconds}s after upgrade."
            }
            Write-Info "Service '$ServiceName' is healthy after upgrade."
        }

        $swapStarted = $false
        Write-Info 'Upgrade complete.'
        Write-Info "Previous binary backup kept at: $binaryBak"
    } else {
        # Fresh installation (or reinstall into a new InstallDir/DataDir)
        if ($needsStop) {
            Write-Info "Stopping existing service '$ServiceName' (state=$($svcInfo.State)) before updating service configuration..."
            Stop-OpenNoFrpService -Name $ServiceName -TimeoutSeconds 20
        }

        Copy-Item -LiteralPath $stageBin -Destination $binaryNew -Force
        Move-Item -LiteralPath $binaryNew -Destination $binaryDest -Force
        Write-Info "Installed binary to $binaryDest"

        if (Test-Path -LiteralPath $configFile -PathType Leaf) {
            Write-Info "Existing config preserved (not overwritten): $configFile"
        } else {
            Write-Info "Writing starter config to $configFile"
            $initRes = Invoke-NativeCommand -FilePath $binaryDest -Arguments @('init-config', '-path', $configFile)
            if ($initRes.ExitCode -ne 0) {
                throw "init-config failed (exit $($initRes.ExitCode)): $($initRes.Output)"
            }
            Protect-OpenNoFrpDataDir -Path $DataDir
        }

        if ($serviceExists) {
            Write-Info "Updating Windows service '$ServiceName' path and parameters..."
        } else {
            Write-Info "Registering Windows service '$ServiceName'..."
        }
        $regRes = Invoke-NativeCommand -FilePath $binaryDest -Arguments @('service', 'install', '-name', $ServiceName, '-c', $configFile, '-state-dir', $DataDir)
        if ($regRes.ExitCode -ne 0) {
            throw "Service registration/update failed (exit $($regRes.ExitCode)): $($regRes.Output)"
        }

        Write-Host ''
        Write-Info 'Install complete. Service is NOT auto-started on fresh install.'
        Write-Info 'Next steps:'
        Write-Info "  1. Edit $configFile (set server.addr, server.port, server.token, server.fingerprint)"
        Write-Info "  2. Start-Service -Name $ServiceName"
        Write-Info "  3. Get-Service -Name $ServiceName"
    }
} catch {
    Write-ErrMsg $_.Exception.Message
    if ($swapStarted -and -not $rollbackDone) {
        Invoke-UpgradeRollback
    }
    exit 1
} finally {
    Remove-Item -LiteralPath $binaryNew -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $tmpDir) {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
