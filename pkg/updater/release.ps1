# Shared by Windows installers and panel-generated PowerShell onboarding scripts.
# Pure ASCII for reliable execution under Windows PowerShell 5.1 and PowerShell 7+.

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
        # Keep TLS 1.2 on older Windows / .NET runtimes that do not enable TLS 1.3.
    }
}

Initialize-OpenNoFrpTls

function Assert-OpenNoFrpHttpsUrl {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Url
    )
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
        if ([string]::IsNullOrWhiteSpace($base)) {
            continue
        }
        $candidate = Join-Path (Join-Path $base 'GitHub CLI') 'gh.exe'
        $key = $candidate.ToLowerInvariant()
        if ($seen.ContainsKey($key)) {
            continue
        }
        $seen[$key] = $true
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return $candidate
        }
    }

    throw "GitHub CLI (gh.exe) with 'gh attestation verify' is required. Install GitHub CLI and retry."
}

function Invoke-OpenNoFrpHttpsDownload {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Url,
        [Parameter(Mandatory = $true)]
        [string]$DestinationPath,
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
                if ($_.Exception.Response) {
                    $errResp = [System.Net.HttpWebResponse]$_.Exception.Response
                    $errCode = [int]$errResp.StatusCode
                    if ($errCode -in @(301, 302, 303, 307, 308)) {
                        $response = $errResp
                    } else {
                        $errResp.Dispose()
                        throw "HTTP $errCode downloading $($currentUri.AbsoluteUri)"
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
                    if ($read -le 0) {
                        break
                    }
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
        [Parameter(Mandatory = $true)]
        [string]$ScratchDir
    )

    $apiUrl = "https://api.github.com/repos/$Repo/releases/latest"
    $apiFile = Join-Path $ScratchDir 'release-latest.json'
    Invoke-OpenNoFrpHttpsDownload -Url $apiUrl -DestinationPath $apiFile -MaxBytes $script:OpenNoFrpMaxApiBytes -TimeoutSeconds 20 -Accept 'application/vnd.github.v3+json' | Out-Null

    $raw = Get-Content -LiteralPath $apiFile -Raw -Encoding UTF8
    $json = $raw | ConvertFrom-Json
    $tag = ''
    if ($json -and $json.tag_name) {
        $tag = ([string]$json.tag_name).Trim()
    }
    if ($tag -cnotmatch '^v[0-9]+\.[0-9]+\.[0-9]+$') {
        throw "Unable to select a stable OpenNoFrp release tag (got '$tag')."
    }
    return $tag
}

function Test-OpenNoFrpManifestAttestation {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ManifestPath,
        [Parameter(Mandatory = $true)]
        [string]$BundlePath,
        [Parameter(Mandatory = $true)]
        [string]$Tag,
        [string]$Repo = $script:OpenNoFrpReleaseRepo
    )

    if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) {
        throw "Release manifest not found: $ManifestPath"
    }
    if (-not (Test-Path -LiteralPath $BundlePath -PathType Leaf)) {
        throw "Release attestation bundle not found: $BundlePath"
    }

    $ghBin = Resolve-OpenNoFrpGitHubCLI
    $resolvedManifest = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ManifestPath)
    $resolvedBundle = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BundlePath)

    $prevPrompt = $env:GH_PROMPT_DISABLED
    $prevEap = $ErrorActionPreference
    try {
        $env:GH_PROMPT_DISABLED = '1'
        $ErrorActionPreference = 'Continue'
        $output = & $ghBin attestation verify $resolvedManifest `
            --hostname github.com `
            --repo $Repo `
            --bundle $resolvedBundle `
            --signer-workflow "$Repo/.github/workflows/release.yml" `
            --source-ref "refs/tags/$Tag" `
            --deny-self-hosted-runners 2>&1
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
        if ($null -eq $prevPrompt) {
            Remove-Item Env:GH_PROMPT_DISABLED -ErrorAction SilentlyContinue
        } else {
            $env:GH_PROMPT_DISABLED = $prevPrompt
        }
    }

    if ($exitCode -ne 0) {
        $details = ($output | ForEach-Object { $_.ToString() }) -join [Environment]::NewLine
        throw "Release attestation verification failed (exit $exitCode): $details"
    }
    return $true
}

function Get-OpenNoFrpReleaseMetadata {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ScratchDir,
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

    # Manifest and attestation bundle must always come from the official GitHub Release.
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
        [Parameter(Mandatory = $true)]
        [string]$ManifestPath,
        [Parameter(Mandatory = $true)]
        [string]$AssetName
    )

    if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) {
        throw "Release manifest not found: $ManifestPath"
    }

    $entry = $null
    foreach ($line in (Get-Content -LiteralPath $ManifestPath -Encoding UTF8)) {
        $trimmed = $line.Trim()
        if ([string]::IsNullOrEmpty($trimmed)) {
            continue
        }
        $fields = $trimmed -split '\s+'
        if ($fields.Count -ne 3 -or $fields[2] -cne $AssetName) {
            continue
        }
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
        [Parameter(Mandatory = $true)]
        [string]$FilePath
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
        [Parameter(Mandatory = $true)]
        [string]$FilePath,
        [Parameter(Mandatory = $true)]
        [string]$ExpectedSha256,
        [Parameter(Mandatory = $true)]
        [int64]$ExpectedSize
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
        [Parameter(Mandatory = $true)]
        [string]$AssetName,
        [Parameter(Mandatory = $true)]
        [string]$DestinationPath,
        [string]$ScratchDir = '',
        [string]$LocalBaseURL = '',
        [string]$Repo = $script:OpenNoFrpReleaseRepo,
        [string]$Tag = '',
        [psobject]$Metadata = $null
    )

    Initialize-OpenNoFrpTls

    $ownScratch = $false
    if ([string]::IsNullOrWhiteSpace($ScratchDir)) {
        $ScratchDir = Join-Path ([System.IO.Path]::GetTempPath()) ("opennofrp-release-" + [Guid]::NewGuid().ToString('N'))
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
            [void]$sources.Add([PSCustomObject]@{
                Url     = "$baseTrimmed/dl/$AssetName"
                Timeout = 20
            })
        }
        [void]$sources.Add([PSCustomObject]@{
            Url     = "$($Metadata.ReleaseUrl)/$AssetName"
            Timeout = 20
        })
        [void]$sources.Add([PSCustomObject]@{
            Url     = "$script:OpenNoFrpMirrorPrefix$($Metadata.ReleaseUrl)/$AssetName"
            Timeout = 180
        })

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
