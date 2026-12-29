<#
.SYNOPSIS
    Fast 1-command updater for file-locksmith-rs on Windows.
.DESCRIPTION
    Downloads the latest verified Windows x64 release from GitHub Releases, checks its SHA-256
    checksum, safely swaps locked DLL/EXE files via atomic rename (*.old), and checks installation
    health without embedding any networking code inside file-locksmith.exe or locksmith.exe.
.EXAMPLE
    .\update.ps1
.EXAMPLE
    .\update.ps1 -RestartExplorer
.EXAMPLE
    .\update.ps1 -Tag v0.1.0
#>
[CmdletBinding()]
param(
    [string]$Tag = "",
    [switch]$RestartExplorer,
    [switch]$SkipVerify
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Repo = "CodeingOver/file-locksmith-rs"
$ZipName = "file-locksmith-rs-windows-x64.zip"
$SumName = "SHA256SUMS.txt"
$InstallDir = $PSScriptRoot
$Headers = @{ "User-Agent" = "file-locksmith-rs-updater" }

function Copy-ReplaceSafe {
    param(
        [Parameter(Mandatory)][string]$Source,
        [Parameter(Mandatory)][string]$Destination
    )

    $destParent = Split-Path -Parent $Destination
    if ($destParent -and -not (Test-Path -LiteralPath $destParent)) {
        New-Item -ItemType Directory -Force -Path $destParent | Out-Null
    }

    try {
        Copy-Item -LiteralPath $Source -Destination $Destination -Force -ErrorAction Stop
    } catch {
        # Windows allows renaming an in-use EXE/DLL even when overwriting it is denied.
        if (Test-Path -LiteralPath $Destination) {
            $backup = "$Destination.old"
            if (Test-Path -LiteralPath $backup) {
                Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue
            }
            Move-Item -LiteralPath $Destination -Destination $backup -Force
            Copy-Item -LiteralPath $Source -Destination $Destination -Force
        } else {
            throw
        }
    }
}

Write-Host "Checking GitHub Releases for $Repo..." -ForegroundColor Cyan

# Clean up leftover *.old files from any previous update.
Get-ChildItem -LiteralPath $InstallDir -Filter "*.old" -File -ErrorAction SilentlyContinue |
    ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }

$apiUrl = if ($Tag) {
    "https://api.github.com/repos/$Repo/releases/tags/$Tag"
} else {
    "https://api.github.com/repos/$Repo/releases/latest"
}

try {
    $release = Invoke-RestMethod -Uri $apiUrl -Headers $Headers
} catch {
    if (-not $Tag) {
        $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/tags/latest" -Headers $Headers
    } else {
        throw
    }
}

$zipAsset = $release.assets | Where-Object { $_.name -eq $ZipName } | Select-Object -First 1
$sumAsset = $release.assets | Where-Object { $_.name -eq $SumName } | Select-Object -First 1

if (-not $zipAsset) {
    throw "Release '$($release.tag_name)' does not contain asset '$ZipName'."
}

Write-Host "Found release : $($release.tag_name) (published $($release.published_at))" -ForegroundColor Green

$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("file-locksmith-update-" + [Guid]::NewGuid().ToString("N"))
$zipPath = Join-Path $tempRoot $ZipName
$sumPath = Join-Path $tempRoot $SumName
$extractDir = Join-Path $tempRoot "extracted"

New-Item -ItemType Directory -Force -Path $tempRoot, $extractDir | Out-Null

try {
    Write-Host "Downloading $ZipName..."
    Invoke-WebRequest -Uri $zipAsset.browser_download_url -OutFile $zipPath -Headers $Headers

    if (-not $SkipVerify) {
        if (-not $sumAsset) {
            throw "Release '$($release.tag_name)' is missing '$SumName'. Re-run with -SkipVerify only if you trust the download."
        }
        Invoke-WebRequest -Uri $sumAsset.browser_download_url -OutFile $sumPath -Headers $Headers
        $expectedLine = (Get-Content -LiteralPath $sumPath | Where-Object { $_ -match [regex]::Escape($ZipName) } | Select-Object -First 1)
        if (-not $expectedLine) {
            throw "Could not find checksum entry for '$ZipName' in $SumName."
        }
        $expectedHash = ($expectedLine.Trim() -split '\s+')[0].ToLowerInvariant()
        $actualHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $expectedHash) {
            throw "SHA-256 checksum mismatch! Expected $expectedHash, got $actualHash."
        }
        Write-Host "SHA-256 verified: $actualHash" -ForegroundColor Green
    }

    Expand-Archive -LiteralPath $zipPath -DestinationPath $extractDir -Force

    # Stop running GUI window so file-locksmith.exe can be replaced cleanly.
    $runningGui = Get-Process -Name "file-locksmith" -ErrorAction SilentlyContinue
    if ($runningGui) {
        Write-Host "Closing running file-locksmith.exe..." -ForegroundColor Yellow
        $runningGui | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 300
    }

    Write-Host "Updating files in $InstallDir..."
    Get-ChildItem -LiteralPath $extractDir -Recurse -File | ForEach-Object {
        $relPath = $_.FullName.Substring($extractDir.Length).TrimStart('\', '/')
        $destPath = Join-Path $InstallDir $relPath
        Copy-ReplaceSafe -Source $_.FullName -Destination $destPath
    }

    $locksmithCli = Join-Path $InstallDir "locksmith.exe"
    if (Test-Path -LiteralPath $locksmithCli) {
        $status = & $locksmithCli status --json | ConvertFrom-Json

        # If Win11 menu is installed via Signed Sparse MSIX (Developer Mode OFF), re-register so
        # the updated MSIX/signature takes effect cleanly.
        if ($status.win11_context_menu_installed -and -not $status.developer_mode) {
            Write-Host "Refreshing Signed Sparse MSIX registration..." -ForegroundColor Cyan
            & $locksmithCli install --mode win11
        }

        if ($RestartExplorer) {
            & $locksmithCli restart-explorer
        }

        Write-Host ""
        & $locksmithCli status
    }

    Write-Host ""
    Write-Host "Update completed successfully!" -ForegroundColor Green
} finally {
    Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
}
