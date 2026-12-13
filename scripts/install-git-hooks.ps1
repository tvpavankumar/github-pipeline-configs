<#
.SYNOPSIS
    Installs the centralized pre-push Git hook into one repo, all sibling repos, or globally.

.DESCRIPTION
    Safely and idempotently installs hooks/pre-push from github-pipeline-configs:
      - -RepoPath <path>  : Copies hooks/pre-push into <path>\.git\hooks\pre-push
      - -AllSiblingRepos  : Copies hooks/pre-push into .git\hooks\pre-push for every
                            sibling repository under C:\Projects\github\tvpavankumar
                            (or the parent folder of this repo) containing a .git directory
      - -Global           : Configures 'git config --global core.hooksPath' to point to
                            this repository's hooks/ directory

    Existing unmanaged pre-push hooks are backed up automatically before replacement.
    LF line endings are preserved so Git Bash / POSIX sh executes the hook reliably.

.PARAMETER RepoPath
    Target Git repository path to install the pre-push hook into.

.PARAMETER AllSiblingRepos
    Install into every sibling repository containing .git under the parent directory.

.PARAMETER Global
    Configure Git globally via 'git config --global core.hooksPath'.

.PARAMETER SiblingRoot
    Optional override for the parent folder scanned by -AllSiblingRepos.
    Defaults to C:\Projects\github\tvpavankumar (if it exists) or the parent of this repo.

.EXAMPLE
    .\install-git-hooks.ps1 -RepoPath C:\Projects\github\tvpavankumar\my-app

.EXAMPLE
    .\install-git-hooks.ps1 -AllSiblingRepos

.EXAMPLE
    .\install-git-hooks.ps1 -Global
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$RepoPath,

    [Parameter(Mandatory = $false)]
    [switch]$AllSiblingRepos,

    [Parameter(Mandatory = $false)]
    [switch]$Global,

    [Parameter(Mandatory = $false)]
    [string]$SiblingRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoConfigRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$hooksDir = Join-Path $repoConfigRoot "hooks"
$sourceHookPath = Join-Path $hooksDir "pre-push"

if (-not (Test-Path -LiteralPath $sourceHookPath -PathType Leaf)) {
    Write-Host "[FAIL] Source hook not found: $sourceHookPath" -ForegroundColor Red
    exit 1
}

# Normalize source hook bytes to UTF-8 (no BOM) with LF line endings
$sourceText = ([System.IO.File]::ReadAllText($sourceHookPath)) -replace "`r`n", "`n"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$sourceBytes = $utf8NoBom.GetBytes($sourceText)

function Get-BytesSha256 {
    param([byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($Bytes)
        return ([System.BitConverter]::ToString($hash) -replace '-', '')
    }
    finally {
        $sha.Dispose()
    }
}

$sourceHash = Get-BytesSha256 -Bytes $sourceBytes

function Install-HookIntoRepo {
    param([string]$TargetRepo)

    $resolved = (Resolve-Path -LiteralPath $TargetRepo).Path
    $gitPath = Join-Path $resolved ".git"

    if (-not (Test-Path -LiteralPath $gitPath)) {
        Write-Host "[SKIP] Not a Git repository (no .git): $resolved" -ForegroundColor Yellow
        return "SKIPPED"
    }

    # Resolve actual git directory (handles standard repos and git worktrees/submodules)
    $gitDir = $gitPath
    if (Test-Path -LiteralPath $gitPath -PathType Leaf) {
        $gitFileLine = (Get-Content -LiteralPath $gitPath -First 1).Trim()
        if ($gitFileLine -match '^gitdir:\s*(.+)$') {
            $rawGitDir = $Matches[1].Trim()
            if ([System.IO.Path]::IsPathRooted($rawGitDir)) {
                $gitDir = $rawGitDir
            }
            else {
                $gitDir = (Resolve-Path -LiteralPath (Join-Path $resolved $rawGitDir)).Path
            }
        }
    }

    $targetHooksDir = Join-Path $gitDir "hooks"
    if (-not (Test-Path -LiteralPath $targetHooksDir -PathType Container)) {
        New-Item -ItemType Directory -Path $targetHooksDir -Force | Out-Null
    }

    $destHookPath = Join-Path $targetHooksDir "pre-push"

    if (Test-Path -LiteralPath $destHookPath -PathType Leaf) {
        $existingBytes = [System.IO.File]::ReadAllBytes($destHookPath)
        $existingHash = Get-BytesSha256 -Bytes $existingBytes
        if ($existingHash -eq $sourceHash) {
            Write-Host "[OK]   Already up-to-date: $resolved" -ForegroundColor Green
            return "UP-TO-DATE"
        }

        $existingText = [System.Text.Encoding]::UTF8.GetString($existingBytes)
        if ($existingText -notmatch 'Managed by: tvpavankumar/github-pipeline-configs') {
            $timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
            $backupPath = "$destHookPath.bak.$timestamp"
            Copy-Item -LiteralPath $destHookPath -Destination $backupPath -Force
            Write-Host "[INFO] Backed up existing custom hook to: $backupPath" -ForegroundColor Gray
        }
    }

    [System.IO.File]::WriteAllBytes($destHookPath, $sourceBytes)

    # Set executable bit if chmod is available (macOS/Linux/Git Bash)
    $chmodCmd = Get-Command -Name "chmod" -ErrorAction SilentlyContinue
    if ($null -ne $chmodCmd) {
        & $chmodCmd.Source +x $destHookPath 2>$null
    }

    Write-Host "[PASS] Installed pre-push hook: $resolved" -ForegroundColor Green
    return "INSTALLED"
}

if (-not $Global -and -not $AllSiblingRepos -and [string]::IsNullOrWhiteSpace($RepoPath)) {
    Write-Host "Usage:" -ForegroundColor Cyan
    Write-Host "  .\install-git-hooks.ps1 -RepoPath <path-to-repo>"
    Write-Host "  .\install-git-hooks.ps1 -AllSiblingRepos"
    Write-Host "  .\install-git-hooks.ps1 -Global"
    exit 0
}

# Ensure the source hook itself has clean LF endings (important for -Global core.hooksPath)
[System.IO.File]::WriteAllBytes($sourceHookPath, $sourceBytes)

if ($Global) {
    $gitCmd = Get-Command -Name "git" -ErrorAction SilentlyContinue
    if ($null -eq $gitCmd) {
        Write-Host "[FAIL] 'git' is not installed or not on PATH." -ForegroundColor Red
        exit 1
    }

    $normalizedHooksPath = $hooksDir -replace '\\', '/'
    & $gitCmd.Source config --global core.hooksPath $normalizedHooksPath
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[FAIL] Failed to set global core.hooksPath." -ForegroundColor Red
        exit 1
    }

    Write-Host "[PASS] Configured global Git hooksPath: $normalizedHooksPath" -ForegroundColor Green
    Write-Host "[INFO] All Git repositories on this machine will now run '$normalizedHooksPath/pre-push'." -ForegroundColor Cyan
    Write-Host "[INFO] To unset later: git config --global --unset core.hooksPath" -ForegroundColor Gray
}

if (-not [string]::IsNullOrWhiteSpace($RepoPath)) {
    if (-not (Test-Path -LiteralPath $RepoPath)) {
        Write-Host "[FAIL] Target RepoPath does not exist: $RepoPath" -ForegroundColor Red
        exit 1
    }
    $null = Install-HookIntoRepo -TargetRepo $RepoPath
}

if ($AllSiblingRepos) {
    $defaultSiblingRoot = "C:\Projects\github\tvpavankumar"
    if (-not [string]::IsNullOrWhiteSpace($SiblingRoot)) {
        $scanRoot = $SiblingRoot
    }
    elseif (Test-Path -LiteralPath $defaultSiblingRoot -PathType Container) {
        $scanRoot = $defaultSiblingRoot
    }
    else {
        $scanRoot = Split-Path -Path $repoConfigRoot -Parent
    }

    if (-not (Test-Path -LiteralPath $scanRoot -PathType Container)) {
        Write-Host "[FAIL] Sibling root directory not found: $scanRoot" -ForegroundColor Red
        exit 1
    }

    Write-Host "=== Installing pre-push hook across repositories under: $scanRoot ===" -ForegroundColor Cyan
    $installed = 0
    $upToDate = 0
    $skipped = 0

    $childDirs = Get-ChildItem -LiteralPath $scanRoot -Directory -ErrorAction SilentlyContinue
    foreach ($dir in $childDirs) {
        if (-not (Test-Path -LiteralPath (Join-Path $dir.FullName ".git"))) {
            $skipped++
            continue
        }
        $outcome = Install-HookIntoRepo -TargetRepo $dir.FullName
        switch ($outcome) {
            "INSTALLED"  { $installed++ }
            "UP-TO-DATE" { $upToDate++ }
            default      { $skipped++ }
        }
    }

    Write-Host ""
    Write-Host "Summary: Installed=$installed, Up-to-date=$upToDate, Skipped=$skipped" -ForegroundColor Cyan
}

exit 0
