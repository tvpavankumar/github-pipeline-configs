<#
.SYNOPSIS
    Step 1: Secret, Credential, and Sensitive File Scanner.

.DESCRIPTION
    Scans a repository for leaked secrets, API keys, private keys, hardcoded passwords,
    and committed sensitive files (keystores, .env files, etc.).

    Uses Gitleaks if installed on PATH; otherwise prints an installation hint and runs
    a thorough built-in PowerShell secret/PII scanner across tracked and source files.

.PARAMETER RepoPath
    Path to the repository to scan. Defaults to current directory ('.').

.EXAMPLE
    .\1-secret-scan.ps1 -RepoPath C:\Projects\my-app
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$RepoPath = "."
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Resolve-TargetPath {
    param([string]$PathValue)
    if (-not (Test-Path -LiteralPath $PathValue)) {
        Write-Host "[FAIL] Repository path does not exist: $PathValue" -ForegroundColor Red
        exit 1
    }
    return (Resolve-Path -LiteralPath $PathValue).Path
}

function Format-RedactedValue {
    param([string]$Value)
    if ([string]::IsNullOrEmpty($Value)) { return "***" }
    if ($Value.Length -le 8) { return "***REDACTED***" }
    return ($Value.Substring(0, 4) + "..." + $Value.Substring($Value.Length - 2))
}

$targetRoot = Resolve-TargetPath -PathValue $RepoPath
Write-Host "=== [1/5] Secret & Sensitive File Scan ===" -ForegroundColor Cyan
Write-Host "Target: $targetRoot"

$gitleaksCmd = Get-Command -Name "gitleaks" -ErrorAction SilentlyContinue
if ($null -ne $gitleaksCmd) {
    $hasGitDir = Test-Path -LiteralPath (Join-Path $targetRoot ".git")
    $gitleaksArgs = @("detect", "--source", $targetRoot, "--redact")
    if (-not $hasGitDir) {
        $gitleaksArgs += "--no-git"
    }

    Write-Host "[INFO] Gitleaks detected ($($gitleaksCmd.Source)). Running: gitleaks $($gitleaksArgs -join ' ')" -ForegroundColor Gray
    & $gitleaksCmd.Source @gitleaksArgs
    $glExit = $LASTEXITCODE

    if ($glExit -ne 0) {
        Write-Host "[FAIL] Gitleaks detected potential secrets (exit code $glExit)." -ForegroundColor Red
        exit 1
    }

    Write-Host "[PASS] Gitleaks scan passed with 0 findings." -ForegroundColor Green
    exit 0
}

Write-Host "[WARN] 'gitleaks' is not installed on PATH." -ForegroundColor Yellow
Write-Host "       Install recommended tool: winget install Gitleaks.Gitleaks" -ForegroundColor Yellow
Write-Host "[INFO] Running built-in PowerShell secret & sensitive-file scanner..." -ForegroundColor Cyan

$excludedDirs = @(
    ".git", ".gradle", "build", "node_modules", ".idea", "dist", "out",
    ".next", ".venv", "venv", "__pycache__", "target", ".build", "Pods",
    "DerivedData", "bin", "obj", ".terraform"
)

$binaryExtensions = @(
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".svg",
    ".pdf", ".zip", ".gz", ".tar", ".7z", ".rar",
    ".jar", ".aar", ".apk", ".aab", ".ipa", ".war",
    ".exe", ".dll", ".so", ".dylib", ".class", ".dex", ".o", ".a", ".lib",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp4", ".mov", ".avi", ".mkv", ".mp3", ".wav", ".ogg", ".flac",
    ".sqlite", ".db", ".bin", ".dat", ".pyc", ".pyo"
)

$sensitiveFilePatterns = @(
    '(?i)\.jks$',
    '(?i)\.keystore$',
    '(?i)\.p12$',
    '(?i)(^|[\\/])\.env$',
    '(?i)(^|[\\/])\.env\.local$',
    '(?i)(^|[\\/])\.env\.production$',
    '(?i)(^|[\\/])keystore\.properties$'
)

# Construct sensitive-key regexes cleanly
$privKeyHeader = "-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"
$secretRules = @(
    @{
        Name    = "Google API Key"
        Pattern = 'AIza[0-9A-Za-z\-_]{35}'
    },
    @{
        Name    = "GitHub Token"
        Pattern = '\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,255}\b'
    },
    @{
        Name    = "OpenAI / Stripe Secret Key"
        Pattern = '\bsk-(?:proj-|live-|test-)?[A-Za-z0-9]{20,}\b'
    },
    @{
        Name    = "Private Key Material"
        Pattern = $privKeyHeader
    },
    @{
        Name    = "AWS Access Key ID"
        Pattern = '\b(?:AKIA|ASIA)[0-9A-Z]{16}\b'
    },
    @{
        Name    = "Hardcoded Password or Secret Assignment"
        Pattern = '(?i)\b(?:password|passwd|secret|api_secret|client_secret|db_password)\s*[:=]\s*["'']([^"''\r\n]{6,})["'']'
        CheckPlaceholder = $true
    }
)

$placeholderRegex = '(?i)^(your[_-]|changeme|placeholder|example|dummy|sample|test|fake|mock|redacted|none|null|empty|todo|fixme|\*+|x+|\$\{.*\}|\$[A-Z0-9_]+|<[^>]+>|%[^%]+%)'

function Test-IsExcludedPath {
    param([string]$RelativePath)
    $segments = $RelativePath -split '[\\/]'
    foreach ($seg in $segments) {
        if ($excludedDirs -contains $seg) {
            return $true
        }
    }
    return $false
}

function Get-CandidateFiles {
    param([string]$Root)
    $hasGit = (Test-Path -LiteralPath (Join-Path $Root ".git")) -and ($null -ne (Get-Command "git" -ErrorAction SilentlyContinue))
    $fileList = New-Object System.Collections.Generic.List[string]

    if ($hasGit) {
        # Scan tracked files plus untracked non-ignored files
        Push-Location -LiteralPath $Root
        try {
            $gitFiles = & git ls-files --cached --others --exclude-standard 2>$null
            if ($LASTEXITCODE -eq 0 -and $null -ne $gitFiles) {
                foreach ($rel in $gitFiles) {
                    if ([string]::IsNullOrWhiteSpace($rel)) { continue }
                    if (Test-IsExcludedPath -RelativePath $rel) { continue }
                    $full = Join-Path $Root $rel
                    if (Test-Path -LiteralPath $full -PathType Leaf) {
                        $fileList.Add($full)
                    }
                }
                return $fileList
            }
        }
        finally {
            Pop-Location
        }
    }

    # Fallback filesystem traversal
    $allFiles = Get-ChildItem -LiteralPath $Root -Recurse -File -Force -ErrorAction SilentlyContinue
    foreach ($f in $allFiles) {
        $rel = $f.FullName.Substring($Root.Length).TrimStart('\', '/')
        if (Test-IsExcludedPath -RelativePath $rel) { continue }
        $fileList.Add($f.FullName)
    }
    return $fileList
}

$findings = New-Object System.Collections.Generic.List[object]
$files = @(Get-CandidateFiles -Root $targetRoot)
$scannedCount = 0

foreach ($filePath in $files) {
    $relPath = $filePath.Substring($targetRoot.Length).TrimStart('\', '/')
    $normalizedRel = $relPath -replace '\\', '/'

    # 1. Check committed/unignored sensitive filenames
    foreach ($sfPattern in $sensitiveFilePatterns) {
        if ($normalizedRel -match $sfPattern) {
            $findings.Add([PSCustomObject]@{
                Rule   = "Sensitive File Committed/Untracked"
                File   = $normalizedRel
                Line   = 0
                Detail = "Sensitive file present in repository (must be gitignored and never committed)"
            })
            break
        }
    }

    # 2. Skip binary files and large files (> 2 MB) for content regex scanning
    $ext = [System.IO.Path]::GetExtension($filePath).ToLowerInvariant()
    if ($binaryExtensions -contains $ext) { continue }

    $fileInfo = Get-Item -LiteralPath $filePath -ErrorAction SilentlyContinue
    if ($null -eq $fileInfo -or $fileInfo.Length -eq 0 -or $fileInfo.Length -gt 2MB) { continue }

    $scannedCount++
    $lines = $null
    try {
        $lines = [System.IO.File]::ReadAllLines($filePath)
    }
    catch {
        continue
    }

    for ($i = 0; $i -lt $lines.Length; $i++) {
        $lineText = $lines[$i]
        if ([string]::IsNullOrWhiteSpace($lineText)) { continue }
        if ($lineText -match '(?i)(gitleaks:allow|secret-scan:ignore)') { continue }

        foreach ($rule in $secretRules) {
            $regexMatches = [System.Text.RegularExpressions.Regex]::Matches($lineText, $rule.Pattern)
            foreach ($m in $regexMatches) {
                $matchedVal = $m.Value
                if ($rule.ContainsKey("CheckPlaceholder") -and $rule.CheckPlaceholder -and $m.Groups.Count -gt 1) {
                    $capturedSecret = $m.Groups[1].Value.Trim()
                    if ($capturedSecret -match $placeholderRegex) { continue }
                    if ($capturedSecret -match '^\s*$' -or $capturedSecret -match '^(true|false|enabled|disabled|required|optional)$') { continue }
                    $matchedVal = $capturedSecret
                }

                $findings.Add([PSCustomObject]@{
                    Rule   = $rule.Name
                    File   = $normalizedRel
                    Line   = ($i + 1)
                    Detail = "Matched: $(Format-RedactedValue -Value $matchedVal)"
                })
            }
        }
    }
}

Write-Host "[INFO] Scanned $scannedCount text files ($($files.Count) total candidate files)." -ForegroundColor Gray

if ($findings.Count -gt 0) {
    Write-Host ""
    Write-Host "[FAIL] Secret scan found $($findings.Count) issue(s):" -ForegroundColor Red
    foreach ($f in $findings) {
        $loc = if ($f.Line -gt 0) { "$($f.File):$($f.Line)" } else { $f.File }
        Write-Host "  - [$($f.Rule)] $loc -- $($f.Detail)" -ForegroundColor Red
    }
    exit 1
}

Write-Host "[PASS] Built-in secret scan passed with 0 findings." -ForegroundColor Green
exit 0
