<#
.SYNOPSIS
    Step 4: Platform, Manifest, CI Workflow, and Repository Configuration Audit.

.DESCRIPTION
    Automatically detects and audits platform and repository security configurations:
      - AndroidManifest.xml: fails on android:debuggable="true" or android:allowBackup="true"
      - iOS Info.plist: fails on NSAllowsArbitraryLoads set to <true/>
      - Web public/index.html or index.html: warns (or fails with -FailOnWarn) if missing
        Content-Security-Policy meta tag
      - .gitignore: fails if repo has .git or build files and is missing .env
        (and *.jks / *.keystore for Android repositories)
      - .github/workflows/*.yml: warns (or fails with -FailOnWarn) on top-level
        'contents: write' permissions outside a specific release job
      - Android app/build.gradle.kts (or app/build.gradle): fails if release buildType
        falls back to signingConfigs.getByName("debug")

.PARAMETER RepoPath
    Path to the repository to audit. Defaults to current directory ('.').

.PARAMETER FailOnWarn
    Treat warnings (such as missing CSP meta tag or top-level contents: write) as failures.

.EXAMPLE
    .\4-platform-config-audit.ps1 -RepoPath C:\Projects\my-app
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$RepoPath = ".",

    [Parameter(Mandatory = $false)]
    [switch]$FailOnWarn
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $RepoPath)) {
    Write-Host "[FAIL] Repository path does not exist: $RepoPath" -ForegroundColor Red
    exit 1
}
$targetRoot = (Resolve-Path -LiteralPath $RepoPath).Path

Write-Host "=== [4/5] Platform & Repository Config Audit ===" -ForegroundColor Cyan
Write-Host "Target: $targetRoot"

$excludedDirs = @(".git", ".gradle", "build", "node_modules", ".idea", "dist", "out", ".next", ".venv", "venv", "Pods", "DerivedData")

function Test-IsExcludedPath {
    param([string]$RelativePath)
    foreach ($seg in ($RelativePath -split '[\\/]')) {
        if ($excludedDirs -contains $seg) { return $true }
    }
    return $false
}

$failures = New-Object System.Collections.Generic.List[string]
$warnings = New-Object System.Collections.Generic.List[string]

$allFiles = @(Get-ChildItem -LiteralPath $targetRoot -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object {
    $rel = $_.FullName.Substring($targetRoot.Length).TrimStart('\', '/')
    -not (Test-IsExcludedPath -RelativePath $rel)
})

# 1. AndroidManifest.xml checks
$manifests = @($allFiles | Where-Object { $_.Name -eq "AndroidManifest.xml" })
$isAndroidRepo = ($manifests.Count -gt 0) -or (Test-Path -LiteralPath (Join-Path $targetRoot "app\build.gradle.kts")) -or (Test-Path -LiteralPath (Join-Path $targetRoot "app\build.gradle"))

foreach ($mf in $manifests) {
    $rel = ($mf.FullName.Substring($targetRoot.Length).TrimStart('\', '/')) -replace '\\', '/'
    if ($rel -match '(?i)/(androidTest|test)/') { continue }

    $content = Get-Content -LiteralPath $mf.FullName -Raw -ErrorAction SilentlyContinue
    if ($content -match 'android:debuggable\s*=\s*"true"') {
        $failures.Add("[AndroidManifest] $rel sets android:debuggable=`"true`" (must never be hardcoded in manifest).")
    }
    if ($content -match 'android:allowBackup\s*=\s*"true"') {
        $failures.Add("[AndroidManifest] $rel sets android:allowBackup=`"true`" (set to `"false`" to prevent ADB backup data extraction).")
    }
}

# 2. iOS Info.plist checks
$plists = @($allFiles | Where-Object { $_.Name -eq "Info.plist" })
foreach ($pl in $plists) {
    $rel = ($pl.FullName.Substring($targetRoot.Length).TrimStart('\', '/')) -replace '\\', '/'
    $content = Get-Content -LiteralPath $pl.FullName -Raw -ErrorAction SilentlyContinue
    if ($content -match '<key>\s*NSAllowsArbitraryLoads\s*</key>\s*<true\s*/>') {
        $failures.Add("[iOS Info.plist] $rel enables NSAllowsArbitraryLoads=<true/> (disables App Transport Security).")
    }
}

# 3. Web public/index.html or index.html CSP check
$indexHtmlCandidates = @(
    (Join-Path $targetRoot "public\index.html"),
    (Join-Path $targetRoot "index.html")
)
foreach ($htmlPath in $indexHtmlCandidates) {
    if (Test-Path -LiteralPath $htmlPath -PathType Leaf) {
        $rel = ($htmlPath.Substring($targetRoot.Length).TrimStart('\', '/')) -replace '\\', '/'
        $content = Get-Content -LiteralPath $htmlPath -Raw -ErrorAction SilentlyContinue
        if ($content -notmatch '(?i)http-equiv\s*=\s*["'']Content-Security-Policy["'']') {
            $warnings.Add("[Web CSP] $rel is missing a Content-Security-Policy <meta> tag.")
        }
    }
}

# 4. .gitignore hygiene check
$hasGitOrBuild = (
    (Test-Path -LiteralPath (Join-Path $targetRoot ".git")) -or
    (Test-Path -LiteralPath (Join-Path $targetRoot "package.json")) -or
    (Test-Path -LiteralPath (Join-Path $targetRoot "build.gradle.kts")) -or
    (Test-Path -LiteralPath (Join-Path $targetRoot "build.gradle")) -or
    (Test-Path -LiteralPath (Join-Path $targetRoot "Package.swift")) -or
    (Test-Path -LiteralPath (Join-Path $targetRoot "pyproject.toml")) -or
    (Test-Path -LiteralPath (Join-Path $targetRoot "requirements.txt"))
)

if ($hasGitOrBuild) {
    $gitignorePath = Join-Path $targetRoot ".gitignore"
    if (-not (Test-Path -LiteralPath $gitignorePath -PathType Leaf)) {
        $failures.Add("[.gitignore] Repository is missing a .gitignore file.")
    }
    else {
        $giLines = Get-Content -LiteralPath $gitignorePath -ErrorAction SilentlyContinue
        $giText = ($giLines | Where-Object { -not $_.Trim().StartsWith("#") }) -join "`n"

        if ($giText -notmatch '(?m)^\s*\.env(\*|\.\*)?\s*$') {
            $failures.Add("[.gitignore] Missing '.env' entry in .gitignore.")
        }

        if ($isAndroidRepo) {
            $hasJks = $giText -match '(?m)^\s*\*\.jks\s*$'
            $hasKeystore = $giText -match '(?m)^\s*\*\.keystore\s*$'
            if (-not $hasJks -or -not $hasKeystore) {
                $failures.Add("[.gitignore] Android repository .gitignore must ignore both '*.jks' and '*.keystore'.")
            }
        }
    }
}

# 5. .github/workflows/*.yml least-privilege permissions check
$workflowDir = Join-Path $targetRoot ".github\workflows"
if (Test-Path -LiteralPath $workflowDir -PathType Container) {
    $workflows = @(Get-ChildItem -LiteralPath $workflowDir -File -ErrorAction SilentlyContinue | Where-Object {
        $_.Extension -in @(".yml", ".yaml")
    })

    foreach ($wf in $workflows) {
        $rel = ($wf.FullName.Substring($targetRoot.Length).TrimStart('\', '/')) -replace '\\', '/'
        $wfLines = [System.IO.File]::ReadAllLines($wf.FullName)
        $inTopLevelPermissions = $false
        $reachedJobs = $false

        for ($i = 0; $i -lt $wfLines.Length; $i++) {
            $line = $wfLines[$i]
            if ($line -match '^\s*#' -or [string]::IsNullOrWhiteSpace($line)) { continue }

            if ($line -match '^jobs\s*:') {
                $reachedJobs = $true
                break
            }

            if ($line -match '^permissions\s*:\s*write-all\s*$') {
                $warnings.Add("[GitHub Actions] ${rel}:$($i + 1) uses top-level 'permissions: write-all'. Scope write permissions strictly to a release job.")
                continue
            }

            if ($line -match '^permissions\s*:') {
                $inTopLevelPermissions = $true
                continue
            }

            if ($inTopLevelPermissions) {
                if ($line -match '^\S') {
                    $inTopLevelPermissions = $false
                }
                elseif ($line -match '^\s+contents\s*:\s*write\b') {
                    $warnings.Add("[GitHub Actions] ${rel}:$($i + 1) grants top-level 'contents: write'. Restrict to 'contents: read' at workflow level and scope write to a specific release job.")
                }
            }
        }
        $null = $reachedJobs
    }
}

# 6. Android app/build.gradle.kts (and app/build.gradle) release debug-signing fallback check
$appGradleFiles = @(
    (Join-Path $targetRoot "app\build.gradle.kts"),
    (Join-Path $targetRoot "app\build.gradle")
)
foreach ($ag in $appGradleFiles) {
    if (-not (Test-Path -LiteralPath $ag -PathType Leaf)) { continue }
    $rel = ($ag.Substring($targetRoot.Length).TrimStart('\', '/')) -replace '\\', '/'
    $content = Get-Content -LiteralPath $ag -Raw -ErrorAction SilentlyContinue

    # Inspect the release { ... } block inside buildTypes for signingConfigs.getByName("debug") or signingConfigs.debug
    $releaseMatch = [System.Text.RegularExpressions.Regex]::Match(
        $content,
        '(?s)(?:getByName\s*\(\s*"release"\s*\)|create\s*\(\s*"release"\s*\)|\brelease\s*)\s*\{(?<body>(?:[^{}]|\{(?<o>)|\}(?<-o>))*(?(o)(?!)))\}'
    )

    if ($releaseMatch.Success) {
        $releaseBody = $releaseMatch.Groups["body"].Value
        if (
            ($releaseBody -match 'signingConfigs\.getByName\s*\(\s*["'']debug["'']\s*\)') -or
            ($releaseBody -match 'signingConfig\s*=?\s*signingConfigs\.debug\b')
        ) {
            $failures.Add("[Android Signing] $rel release buildType falls back to debug signing config (signingConfigs.getByName(`"debug`")).")
        }
    }
}

if ($warnings.Count -gt 0) {
    Write-Host ""
    foreach ($w in $warnings) {
        Write-Host "[WARN] $w" -ForegroundColor Yellow
    }
}

if ($failures.Count -gt 0) {
    Write-Host ""
    Write-Host "[FAIL] Platform config audit found $($failures.Count) blocking failure(s):" -ForegroundColor Red
    foreach ($f in $failures) {
        Write-Host "  - $f" -ForegroundColor Red
    }
    exit 1
}

if ($FailOnWarn -and $warnings.Count -gt 0) {
    Write-Host "[FAIL] Failing due to -FailOnWarn with $($warnings.Count) warning(s)." -ForegroundColor Red
    exit 1
}

Write-Host "[PASS] Platform & repository config audit passed." -ForegroundColor Green
exit 0
