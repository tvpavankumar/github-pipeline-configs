<#
.SYNOPSIS
    Step 3: Static Application Security Testing (SAST) & Compliance Code Scanner.

.DESCRIPTION
    Runs Semgrep if installed on PATH, and always executes a fast built-in PowerShell
    SAST pattern scanner across Kotlin, Java, Swift, JavaScript, TypeScript, and Python
    source files (excluding tests, build outputs, and dependencies).

    Built-in SAST checks:
      - DOM XSS via .innerHTML with template literal interpolation or concatenation
      - Python RCE via sympify(), raw eval(), or subprocess(..., shell=True)
      - Unbound Swift NWListener(using: .tcp, on:) without loopback restriction
      - Node.js child_process.exec() with variable interpolation/concatenation
      - Optional/auto-detected TwinCast store & privacy compliance strings
        (com.google.android.gms, paypal, buymeacoffee, razorpay, stun:, turn:)

.PARAMETER RepoPath
    Path to the repository to scan. Defaults to current directory ('.').

.PARAMETER CheckTwinCastCompliance
    Force-enable TwinCast store & privacy compliance string checks.
    Automatically enabled if the repository is detected as a TwinCast project.

.EXAMPLE
    .\3-sast-code-scan.ps1 -RepoPath C:\Projects\my-app -CheckTwinCastCompliance
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$RepoPath = ".",

    [Parameter(Mandatory = $false)]
    [switch]$CheckTwinCastCompliance
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $RepoPath)) {
    Write-Host "[FAIL] Repository path does not exist: $RepoPath" -ForegroundColor Red
    exit 1
}
$targetRoot = (Resolve-Path -LiteralPath $RepoPath).Path

Write-Host "=== [3/5] SAST & Code Compliance Scan ===" -ForegroundColor Cyan
Write-Host "Target: $targetRoot"

$excludedDirs = @(
    ".git", ".gradle", "build", "node_modules", ".idea", "dist", "out",
    ".next", ".venv", "venv", "__pycache__", "target", ".build", "Pods",
    "DerivedData", "test", "tests", "androidTest", "testFixtures", "__tests__", "spec"
)

function Test-IsExcludedSource {
    param([string]$RelativePath)
    $normalized = $RelativePath -replace '\\', '/'
    $segments = $normalized -split '/'
    foreach ($seg in $segments) {
        if ($excludedDirs -contains $seg) { return $true }
    }
    $fileName = [System.IO.Path]::GetFileName($normalized)
    if (
        $fileName -match '(?i)(\.test\.|\.spec\.|Test\.kt$|Test\.java$|Tests\.swift$|^test_.*\.py$|_test\.py$)'
    ) {
        return $true
    }
    return $false
}

function Test-IsTwinCastRepo {
    param([string]$Root)
    $leaf = Split-Path -Path $Root -Leaf
    if ($leaf -match '(?i)(twincast|mirror_sender|mirror_receiver)') {
        return $true
    }
    $gitConfig = Join-Path $Root ".git\config"
    if (Test-Path -LiteralPath $gitConfig) {
        $cfg = Get-Content -LiteralPath $gitConfig -Raw -ErrorAction SilentlyContinue
        if ($cfg -match '(?i)(twincast|mirror_sender|mirror_receiver)') {
            return $true
        }
    }
    return $false
}

$complianceEnabled = $CheckTwinCastCompliance.IsPresent -or (Test-IsTwinCastRepo -Root $targetRoot)
if ($complianceEnabled) {
    Write-Host "[INFO] TwinCast compliance gate ENABLED (checking GMS, payment links, and STUN/TURN)." -ForegroundColor Cyan
}

$hasFailure = $false

# 1. Run Semgrep if installed
$semgrepCmd = Get-Command -Name "semgrep" -ErrorAction SilentlyContinue
if ($null -ne $semgrepCmd) {
    Write-Host "[INFO] Semgrep detected ($($semgrepCmd.Source)). Running: semgrep scan --config auto --error" -ForegroundColor Gray
    & $semgrepCmd.Source scan --config auto --error $targetRoot
    $sgExit = $LASTEXITCODE
    if ($sgExit -ne 0) {
        Write-Host "[FAIL] Semgrep detected SAST issues (exit code $sgExit)." -ForegroundColor Red
        $hasFailure = $true
    }
    else {
        Write-Host "[PASS] Semgrep scan passed with 0 blocking findings." -ForegroundColor Green
    }
}
else {
    Write-Host "[WARN] 'semgrep' is not installed on PATH (optional install: pip install semgrep)." -ForegroundColor Yellow
    Write-Host "[INFO] Running built-in PowerShell SAST pattern scanner..." -ForegroundColor Cyan
}

# 2. Built-in PowerShell SAST pattern scanner (always runs)
$sourceExtensions = @(".kt", ".java", ".swift", ".js", ".mjs", ".ts", ".tsx", ".py")
$findings = New-Object System.Collections.Generic.List[object]

$sourceFiles = @(Get-ChildItem -LiteralPath $targetRoot -Recurse -File -ErrorAction SilentlyContinue | Where-Object {
    $ext = $_.Extension.ToLowerInvariant()
    if ($sourceExtensions -notcontains $ext) { return $false }
    $rel = $_.FullName.Substring($targetRoot.Length).TrimStart('\', '/')
    return (-not (Test-IsExcludedSource -RelativePath $rel))
})

foreach ($file in $sourceFiles) {
    $relPath = ($file.FullName.Substring($targetRoot.Length).TrimStart('\', '/')) -replace '\\', '/'
    $ext = $file.Extension.ToLowerInvariant()
    $lines = $null
    try {
        $lines = [System.IO.File]::ReadAllLines($file.FullName)
    }
    catch {
        continue
    }

    $fullText = $lines -join "`n"
    $hasLoopbackGuard = ($fullText -match '(?i)(127\.0\.0\.1|loopback|::1|requiredInterfaceType\s*=\s*\.loopback|requiredLocalEndpoint)')

    for ($i = 0; $i -lt $lines.Length; $i++) {
        $line = $lines[$i]
        $trimmed = $line.Trim()
        if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }
        if ($trimmed.StartsWith("//") -or $trimmed.StartsWith("#") -or $trimmed.StartsWith("*")) { continue }
        if ($line -match '(?i)(sast:ignore|nosemgrep)') { continue }

        # JS/TS checks
        if ($ext -in @(".js", ".mjs", ".ts", ".tsx")) {
            # DOM XSS: .innerHTML = with template literal ${ or string concatenation +
            if (
                ($line -match '\.innerHTML\s*=\s*`[^`]*\$\{') -or
                ($line -match '\.innerHTML\s*=\s*[^;]*\+')
            ) {
                $findings.Add([PSCustomObject]@{
                    Rule   = "DOM-XSS"
                    File   = $relPath
                    Line   = ($i + 1)
                    Detail = "Unsafe .innerHTML assignment with dynamic interpolation/concatenation"
                })
            }

            # Node.js child_process.exec( with variable interpolation or concatenation
            if (
                ($line -match '\b(?:child_process\.)?exec\s*\(\s*`[^`]*\$\{') -or
                ($line -match '\bchild_process\.exec\s*\([^)]*\+')
            ) {
                $findings.Add([PSCustomObject]@{
                    Rule   = "Command-Injection"
                    File   = $relPath
                    Line   = ($i + 1)
                    Detail = "child_process.exec() invoked with dynamic interpolation/concatenation (use execFile with arg array)"
                })
            }
        }

        # Python checks
        if ($ext -eq ".py") {
            # sympify(
            if ($line -match '\bsympify\s*\(') {
                $findings.Add([PSCustomObject]@{
                    Rule   = "Python-RCE"
                    File   = $relPath
                    Line   = ($i + 1)
                    Detail = "Unsafe sympy.sympify() call (can execute arbitrary code via eval)"
                })
            }

            # Raw eval( (exclude literal_eval and method calls like model.eval())
            if ($line -match '(?<![A-Za-z0-9_.])eval\s*\(') {
                $findings.Add([PSCustomObject]@{
                    Rule   = "Python-RCE"
                    File   = $relPath
                    Line   = ($i + 1)
                    Detail = "Raw Python eval() detected (use ast.literal_eval or safe parser)"
                })
            }

            # subprocess.*(..., shell=True)
            if ($line -match '\bsubprocess\.\w+\s*\([^)]*shell\s*=\s*True' -or $line -match '\bPopen\s*\([^)]*shell\s*=\s*True') {
                $findings.Add([PSCustomObject]@{
                    Rule   = "Python-Command-Injection"
                    File   = $relPath
                    Line   = ($i + 1)
                    Detail = "subprocess call with shell=True detected"
                })
            }
        }

        # Swift checks
        if ($ext -eq ".swift") {
            if ($line -match 'NWListener\s*\(\s*using\s*:\s*\.tcp\s*,\s*on\s*:' -and (-not $hasLoopbackGuard)) {
                $findings.Add([PSCustomObject]@{
                    Rule   = "Unbound-Network-Listener"
                    File   = $relPath
                    Line   = ($i + 1)
                    Detail = "NWListener(using: .tcp, on:) without explicit loopback restriction"
                })
            }
        }
    }
}

# 3. Compliance string checks (TwinCast / FireOS / Local-only privacy gate)
if ($complianceEnabled) {
    $complianceExtensions = @(".kt", ".java", ".swift", ".js", ".mjs", ".ts", ".tsx", ".py", ".xml", ".plist", ".gradle", ".kts", ".toml", ".json")
    $compliancePatterns = @(
        @{ Name = "Forbidden-GMS";           Pattern = 'com\.google\.android\.gms' },
        @{ Name = "Forbidden-Payment-Link";  Pattern = '(?i)\b(paypal|buymeacoffee|razorpay)\b' },
        @{ Name = "Forbidden-Cloud-WebRTC";  Pattern = '(?i)\b(stun|turn):' }
    )

    $complianceFiles = @(Get-ChildItem -LiteralPath $targetRoot -Recurse -File -ErrorAction SilentlyContinue | Where-Object {
        $ext = $_.Extension.ToLowerInvariant()
        if ($complianceExtensions -notcontains $ext) { return $false }
        $rel = $_.FullName.Substring($targetRoot.Length).TrimStart('\', '/')
        return (-not (Test-IsExcludedSource -RelativePath $rel))
    })

    foreach ($cf in $complianceFiles) {
        $relPath = ($cf.FullName.Substring($targetRoot.Length).TrimStart('\', '/')) -replace '\\', '/'
        $lines = $null
        try { $lines = [System.IO.File]::ReadAllLines($cf.FullName) } catch { continue }

        for ($i = 0; $i -lt $lines.Length; $i++) {
            $line = $lines[$i]
            if ($line -match '(?i)(sast:ignore|compliance:ignore)') { continue }
            foreach ($cp in $compliancePatterns) {
                if ($line -match $cp.Pattern) {
                    $findings.Add([PSCustomObject]@{
                        Rule   = $cp.Name
                        File   = $relPath
                        Line   = ($i + 1)
                        Detail = "Forbidden compliance pattern matched: $($Matches[0])"
                    })
                }
            }
        }
    }
}

Write-Host "[INFO] Built-in SAST scanned $($sourceFiles.Count) source file(s)." -ForegroundColor Gray

if ($findings.Count -gt 0) {
    $hasFailure = $true
    Write-Host ""
    Write-Host "[FAIL] Built-in SAST found $($findings.Count) blocking issue(s):" -ForegroundColor Red
    foreach ($f in $findings) {
        Write-Host "  - [$($f.Rule)] $($f.File):$($f.Line) -- $($f.Detail)" -ForegroundColor Red
    }
}
else {
    Write-Host "[PASS] Built-in SAST pattern scan passed with 0 findings." -ForegroundColor Green
}

if ($hasFailure) {
    exit 1
}
exit 0
