<#
.SYNOPSIS
    Master Local Security & Quality Verification Orchestrator.

.DESCRIPTION
    Executes the 5 centralized pre-push verification checks sequentially against a target
    repository, prints a formatted summary table (PASS / FAIL / SKIPPED) with durations
    and failure details, and returns exit code 0 on success or 1 if any check fails.

    Checks executed:
      1. 1-secret-scan.ps1            (Secrets, tokens, private keys, sensitive files)
      2. 2-dependency-cve-scan.ps1    (Dependency CVEs & Gradle dynamic '+' versions)
      3. 3-sast-code-scan.ps1         (SAST patterns & TwinCast compliance checks)
      4. 4-platform-config-audit.ps1  (Manifest, Info.plist, CSP, .gitignore, CI perms, signing)
      5. 5-unit-tests-check.ps1       (Auto-detected unit test suite)

.PARAMETER RepoPath
    Path to the repository to verify. Defaults to current working directory.

.PARAMETER SkipTests
    Skip Step 5 (unit tests) for quick security-only verification.

.PARAMETER FailOnWarn
    Fail the overall run if any check emits warnings (passed to Step 4 and checked across outputs).

.PARAMETER CheckTwinCastCompliance
    Force-enable TwinCast store & privacy compliance checks in Step 3.

.EXAMPLE
    .\verify-all.ps1 -RepoPath C:\Projects\github\tvpavankumar\my-app

.EXAMPLE
    .\verify-all.ps1 -SkipTests -FailOnWarn
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$RepoPath = (Get-Location).Path,

    [Parameter(Mandatory = $false)]
    [switch]$SkipTests,

    [Parameter(Mandatory = $false)]
    [switch]$FailOnWarn,

    [Parameter(Mandatory = $false)]
    [switch]$CheckTwinCastCompliance
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $RepoPath)) {
    Write-Host "[FAIL] Repository path does not exist: $RepoPath" -ForegroundColor Red
    exit 1
}

$resolvedRepoPath = (Resolve-Path -LiteralPath $RepoPath).Path
$scriptDir = $PSScriptRoot
$psExecutable = (Get-Process -Id $PID).Path

$overallTimer = [System.Diagnostics.Stopwatch]::StartNew()

Write-Host ""
Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "  Centralized Pre-Push Security & Quality Verification Orchestrator" -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "  Repository : $resolvedRepoPath"
Write-Host "  SkipTests  : $($SkipTests.IsPresent)"
Write-Host "  FailOnWarn : $($FailOnWarn.IsPresent)"
Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host ""

$checks = @(
    @{
        Step   = 1
        Name   = "Secret & Sensitive File Scan"
        Script = "1-secret-scan.ps1"
        Args   = @("-RepoPath", $resolvedRepoPath)
        Skip   = $false
    },
    @{
        Step   = 2
        Name   = "Dependency CVE & Supply-Chain"
        Script = "2-dependency-cve-scan.ps1"
        Args   = @("-RepoPath", $resolvedRepoPath)
        Skip   = $false
    },
    @{
        Step   = 3
        Name   = "SAST & Code Compliance Scan"
        Script = "3-sast-code-scan.ps1"
        Args   = $(if ($CheckTwinCastCompliance) { @("-RepoPath", $resolvedRepoPath, "-CheckTwinCastCompliance") } else { @("-RepoPath", $resolvedRepoPath) })
        Skip   = $false
    },
    @{
        Step   = 4
        Name   = "Platform & Repo Config Audit"
        Script = "4-platform-config-audit.ps1"
        Args   = $(if ($FailOnWarn) { @("-RepoPath", $resolvedRepoPath, "-FailOnWarn") } else { @("-RepoPath", $resolvedRepoPath) })
        Skip   = $false
    },
    @{
        Step   = 5
        Name   = "Unit Tests Check"
        Script = "5-unit-tests-check.ps1"
        Args   = @("-RepoPath", $resolvedRepoPath)
        Skip   = $SkipTests.IsPresent
    }
)

$results = New-Object System.Collections.Generic.List[object]
$anyFailed = $false

foreach ($check in $checks) {
    $scriptPath = Join-Path $scriptDir $check.Script

    if ($check.Skip) {
        $results.Add([PSCustomObject]@{
            Step     = $check.Step
            Name     = $check.Name
            Status   = "SKIPPED"
            ExitCode = 0
            Duration = "0.00s"
            Details  = @("Skipped via -SkipTests")
        })
        continue
    }

    if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
        $anyFailed = $true
        $results.Add([PSCustomObject]@{
            Step     = $check.Step
            Name     = $check.Name
            Status   = "FAIL"
            ExitCode = 1
            Duration = "0.00s"
            Details  = @("Script missing: $scriptPath")
        })
        continue
    }

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $invokeArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $scriptPath) + $check.Args

    $capturedLines = New-Object System.Collections.Generic.List[string]
    $exitCode = 0

    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $psExecutable @invokeArgs 2>&1 | ForEach-Object {
            $lineStr = $_.ToString()
            $capturedLines.Add($lineStr)
            Write-Host $lineStr
        }
        $exitCode = $LASTEXITCODE
    }
    catch {
        $exitCode = 1
        $errLine = "[FAIL] Unhandled error running $($check.Script): $($_.Exception.Message)"
        $capturedLines.Add($errLine)
        Write-Host $errLine -ForegroundColor Red
    }
    finally {
        $ErrorActionPreference = $prevEap
    }

    $sw.Stop()
    Write-Host ""

    $failLines = @($capturedLines | Where-Object { $_ -match '^\[FAIL\]|^\s*-\s+\[' -or $_ -match '^\s*-\s+.*--' })
    $warnLines = @($capturedLines | Where-Object { $_ -match '^\[WARN\]' })

    $status = "PASS"
    $detailList = New-Object System.Collections.Generic.List[string]

    if ($exitCode -ne 0) {
        $status = "FAIL"
        $anyFailed = $true
        if ($failLines.Count -gt 0) {
            foreach ($fl in $failLines) { $detailList.Add($fl.Trim()) }
        }
        else {
            $detailList.Add("Exited with code $exitCode")
        }
    }
    elseif ($FailOnWarn -and $warnLines.Count -gt 0) {
        $status = "FAIL"
        $exitCode = 1
        $anyFailed = $true
        foreach ($wl in $warnLines) { $detailList.Add("(-FailOnWarn) $($wl.Trim())") }
    }
    elseif ($warnLines.Count -gt 0) {
        $detailList.Add("$($warnLines.Count) warning(s) reported")
    }
    else {
        $detailList.Add("Clean")
    }

    $results.Add([PSCustomObject]@{
        Step     = $check.Step
        Name     = $check.Name
        Status   = $status
        ExitCode = $exitCode
        Duration = ("{0:N2}s" -f $sw.Elapsed.TotalSeconds)
        Details  = $detailList.ToArray()
    })
}

$overallTimer.Stop()

Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "  VERIFICATION SUMMARY (Total: $("{0:N2}s" -f $overallTimer.Elapsed.TotalSeconds))" -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host ("  {0,-4} {1,-34} {2,-9} {3,-10} {4}" -f "#", "Check", "Status", "Duration", "Summary")
Write-Host ("  {0,-4} {1,-34} {2,-9} {3,-10} {4}" -f "--", "----------------------------------", "-------", "--------", "-------")

foreach ($r in $results) {
    $color = switch ($r.Status) {
        "PASS"    { "Green" }
        "FAIL"    { "Red" }
        "SKIPPED" { "Yellow" }
        default   { "White" }
    }
    $shortSummary = if ($r.Details.Count -gt 0) { $r.Details[0] } else { "" }
    if ($shortSummary.Length -gt 65) {
        $shortSummary = $shortSummary.Substring(0, 62) + "..."
    }

    Write-Host ("  {0,-4} {1,-34} " -f $r.Step, $r.Name) -NoNewline
    Write-Host ("{0,-9}" -f $r.Status) -ForegroundColor $color -NoNewline
    Write-Host (" {0,-10} {1}" -f $r.Duration, $shortSummary)
}

Write-Host "======================================================================" -ForegroundColor Cyan

$failedResults = @($results | Where-Object { $_.Status -eq "FAIL" })
if ($failedResults.Count -gt 0) {
    Write-Host ""
    Write-Host "Failure Details:" -ForegroundColor Red
    foreach ($fr in $failedResults) {
        Write-Host "  [$($fr.Step)] $($fr.Name) (exit code $($fr.ExitCode)):" -ForegroundColor Red
        foreach ($d in $fr.Details) {
            Write-Host "      $d" -ForegroundColor Red
        }
    }
    Write-Host ""
    Write-Host "[OVERALL RESULT] FAILED ($($failedResults.Count) check(s) failed)." -ForegroundColor Red
    exit 1
}

Write-Host ""
Write-Host "[OVERALL RESULT] ALL CHECKS PASSED." -ForegroundColor Green
exit 0
