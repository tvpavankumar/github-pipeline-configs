<#
.SYNOPSIS
    Step 5: Automated Unit Test Runner.

.DESCRIPTION
    Auto-detects the project stack and executes its local unit test suite:
      - Node.js (package.json with a real 'test' script) -> npm test
      - Gradle / Android / Kotlin (gradlew.bat + core/)  -> .\gradlew.bat :core:test --no-daemon
        (automatically switches JAVA_HOME to C:\Program Files\Java\jdk-20 if JAVA_HOME is unset
         or points to Java 25 and jdk-20 is installed)
      - Python (pytest.ini, pyproject.toml, or tests/*.py) -> pytest
      - SwiftPM (Package.swift) -> informs that 'swift test' runs on macOS CI on Windows;
        executes 'swift test' on macOS/Linux if swift is installed.

.PARAMETER RepoPath
    Path to the repository to test. Defaults to current directory ('.').

.EXAMPLE
    .\5-unit-tests-check.ps1 -RepoPath C:\Projects\my-app
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$RepoPath = "."
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $RepoPath)) {
    Write-Host "[FAIL] Repository path does not exist: $RepoPath" -ForegroundColor Red
    exit 1
}
$targetRoot = (Resolve-Path -LiteralPath $RepoPath).Path

Write-Host "=== [5/5] Unit Tests Check ===" -ForegroundColor Cyan
Write-Host "Target: $targetRoot"

$runningOnWindows = ($env:OS -eq "Windows_NT") -or ($PSVersionTable.PSEdition -eq "Desktop")
$ranAnySuite = $false
$hasFailure = $false

# 1. Node.js (package.json with a non-placeholder test script)
$packageJsonPath = Join-Path $targetRoot "package.json"
if (Test-Path -LiteralPath $packageJsonPath -PathType Leaf) {
    try {
        $pkg = Get-Content -LiteralPath $packageJsonPath -Raw | ConvertFrom-Json
        $hasScripts = ($null -ne $pkg.PSObject.Properties["scripts"]) -and ($null -ne $pkg.scripts)
        $hasTestScript = $hasScripts -and ($null -ne $pkg.scripts.PSObject.Properties["test"]) -and (-not [string]::IsNullOrWhiteSpace($pkg.scripts.test))

        if ($hasTestScript -and ($pkg.scripts.test -notmatch 'no test specified')) {
            $npmCmd = Get-Command -Name "npm" -ErrorAction SilentlyContinue
            if ($null -eq $npmCmd) {
                Write-Host "[FAIL] package.json defines a test script, but 'npm' is not on PATH." -ForegroundColor Red
                $hasFailure = $true
            }
            else {
                $ranAnySuite = $true
                Write-Host "[INFO] Node.js project detected. Running 'npm test'..." -ForegroundColor Gray
                Push-Location -LiteralPath $targetRoot
                try {
                    & $npmCmd.Source test
                    if ($LASTEXITCODE -ne 0) {
                        Write-Host "[FAIL] 'npm test' failed with exit code $LASTEXITCODE." -ForegroundColor Red
                        $hasFailure = $true
                    }
                    else {
                        Write-Host "[PASS] Node.js unit tests passed." -ForegroundColor Green
                    }
                }
                finally {
                    Pop-Location
                }
            }
        }
    }
    catch {
        Write-Host "[WARN] Could not parse package.json: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

# 2. Gradle / Android / Kotlin (gradlew.bat + core/)
$gradlewBat = Join-Path $targetRoot "gradlew.bat"
$coreDir = Join-Path $targetRoot "core"
if ((Test-Path -LiteralPath $gradlewBat -PathType Leaf) -and (Test-Path -LiteralPath $coreDir -PathType Container)) {
    $ranAnySuite = $true
    $jdk20Path = "C:\Program Files\Java\jdk-20"
    $origJavaHome = $env:JAVA_HOME
    $origPath = $env:PATH

    try {
        $needsJdk20 = [string]::IsNullOrWhiteSpace($env:JAVA_HOME) -or ($env:JAVA_HOME -match 'jdk-?25\b')
        if (-not $needsJdk20) {
            $javaExe = Join-Path $env:JAVA_HOME "bin\java.exe"
            if (Test-Path -LiteralPath $javaExe) {
                $verOut = (& $javaExe -version 2>&1) -join " "
                if ($verOut -match 'version\s+"25(\.|")') {
                    $needsJdk20 = $true
                }
            }
        }

        if ($needsJdk20 -and (Test-Path -LiteralPath $jdk20Path -PathType Container)) {
            Write-Host "[INFO] Setting JAVA_HOME to '$jdk20Path' for Gradle compatibility." -ForegroundColor Gray
            $env:JAVA_HOME = $jdk20Path
            $env:PATH = "$(Join-Path $jdk20Path 'bin');$env:PATH"
        }

        Write-Host "[INFO] Gradle :core module detected. Running '.\gradlew.bat :core:test --no-daemon'..." -ForegroundColor Gray
        Push-Location -LiteralPath $targetRoot
        try {
            & $gradlewBat ":core:test" "--no-daemon"
            if ($LASTEXITCODE -ne 0) {
                Write-Host "[FAIL] Gradle ':core:test' failed with exit code $LASTEXITCODE." -ForegroundColor Red
                $hasFailure = $true
            }
            else {
                Write-Host "[PASS] Gradle ':core:test' unit tests passed." -ForegroundColor Green
            }
        }
        finally {
            Pop-Location
        }
    }
    finally {
        $env:JAVA_HOME = $origJavaHome
        $env:PATH = $origPath
    }
}

# 3. Python (pytest.ini, pyproject.toml, or tests/*.py)
$pytestIni = Join-Path $targetRoot "pytest.ini"
$pyprojectToml = Join-Path $targetRoot "pyproject.toml"
$testsDir = Join-Path $targetRoot "tests"
$hasPythonTests = $false

if (Test-Path -LiteralPath $pytestIni -PathType Leaf) {
    $hasPythonTests = $true
}
elseif (Test-Path -LiteralPath $testsDir -PathType Container) {
    $pyTestFiles = @(Get-ChildItem -LiteralPath $testsDir -Filter "*.py" -File -ErrorAction SilentlyContinue)
    if ($pyTestFiles.Count -gt 0) {
        $hasPythonTests = $true
    }
}
elseif (Test-Path -LiteralPath $pyprojectToml -PathType Leaf) {
    $pyprojectText = Get-Content -LiteralPath $pyprojectToml -Raw -ErrorAction SilentlyContinue
    if ($pyprojectText -match '\[tool\.pytest') {
        $hasPythonTests = $true
    }
}

if ($hasPythonTests) {
    $pytestCmd = Get-Command -Name "pytest" -ErrorAction SilentlyContinue
    $pythonCmd = Get-Command -Name "python" -ErrorAction SilentlyContinue

    if ($null -eq $pytestCmd -and $null -eq $pythonCmd) {
        Write-Host "[FAIL] Python test suite detected, but neither 'pytest' nor 'python' is available on PATH." -ForegroundColor Red
        $hasFailure = $true
    }
    else {
        $ranAnySuite = $true
        Write-Host "[INFO] Python test suite detected. Running pytest..." -ForegroundColor Gray
        Push-Location -LiteralPath $targetRoot
        try {
            if ($null -ne $pytestCmd) {
                & $pytestCmd.Source
            }
            else {
                & $pythonCmd.Source -m pytest
            }

            if ($LASTEXITCODE -ne 0) {
                Write-Host "[FAIL] pytest failed with exit code $LASTEXITCODE." -ForegroundColor Red
                $hasFailure = $true
            }
            else {
                Write-Host "[PASS] Python pytest suite passed." -ForegroundColor Green
            }
        }
        finally {
            Pop-Location
        }
    }
}

# 4. SwiftPM (Package.swift)
$packageSwift = Join-Path $targetRoot "Package.swift"
if (Test-Path -LiteralPath $packageSwift -PathType Leaf) {
    if ($runningOnWindows) {
        Write-Host "[INFO] SwiftPM project detected (Package.swift). 'swift test' runs on macOS CI (macos-latest); skipping on Windows." -ForegroundColor Cyan
        $ranAnySuite = $true
    }
    else {
        $swiftCmd = Get-Command -Name "swift" -ErrorAction SilentlyContinue
        if ($null -ne $swiftCmd) {
            $ranAnySuite = $true
            Write-Host "[INFO] SwiftPM project detected. Running 'swift test'..." -ForegroundColor Gray
            Push-Location -LiteralPath $targetRoot
            try {
                & $swiftCmd.Source test
                if ($LASTEXITCODE -ne 0) {
                    Write-Host "[FAIL] 'swift test' failed with exit code $LASTEXITCODE." -ForegroundColor Red
                    $hasFailure = $true
                }
                else {
                    Write-Host "[PASS] SwiftPM unit tests passed." -ForegroundColor Green
                }
            }
            finally {
                Pop-Location
            }
        }
        else {
            Write-Host "[INFO] SwiftPM project detected (Package.swift), but 'swift' is not installed locally; runs on macOS CI (macos-latest)." -ForegroundColor Cyan
            $ranAnySuite = $true
        }
    }
}

if ($hasFailure) {
    exit 1
}

if (-not $ranAnySuite) {
    Write-Host "[INFO] No supported local unit test suite detected in '$targetRoot'." -ForegroundColor Gray
}

Write-Host "[PASS] Unit tests check completed." -ForegroundColor Green
exit 0
