<#
.SYNOPSIS
Runs ruff, mypy and pytest.
#>
[CmdletBinding(PositionalBinding = $false)]
param([Alias("h")][switch]$Help, [switch]$Fast, [Parameter(ValueFromRemainingArguments)][string[]]$Rest)

$usage = @"
Usage: scripts\check.ps1 [-Fast] [--help]

Runs ruff, mypy and pytest, and fails if any of them does. All three always run.

  -Fast   leave out the browser tests
"@
if ($Help -or $Rest -contains "--help") { Write-Output $usage; exit 0 }
if ($Rest) { [Console]::Error.WriteLine($usage); exit 2 }

Set-Location (Join-Path $PSScriptRoot "..")
$python = ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    [Console]::Error.WriteLine("error: no virtual environment in .venv. Run scripts\setup.ps1 first.")
    exit 1
}

$tests = if ($Fast) { @("--ignore", "tests/e2e") } else { @("-n", "4") }
$checks = [ordered]@{
    ruff   = @("ruff", "check", "api", "scripts")
    mypy   = @("mypy", "api")
    pytest = @("pytest", "-q") + $tests
}
$failed = @()
foreach ($name in $checks.Keys) {
    Write-Output "== $name"
    & $python -m $checks[$name]
    if ($LASTEXITCODE -ne 0) { $failed += $name }
}
if ($failed) {
    [Console]::Error.WriteLine("Failed: $($failed -join ' ')")
    exit 1
}
Write-Output "All checks passed."
