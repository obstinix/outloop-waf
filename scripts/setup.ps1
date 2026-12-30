<#
.SYNOPSIS
Prepares the project for work on Windows.
#>
[CmdletBinding(PositionalBinding = $false)]
param([Alias("h")][switch]$Help, [Parameter(ValueFromRemainingArguments)][string[]]$Rest)

$usage = @"
Usage: scripts\setup.ps1 [--help]

Prepares the project: creates a virtual environment, installs the packages in
requirements-dev.txt and copies .env.example to .env. An existing .env is kept.
Safe to run again.
"@
if ($Help -or $Rest -contains "--help") { Write-Output $usage; exit 0 }
if ($Rest) { [Console]::Error.WriteLine($usage); exit 2 }

function Fail($Message) { [Console]::Error.WriteLine("error: $Message"); exit 1 }
Set-Location (Join-Path $PSScriptRoot "..")
$python = ".venv\Scripts\python.exe"

if (-not (Test-Path $python)) {
    $system = $null
    foreach ($candidate in @(@("py", "-3"), @("python"))) {
        if (-not (Get-Command $candidate[0] -ErrorAction SilentlyContinue)) { continue }
        $first, $more = $candidate
        & $first $more -c "import sys; sys.exit(sys.version_info < (3, 10))"
        if ($LASTEXITCODE -eq 0) { $system = $candidate; break }
    }
    if (-not $system) { Fail "Python 3.10 or newer was not found." }
    Write-Output "Creating .venv"
    $first, $more = $system
    & $first $more -m venv .venv
    if ($LASTEXITCODE -ne 0) { Fail "could not create .venv" }
}

Write-Output "Installing packages"
& $python -m pip install --quiet --disable-pip-version-check -r requirements-dev.txt
if ($LASTEXITCODE -ne 0) { Fail "pip could not install the packages." }

if (Test-Path .env) {
    Write-Output "Keeping your .env"
} else {
    Copy-Item .env.example .env
    Write-Output "Created .env from .env.example"
}
Write-Output "Ready. Start the app with scripts\dev.ps1"
