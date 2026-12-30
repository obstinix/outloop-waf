<#
.SYNOPSIS
Runs the app with reload.
#>
[CmdletBinding(PositionalBinding = $false)]
param([Alias("h")][switch]$Help, [int]$Port = 8000, [Parameter(ValueFromRemainingArguments)][string[]]$Rest)

$usage = @"
Usage: scripts\dev.ps1 [-Port N] [--help]

Runs the app at http://localhost:8000 and restarts it when a file in api\
changes. Settings come from .env if there is one.

  -Port N   use another port
"@
if ($Help -or $Rest -contains "--help") { Write-Output $usage; exit 0 }
if ($Rest) { [Console]::Error.WriteLine($usage); exit 2 }

Set-Location (Join-Path $PSScriptRoot "..")
$python = ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    [Console]::Error.WriteLine("error: no virtual environment in .venv. Run scripts\setup.ps1 first.")
    exit 1
}

# An open dashboard keeps its event stream open. Without a time limit uvicorn
# would wait for it for ever instead of restarting.
$options = @("--reload", "--reload-dir", "api", "--port", $Port, "--timeout-graceful-shutdown", "1")
if (Test-Path .env) { $options += @("--env-file", ".env") }
& $python -m uvicorn api.index:app $options
exit $LASTEXITCODE
