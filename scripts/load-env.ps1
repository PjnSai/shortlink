<#
Loads KEY=value lines from an env file into the current PowerShell session,
so "go run" picks them up. Values are never printed.

    .\scripts\load-env.ps1 ..\..\shortlink.env
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$Path
)

if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
    throw "Env file not found: $Path"
}

$count = 0
$lineNumber = 0
foreach ($line in Get-Content -LiteralPath $Path) {
    $lineNumber++
    $trimmed = $line.Trim()
    if ($trimmed -eq '' -or $trimmed.StartsWith('#')) {
        continue
    }

    $parts = $trimmed -split '=', 2
    if ($parts.Count -ne 2 -or $parts[0].Trim() -eq '') {
        throw "Line $lineNumber of $Path is not KEY=value"
    }

    [Environment]::SetEnvironmentVariable($parts[0].Trim(), $parts[1].Trim(), 'Process')
    $count++
}

Write-Host "Loaded $count variables from $Path"
