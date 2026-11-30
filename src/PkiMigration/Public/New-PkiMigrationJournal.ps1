<#
.SYNOPSIS
    Creates a new migration journal (JSON Lines) file.
.PARAMETER Path
    Journal file path. A relative path is from the current PowerShell location (also for the file call
    below, which .NET would otherwise take from the directory the process was started in).
.PARAMETER Metadata
    Optional metadata hashtable written as the first record.
#>
function New-PkiMigrationJournal {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$Path,
        [hashtable]$Metadata = @{}
    )

    $Path = ConvertTo-PkiFullPath $Path
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force }

    $header = [ordered]@{ RecordType = 'Journal'; CreatedUtc = (Get-Date).ToUniversalTime().ToString('o'); TimestampUtc = (Get-Date).ToUniversalTime().ToString('o') }
    foreach ($k in $Metadata.Keys) { $header[$k] = $Metadata[$k] }
    # shared handle (a GUI/CLI reader may already be polling the path); UTF-8 BOM kept for compatibility
    $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
    try {
        $bytes = (New-Object System.Text.UTF8Encoding($true)).GetBytes(($header | ConvertTo-Json -Compress) + [Environment]::NewLine)
        $fs.Write($bytes, 0, $bytes.Length)
        $fs.Flush()
    } finally { $fs.Dispose() }
    (Resolve-Path -LiteralPath $Path).Path
}
