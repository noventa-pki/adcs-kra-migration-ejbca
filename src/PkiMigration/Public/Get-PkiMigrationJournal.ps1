<#
.SYNOPSIS
    Reads all entries from a migration journal (JSON Lines).
.PARAMETER Path
    Journal file path. A relative path is from the current PowerShell location.
#>
function Get-PkiMigrationJournal {
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param(
        [Parameter(Mandatory)][string]$Path
    )

    $Path = ConvertTo-PkiFullPath $Path
    if (-not (Test-Path -LiteralPath $Path)) { throw "Journal '$Path' not found." }
    # Shared read with a whole-line skip: this is polled while workers append, so it must not lock
    # them out and must tolerate a partially written last line.
    $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    $sr = $null
    try {
        $sr = New-Object System.IO.StreamReader($fs, $true)
        while ($null -ne ($line = $sr.ReadLine())) {
            if (-not $line.Trim()) { continue }
            try { $line | ConvertFrom-Json } catch { }
        }
    } finally {
        if ($sr) { $sr.Dispose() } else { $fs.Dispose() }
    }
}
