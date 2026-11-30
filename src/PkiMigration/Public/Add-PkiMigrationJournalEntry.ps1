<#
.SYNOPSIS
    Appends an entry to a migration journal (JSON Lines).
.PARAMETER Path
    Journal file path. A relative path is from the current PowerShell location.
.PARAMETER Entry
    Object/hashtable to append. A TimestampUtc field is added automatically.
#>
function Add-PkiMigrationJournalEntry {
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][object]$Entry
    )

    $Path = ConvertTo-PkiFullPath $Path
    $obj = [ordered]@{ TimestampUtc = (Get-Date).ToUniversalTime().ToString('o') }
    if ($Entry -is [hashtable]) {
        foreach ($k in $Entry.Keys) { $obj[$k] = $Entry[$k] }
    } else {
        foreach ($p in $Entry.PSObject.Properties) { $obj[$p.Name] = $p.Value }
    }
    $line = ($obj | ConvertTo-Json -Compress -Depth 6)
    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($line + [Environment]::NewLine)
    # Append with FileShare.ReadWrite: the GUI polls this journal while workers append to it, so the
    # handle must not lock readers out (Add-Content would, and the read then fails mid-run).
    # The other way round is waited for: a program that has the journal open for a moment WITHOUT sharing
    # write access (a viewer, a scanner) makes this open fail. Over the tens of thousands of appends of a
    # long run one such moment ended the run (seen in the lab on 2026-11-27, at the 10,794th key), so the
    # append keeps trying for a few seconds and fails only then.
    $fs = $null
    for ($attempt = 1; ; $attempt++) {
        try {
            $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
            break
        } catch {
            $io = $_.Exception
            while ($io.InnerException) { $io = $io.InnerException }
            $win32 = ($io.HResult -band 0xFFFF)
            $inUseByAnother = (($win32 -eq 32) -or ($win32 -eq 33))     # sharing violation, lock violation
            if (-not $inUseByAnother -or $attempt -ge 250) { throw }
            Start-Sleep -Milliseconds 20
        }
    }
    try {
        $fs.Write($bytes, 0, $bytes.Length)
        $fs.Flush()
    } finally { $fs.Dispose() }
}
