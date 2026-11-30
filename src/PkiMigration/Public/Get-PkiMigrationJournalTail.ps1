<#
.SYNOPSIS
    Reads only the records appended to a migration journal since a byte offset.
.DESCRIPTION
    A poller (the GUI progress timer, a log tail) passes the Offset returned by its previous call, so
    each poll parses only the new records instead of the whole file - the cost per tick stays
    proportional to what was appended, not to the size of the run.

    The journal is opened with FileShare.ReadWrite (workers keep appending) and only complete lines
    are returned: a line that is still being written is left for the next call.
.PARAMETER Path
    Journal file path. A relative path is from the current PowerShell location.
.PARAMETER Offset
    Byte offset to start from (default 0 = the beginning).
.EXAMPLE
    $t = Get-PkiMigrationJournalTail -Path .\migration.jsonl
    $t = Get-PkiMigrationJournalTail -Path .\migration.jsonl -Offset $t.Offset
#>
function Get-PkiMigrationJournalTail {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$Path,
        [ValidateRange(0, [long]::MaxValue)][long]$Offset = 0
    )

    $Path = ConvertTo-PkiFullPath $Path
    $fs = $null
    try {
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        # A journal that was recreated (or truncated) is read again from its start.
        if ($fs.Length -lt $Offset) { $Offset = 0 }
        if ($fs.Length -eq $Offset) { return [pscustomobject]@{ Records = @(); Offset = $Offset } }

        [void]$fs.Seek($Offset, [System.IO.SeekOrigin]::Begin)
        $buffer = New-Object byte[] ([int]($fs.Length - $Offset))
        $read = 0
        while ($read -lt $buffer.Length) {
            $n = $fs.Read($buffer, $read, $buffer.Length - $read)
            if ($n -le 0) { break }
            $read += $n
        }

        # Only lines terminated by a line feed are complete; the offset moves to just after the last one.
        $lastLf = -1
        for ($i = $read - 1; $i -ge 0; $i--) { if ($buffer[$i] -eq 0x0A) { $lastLf = $i; break } }
        if ($lastLf -lt 0) { return [pscustomobject]@{ Records = @(); Offset = $Offset } }

        $start = 0
        if ($Offset -eq 0 -and $read -ge 3 -and $buffer[0] -eq 0xEF -and $buffer[1] -eq 0xBB -and $buffer[2] -eq 0xBF) { $start = 3 }
        $text = [System.Text.Encoding]::UTF8.GetString($buffer, $start, $lastLf + 1 - $start)

        $records = New-Object System.Collections.Generic.List[object]
        foreach ($line in ($text -split "`n")) {
            if (-not $line.Trim()) { continue }
            try {
                $record = $line | ConvertFrom-Json
                if ($null -ne $record) { $records.Add($record) }
            } catch { }
        }
        [pscustomobject]@{ Records = $records.ToArray(); Offset = $Offset + $lastLf + 1 }
    } catch {
        # Not created yet, or replaced between two polls: nothing new in either case.
        [pscustomobject]@{ Records = @(); Offset = $Offset }
    } finally {
        if ($fs) { $fs.Dispose() }
    }
}
