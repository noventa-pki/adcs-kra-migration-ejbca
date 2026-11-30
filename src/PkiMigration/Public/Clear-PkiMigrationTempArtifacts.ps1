<#
.SYNOPSIS
    Removes stale PkiMigration temporary artifacts (plans, journals, run logs, recovered keystores).
.DESCRIPTION
    Every run leaves files in %TEMP%: pkimig-plan-*.csv, pkimig-gui-*.jsonl (journal),
    pkimig-gui-*.log (run log), pkimig-rec-*.pfx (a recovered keystore - it contains a PRIVATE KEY)
    and the pkimig-adcs-* / pkimig-stage-* directories (keyed PKCS#12 files staged for the CLI
    import path). Nothing used them after the run, so they accumulate; the key-bearing ones in
    particular should not linger.

    Only files older than -OlderThanHours are touched (so a running job is never disturbed), and the
    function supports -WhatIf.
.PARAMETER Path
    Directory to clean, default the current user's temp directory.
.PARAMETER OlderThanHours
    Age threshold, default 24.
.PARAMETER Pattern
    Wildcard patterns to clean, defaults to the artifacts above.
.PARAMETER Exclude
    Full paths of artifacts to keep whatever their age (e.g. the journal a run is about to resume from).
.EXAMPLE
    Clear-PkiMigrationTempArtifacts -WhatIf          # list what would be removed
.EXAMPLE
    Clear-PkiMigrationTempArtifacts -OlderThanHours 1
#>
function Clear-PkiMigrationTempArtifacts {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Low')]
    [OutputType([pscustomobject])]
    param(
        [string]$Path = [System.IO.Path]::GetTempPath(),
        [int]$OlderThanHours = 24,
        [string[]]$Pattern = @('pkimig-plan-*.csv', 'pkimig-gui-*.jsonl', 'pkimig-gui-*.log', 'pkimig-rec-*.pfx', 'pkimig-adcs-*', 'pkimig-stage-*'),
        [string[]]$Exclude = @()
    )

    $cutoff = (Get-Date).AddHours(-1 * [Math]::Abs($OlderThanHours))
    $keep = @($Exclude | Where-Object { $_ } | ForEach-Object { [System.IO.Path]::GetFullPath([string]$_).TrimEnd('\').ToLowerInvariant() })
    $candidates = New-Object System.Collections.Generic.List[object]
    $removed = New-Object System.Collections.Generic.List[string]

    foreach ($p in $Pattern) {
        foreach ($f in @(Get-ChildItem -Path (Join-Path $Path $p) -Force -ErrorAction SilentlyContinue)) {
            if ($f.LastWriteTime -gt $cutoff) { continue }
            if ($keep -contains $f.FullName.TrimEnd('\').ToLowerInvariant()) { continue }
            [void]$candidates.Add($f)
            if ($PSCmdlet.ShouldProcess($f.FullName, 'Remove stale PkiMigration temp artifact')) {
                try {
                    Remove-Item -LiteralPath $f.FullName -Recurse -Force -ErrorAction Stop
                    [void]$removed.Add($f.FullName)
                } catch {
                    Write-Warning ("Could not remove {0}: {1}" -f $f.FullName, $_.Exception.Message)
                }
            }
        }
    }

    [pscustomobject]@{
        Root           = $Path
        OlderThanHours = $OlderThanHours
        Candidates     = $candidates.Count
        RemovedCount   = $removed.Count
        Removed        = $removed.ToArray()
        Candidates_    = $candidates.ToArray()
    }
}
