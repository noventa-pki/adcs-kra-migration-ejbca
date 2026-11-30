<#
.SYNOPSIS
    Makes a file path that was given relative to the PowerShell location into a full path - once, where it
    comes in.
.DESCRIPTION
    A relative path means, in PowerShell, "from the current location" (wherever cd led). That is where the
    cmdlets look (Test-Path, Import-Csv, Get-Content). .NET and native programs look somewhere else: in the
    directory the PowerShell PROCESS was started in, whatever the location is now. So a path that reaches a
    .NET file call or ssh/scp/certreq as ".\journal.jsonl" lands in the process's start-up directory (for a
    console started as administrator often C:\Windows\System32) - not where the user is.

    Every function that hands a file path of the caller to .NET resolves it here first, in the caller's
    runspace; where ssh is started, the key file goes through here too. A runspace of a runspace pool has a
    location of its own, so the bulk script makes full what it hands to its workers (its parameters, and the
    keystore paths of the plan) before it starts them.
.PARAMETER Path
    The path as given. An absolute path comes back normalised; an empty one as it is.
.EXAMPLE
    $Path = ConvertTo-PkiFullPath $Path
#>
function ConvertTo-PkiFullPath {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()][AllowEmptyString()][string]$Path
    )

    if (-not $Path) { return $Path }
    # PowerShell's own resolver, for a full path as well: it is the one that knows the location, also for a
    # path relative to a drive ('\x', 'C:x'), which .NET would take from the process's directory.
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
}
