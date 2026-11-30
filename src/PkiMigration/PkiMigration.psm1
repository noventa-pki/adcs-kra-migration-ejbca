<#
.SYNOPSIS
    PkiMigration module loader.
.DESCRIPTION
    Dot-sources all Private and Public function files. Requires PowerShell 5.1+.

    The module sets $ErrorActionPreference = 'Stop' in its own scope. A function of the module does not see
    the preference of the script that calls it: it sees its module's scope, and then the scope the module was
    imported in (usually a console, where it is Continue). So a script's Stop did not reach into module
    functions - a cmdlet that failed inside one was only a message, and the function went on (seen in the lab
    on 2026-11-28: a run went on after its journal had been written where the script did not look for it).
    A caller that wants a failing cmdlet ignored says so with -ErrorAction on the call (-ErrorAction, the common
    parameter of every function of the module).

    What the module exports is said by its manifest (FunctionsToExport in PkiMigration.psd1); this loader says
    nothing about it. It used to call Export-ModuleMember with a list it computed itself (Get-ChildItem ...
    | ForEach-Object { $_.BaseName }), and with that Import-Module now and then failed in one of the runspaces
    of a pool that import the module at the same moment: "Cannot bind parameter 'Function' to the target ...
    the value of argument "pattern" is null". Seen in the lab on 2026-11-29 in 4 of 12 runs with 12 workers
    (once with 3, never with 6); such a worker fails every key of its share (the bulk script's worker guard
    says which). A named mutex around the call changed nothing. Without any Export-ModuleMember here, 12 of 12
    such runs were clean (with the same functions written out as a list instead: 13 of 13).
    Exports.Unit.Tests.ps1 keeps the manifest's list equal to the Public folder. A direct import of this .psm1
    (not of the manifest) exports nothing.
#>

$ErrorActionPreference = 'Stop'

$moduleRoot = $PSScriptRoot

foreach ($folder in 'Private', 'Public') {
    $path = Join-Path $moduleRoot $folder
    if (Test-Path -LiteralPath $path) {
        Get-ChildItem -LiteralPath $path -Filter '*.ps1' -File |
            Sort-Object Name |
            ForEach-Object { . $_.FullName }
    }
}
