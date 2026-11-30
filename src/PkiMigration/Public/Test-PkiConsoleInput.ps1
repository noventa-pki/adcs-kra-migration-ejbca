<#
.SYNOPSIS
    Whether a password can be typed unseen in this process.
.DESCRIPTION
    Read-Host -AsSecureString reads from the console, key by key. Where nobody can type, it does not fail: it
    waits for ever. That is so when the input is redirected (a pipe, a file), and also where a console exists
    that nobody is at: a scheduled task has a console handle all the same, only an invisible one. A script that
    asks for a password asks this first, and refuses where nobody can type one.

    True in the console host when the input is not redirected and the process runs in an interactive session;
    true in another host (the ISE, VS Code, a remote session), which asks through its own interface. Not seen
    through: a console window hidden on purpose in an interactive session (Start-Process -WindowStyle Hidden)
    looks like one somebody can type into.
.EXAMPLE
    if (-not (Test-PkiConsoleInput)) { throw 'Nobody can type a password here: give it as a SecureString.' }
#>
function Test-PkiConsoleInput {
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    if ($Host.Name -ne 'ConsoleHost') { return $true }
    if ([Console]::IsInputRedirected) { return $false }
    # A scheduled task runs where nobody is at a keyboard (session 0): its console is real, but invisible.
    [Environment]::UserInteractive
}
