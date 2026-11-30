<#
.SYNOPSIS
    Runs a raw shell command on a remote host over SSH.
.DESCRIPTION
    General-purpose companion to Invoke-EjbcaCli for non-ejbca.sh operations (e.g.
    `docker cp`). Returns ExitCode/StdOut/StdErr. A multi-line command arrives with
    line feeds only: the shell on the other side takes a carriage return for part of the line.
#>
function Invoke-SshCommand {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$SshHost,
        [string]$SshUser = 'root',
        [string]$SshKeyFile,
        [Parameter(Mandatory)][string]$Command,
        [int]$TimeoutSeconds = 300
    )

    # A script written as a here-string in this module carries the module file's line endings - on
    # Windows "`r`n" - and bash reads "set +e`r" as "set +" ("set: +: invalid option").
    $Command = $Command -replace "`r`n", "`n" -replace "`r", "`n"

    $sshArgs = @('-n', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no')
    if ($SshKeyFile) { $sshArgs += @('-i', (ConvertTo-PkiFullPath $SshKeyFile)) }     # ssh looks for a relative path in the process's directory, not in the location
    $sshArgs += @("$SshUser@$SshHost", $Command)
    $r = Invoke-NativeProcess -FilePath 'ssh' -ArgumentList $sshArgs -TimeoutSeconds $TimeoutSeconds
    [pscustomobject]@{ ExitCode = $r.ExitCode; StdOut = $r.StdOut; StdErr = $r.StdErr; TimedOut = $r.TimedOut }
}
