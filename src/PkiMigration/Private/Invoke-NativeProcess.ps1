<#
.SYNOPSIS
    Runs a native executable and captures stdout/stderr/exit code.
.DESCRIPTION
    Uses System.Diagnostics.Process. On Windows PowerShell 5.1 (.NET Framework)
    ProcessStartInfo.ArgumentList is unavailable, so the argument string is built with
    standard Windows quoting rules. Supports a wall-clock timeout and an optional stdin
    payload. Returns: ExitCode, StdOut, StdErr, TimedOut.

    Both redirected pipes are drained while the process runs. Waiting for the exit first would
    deadlock any child that writes more than the pipe buffer (it blocks on the full pipe and never
    exits), which turned verbose output into a timeout.
#>
function ConvertTo-CommandLineArgument {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyString()][string]$Argument)
    if ($null -eq $Argument -or $Argument.Length -eq 0) { return '""' }
    if ($Argument -notmatch '[\s"]') { return $Argument }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $backslashes = 0
    foreach ($ch in $Argument.ToCharArray()) {
        if ($ch -eq '\') { $backslashes++; continue }
        if ($ch -eq '"') {
            [void]$sb.Append('\' * ($backslashes * 2 + 1))
            [void]$sb.Append('"')
            $backslashes = 0
        } else {
            if ($backslashes -gt 0) { [void]$sb.Append('\' * $backslashes); $backslashes = 0 }
            [void]$sb.Append($ch)
        }
    }
    if ($backslashes -gt 0) { [void]$sb.Append('\' * ($backslashes * 2)) }
    [void]$sb.Append('"')
    $sb.ToString()
}

function Invoke-NativeProcess {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$ArgumentList = @(),
        [string]$InputText,
        [ValidateRange(1, 2147483)][int]$TimeoutSeconds = 300,
        [string]$WorkingDirectory
    )

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardInput = $PSBoundParameters.ContainsKey('InputText')
    $psi.CreateNoWindow = $true
    if ($WorkingDirectory) { $psi.WorkingDirectory = $WorkingDirectory }
    $psi.Arguments = (($ArgumentList | ForEach-Object { ConvertTo-CommandLineArgument $_ }) -join ' ')

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    $exitCode = -1
    $timedOut = $false
    $stdoutTask = $null
    $stderrTask = $null
    try {
        [void]$proc.Start()

        if ($psi.RedirectStandardInput) {
            if ($InputText) { $proc.StandardInput.Write($InputText) }
            $proc.StandardInput.Close()
        }

        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()

        if (-not $proc.WaitForExit($TimeoutSeconds * 1000)) {
            $timedOut = $true
            try { $proc.Kill() } catch { }
            [void]$proc.WaitForExit(10000)
        }
        if ($proc.HasExited) { $exitCode = $proc.ExitCode }
    } finally {
        $stdout = ''
        $stderr = ''
        if ($stdoutTask -and $stderrTask) {
            # The reads end when the pipe's write side closes: right after the exit, unless a grandchild
            # inherited the handle. Bound the wait so that case cannot hang the caller.
            try {
                $null = [System.Threading.Tasks.Task]::WaitAll(
                    [System.Threading.Tasks.Task[]]@($stdoutTask, $stderrTask), 10000)
            } catch { }
            if ($stdoutTask.Status -eq 'RanToCompletion') { $stdout = $stdoutTask.Result }
            if ($stderrTask.Status -eq 'RanToCompletion') { $stderr = $stderrTask.Result }
        }
        $proc.Dispose()
    }

    [pscustomobject]@{
        ExitCode = if ($timedOut) { -1 } else { $exitCode }
        StdOut   = $stdout
        StdErr   = $stderr
        TimedOut = $timedOut
    }
}
