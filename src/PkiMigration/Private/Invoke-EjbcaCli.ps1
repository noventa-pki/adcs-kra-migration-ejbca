<#
.SYNOPSIS
    Invokes an ejbca.sh CLI command (optionally via SSH and/or a container).
.DESCRIPTION
    EJBCA Community has no SOAP operation to import an external private key, so external key import
    uses the ejbca.sh CLI. This helper supports:
      * Local execution on the EJBCA host (default).
      * Remote execution over SSH.
      * Container execution (docker/podman exec) - auto-detected when -AutoDetectDeployment is used
        and no container/CLI path is supplied.
    Returns a PSCustomObject with ExitCode, StdOut, StdErr, CommandLine.
#>
function Invoke-EjbcaCli {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string[]]$Arguments,
        [string]$EjbcaCliPath = '/opt/keyfactor/bin/ejbca.sh',

        # Remote execution (SSH). When set, the command is run on this host.
        [string]$SshHost,
        [string]$SshKeyFile,
        [string]$SshUser = 'root',

        # Container execution.
        [string]$DockerContainer,
        [string]$ContainerRuntime = 'docker',
        [switch]$Sudo,

        # Auto-detect container vs plain Linux when neither DockerContainer nor EjbcaCliPath is given.
        [switch]$AutoDetectDeployment,

        [int]$TimeoutSeconds = 600
    )

    if ($AutoDetectDeployment -and $SshHost -and -not $DockerContainer -and -not $PSBoundParameters.ContainsKey('EjbcaCliPath')) {
        if (-not $script:PkiMigDeploymentCache) { $script:PkiMigDeploymentCache = @{} }
        $key = "$SshUser@$SshHost"
        if (-not $script:PkiMigDeploymentCache.ContainsKey($key)) {
            $script:PkiMigDeploymentCache[$key] = Get-EjbcaDeployment -SshHost $SshHost -SshUser $SshUser -SshKeyFile $SshKeyFile
        }
        $dep = $script:PkiMigDeploymentCache[$key]
        if ($dep.DockerContainer) { $DockerContainer = $dep.DockerContainer }
        if ($dep.EjbcaCliPath) { $EjbcaCliPath = $dep.EjbcaCliPath }
        if ($dep.ContainerRuntime) { $ContainerRuntime = $dep.ContainerRuntime }
        if (-not $Sudo -and $dep.Sudo) { $Sudo = $true }
    }

    $cliInvocation = @($EjbcaCliPath) + $Arguments
    $dockerArgs = @()
    if ($DockerContainer) {
        $dockerArgs = @($ContainerRuntime, 'exec', $DockerContainer) + $cliInvocation
    } else {
        $dockerArgs = $cliInvocation
    }
    if ($Sudo) { $dockerArgs = @('sudo') + $dockerArgs }

    if ($SshHost) {
        $sshArgs = @('-n', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no')
        if ($SshKeyFile) { $sshArgs += @('-i', (ConvertTo-PkiFullPath $SshKeyFile)) }
        $target = if ($SshUser) { "$SshUser@$SshHost" } else { $SshHost }
        $remote = ($dockerArgs | ForEach-Object { "'" + ($_ -replace "'", "'\''") + "'" }) -join ' '
        $sshArgs += @($target, $remote)
        $r = Invoke-NativeProcess -FilePath 'ssh' -ArgumentList $sshArgs -TimeoutSeconds $TimeoutSeconds
    } else {
        $exe = $dockerArgs[0]
        $rest = @()
        if ($dockerArgs.Count -gt 1) { $rest = $dockerArgs[1..($dockerArgs.Count - 1)] }
        $r = Invoke-NativeProcess -FilePath $exe -ArgumentList $rest -TimeoutSeconds $TimeoutSeconds
    }

    [pscustomobject]@{
        ExitCode    = $r.ExitCode
        StdOut      = $r.StdOut
        StdErr      = $r.StdErr
        TimedOut    = $r.TimedOut
        CommandLine = ($dockerArgs -join ' ')
    }
}
