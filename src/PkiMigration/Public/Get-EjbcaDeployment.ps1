<#
.SYNOPSIS
    Detects how EJBCA is deployed on the target host and returns the transport parameters.
.DESCRIPTION
    Probes the EJBCA host over SSH and determines whether EJBCA runs in a container (Docker/Podman)
    or as a plain Linux installation, and where ejbca.sh lives. Returns a deployment descriptor that
    can be splatted into Invoke-EjbcaCli / the bulk migration script.

    The probe looks for a RUNNING container whose name or image matches -ContainerNamePattern: as the
    SSH user and, when that is not allowed, with sudo -n (the usual case for an account that is not in
    the docker group). A plain Linux EJBCA is recognised by its ejbca.sh in one of the usual places.
    Sudo is what the probe found necessary for a container (an account in the docker group needs none);
    for a plain Linux host it is "the account is not root", because the CLI belongs to the EJBCA
    service account. When nothing is recognised, Mode is Unknown and Reason says what was found.

    Explicit -DockerContainer / -EjbcaCliPath override detection. If -SshHost is omitted the
    deployment is treated as Local (the module runs on the EJBCA host).
.PARAMETER SshHost
    EJBCA host to probe (omit for a local EJBCA install).
.PARAMETER SshUser
    SSH user (default root).
.PARAMETER SshKeyFile
    SSH private key.
.PARAMETER DockerContainer
    Explicit container name; if given, detection of the container is skipped.
.PARAMETER EjbcaCliPath
    Explicit ejbca.sh path; if given, the deployment is taken for a plain Linux installation.
.PARAMETER Sudo
    Explicit sudo override for the CLI invocation.
.PARAMETER ContainerNamePattern
    Regex to match the EJBCA container by name/image (default 'ejbca|keyfactor').
.PARAMETER QueryVersion
    Also query the EJBCA version (default on).
.EXAMPLE
    Get-EjbcaDeployment -SshHost ejbca.example.com -SshUser ejbca -SshKeyFile C:\keys\id_ed25519
#>
function Get-EjbcaDeployment {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string]$SshHost,
        [string]$SshUser = 'root',
        [string]$SshKeyFile,
        [string]$DockerContainer,
        [string]$EjbcaCliPath,
        [System.Nullable[bool]]$Sudo,
        [string]$ContainerNamePattern = 'ejbca|keyfactor',
        [switch]$QueryVersion
    )

    $result = [ordered]@{
        Mode             = 'Unknown'
        SshHost          = $SshHost
        SshUser          = $SshUser
        SshKeyFile       = $SshKeyFile
        ContainerRuntime = $null
        DockerContainer  = $DockerContainer
        EjbcaCliPath     = $EjbcaCliPath
        Sudo             = $false
        Version          = $null
        Reason           = $null
        ProbeOutput      = $null
    }

    if (-not $SshHost) {
        $result.Mode = 'Local'
        if (-not $result.EjbcaCliPath) { $result.EjbcaCliPath = '/opt/ejbca/bin/ejbca.sh' }
        if ($null -ne $Sudo) { $result.Sudo = [bool]$Sudo }
        return [pscustomobject]$result
    }

    # The account decides for a plain Linux CLI; the probe decides for a container.
    $sudoIfNotRoot = ($SshUser -ne 'root')

    # Explicit values win.
    if ($DockerContainer) {
        $result.Mode = 'Container'
        $result.ContainerRuntime = 'docker'
        if ($null -ne $Sudo) { $result.Sudo = [bool]$Sudo } else { $result.Sudo = $sudoIfNotRoot }
    } elseif ($EjbcaCliPath) {
        $result.Mode = 'PlainLinux'
        if ($null -ne $Sudo) { $result.Sudo = [bool]$Sudo } else { $result.Sudo = $sudoIfNotRoot }
    } else {
        # look <runtime> <tag>: the first running EJBCA container, as the SSH user, then with sudo -n.
        # HAVE_<tag>: the runtime is installed. ERR_<tag>: why a listing failed (only read when nothing is found).
        $probe = @"
set +e
echo 'MODE-PROBE-BEGIN'
echo "OS=`$(uname -s 2>/dev/null)"
look() {
  rt="`$1"; tag="`$2"
  command -v "`$rt" >/dev/null 2>&1 || return 0
  echo "HAVE_`$tag=1"
  all=`$(`$rt ps --format '{{.Names}}|{{.Image}}' 2>&1)
  c=`$(printf '%s\n' "`$all" | grep -iE '$ContainerNamePattern' | head -n 1)
  if [ -n "`$c" ]; then echo "`$tag=`$c"; echo "SUDO_`$tag=0"; return 0; fi
  e=`$(printf '%s\n' "`$all" | grep -iE 'permission|denied|not allowed|cannot connect' | head -n 1 | cut -c1-160)
  [ -n "`$e" ] && echo "ERR_`$tag=`$e"
  all=`$(sudo -n `$rt ps --format '{{.Names}}|{{.Image}}' 2>&1)
  c=`$(printf '%s\n' "`$all" | grep -iE '$ContainerNamePattern' | head -n 1)
  if [ -n "`$c" ]; then echo "`$tag=`$c"; echo "SUDO_`$tag=1"; return 0; fi
  e=`$(printf '%s\n' "`$all" | grep -iE 'password|not allowed|denied|not found|not in the sudoers' | head -n 1 | cut -c1-160)
  [ -n "`$e" ] && echo "ERR_SUDO_`$tag=`$e"
  return 1
}
look docker DOCKER
look podman PODMAN
for p in /opt/ejbca/bin/ejbca.sh /opt/keyfactor/bin/ejbca.sh /usr/local/ejbca/bin/ejbca.sh /usr/local/keyfactor/bin/ejbca.sh; do
  [ -f "`$p" ] && echo "CLI=`$p"
done
echo "WILDFLY=`$(systemctl is-active wildfly 2>/dev/null)"
echo 'MODE-PROBE-END'
"@
        # Line feeds only: this file has Windows line endings, and the shell on the host reads them as
        # part of the line ("set: +: invalid option" for "set +e<cr>"). Invoke-SshCommand does the same
        # for every command; the probe is a script, so it is clean before it leaves.
        $probe = $probe.Replace("`r`n", "`n").Trim()
        $r = Invoke-SshCommand -SshHost $SshHost -SshUser $SshUser -SshKeyFile $SshKeyFile -Command $probe -TimeoutSeconds 60
        $out = $r.StdOut
        $result.ProbeOutput = $out
        $lines = @(($out -split "`r?`n") | ForEach-Object { $_.Trim() } | Where-Object { $_ })

        $dockerLine = ($lines | Where-Object { $_ -like 'DOCKER=*' } | Select-Object -First 1)
        $podmanLine = ($lines | Where-Object { $_ -like 'PODMAN=*' } | Select-Object -First 1)
        $cliLine = ($lines | Where-Object { $_ -like 'CLI=*' } | Select-Object -First 1)

        if ($dockerLine) {
            $result.Mode = 'Container'
            $result.ContainerRuntime = 'docker'
            $result.DockerContainer = ($dockerLine.Substring(7) -split '\|')[0].Trim()
            if ($null -ne $Sudo) { $result.Sudo = [bool]$Sudo } else { $result.Sudo = ($lines -contains 'SUDO_DOCKER=1') }
        } elseif ($podmanLine) {
            $result.Mode = 'Container'
            $result.ContainerRuntime = 'podman'
            $result.DockerContainer = ($podmanLine.Substring(7) -split '\|')[0].Trim()
            if ($null -ne $Sudo) { $result.Sudo = [bool]$Sudo } else { $result.Sudo = ($lines -contains 'SUDO_PODMAN=1') }
        } elseif ($cliLine) {
            $result.Mode = 'PlainLinux'
            $result.EjbcaCliPath = $cliLine.Substring(4).Trim()
            if ($null -ne $Sudo) { $result.Sudo = [bool]$Sudo } else { $result.Sudo = $sudoIfNotRoot }
        } else {
            # Nothing recognised: say what there is, so that the caller does not guess.
            $errors = @($lines | Where-Object { $_ -like 'ERR_*' } | ForEach-Object { ($_ -split '=', 2)[1] })
            $runtimes = @($lines | Where-Object { $_ -like 'HAVE_*=1' } | ForEach-Object { ($_ -split '=')[0] -replace '^HAVE_', '' })
            if (-not ($lines -contains 'MODE-PROBE-END')) {
                $result.Reason = "the probe did not run on ${SshHost}: " + ((@($r.StdErr -split "`r?`n") | Where-Object { $_.Trim() } | Select-Object -First 1) -join '')
            } elseif ($errors.Count -gt 0) {
                $result.Reason = "no running container matching '$ContainerNamePattern' is visible to '$SshUser' ($($errors -join '; ')) and no ejbca.sh was found in the usual places"
            } elseif ($runtimes.Count -gt 0) {
                $result.Reason = "$($runtimes -join ' and ') is installed on ${SshHost}, but no running container matches '$ContainerNamePattern', and no ejbca.sh was found in the usual places"
            } else {
                $result.Reason = "neither docker nor podman nor ejbca.sh in the usual places was found on ${SshHost}"
            }
            $result.Mode = 'Unknown'
        }
    }

    if (-not $result.EjbcaCliPath) {
        $result.EjbcaCliPath = if ($result.Mode -eq 'Container') { '/opt/keyfactor/bin/ejbca.sh' } else { '/opt/ejbca/bin/ejbca.sh' }
    }

    # Best-effort version query (informational; the authoritative version comes from the WS
    # getEjbcaVersion, e.g. via Test-EjbcaConnection).
    if ($QueryVersion -and $result.Mode -ne 'Unknown') {
        $inner = "for f in /opt/keyfactor/conf/version.txt /opt/ejbca/conf/version.txt; do [ -s `$f ] && head -n1 `$f && break; done"
        if ($result.Mode -eq 'Container') {
            $rt = if ($result.ContainerRuntime) { $result.ContainerRuntime } else { 'docker' }
            $cmd = "$rt exec $($result.DockerContainer) sh -c '$inner' 2>/dev/null | head -n 1"
        } else {
            $cmd = $inner
        }
        if ($result.Sudo) { $cmd = "sudo $cmd" }
        $vr = Invoke-SshCommand -SshHost $SshHost -SshUser $SshUser -SshKeyFile $SshKeyFile -Command $cmd -TimeoutSeconds 60
        $result.Version = ($vr.StdOut).Trim()
    }

    [pscustomobject]$result
}
