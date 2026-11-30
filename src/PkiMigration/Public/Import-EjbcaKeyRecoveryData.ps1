<#
.SYNOPSIS
    Imports an external private key + certificate into EJBCA as key-recovery data.
.DESCRIPTION
    Wraps `ejbca.sh ra keyrecoveryimport`. This is the supported EJBCA way to ingest an
    externally issued key (e.g. a Microsoft-KRA-recovered PKCS#12); EJBCA re-encrypts the
    key with the issuing CA's key-encryption key. There is no SOAP operation for this.
.PARAMETER Username
    EJBCA end-entity username to create (must be unique per migrated key).
.PARAMETER PfxPathOnCliHost
    Path to the PKCS#12 as seen by the ejbca.sh process (i.e. inside the container when
    -Transport DockerContainer is used).
.PARAMETER PfxPassword
    Password of the PKCS#12.
.PARAMETER CertProfile
    EJBCA certificate profile (default ENDUSER).
.PARAMETER EeProfile
    EJBCA end-entity profile (default EMPTY).
.PARAMETER Transport
    Hashtable forwarded to Invoke-EjbcaCli (SshHost/SshUser/SshKeyFile/DockerContainer/Sudo/EjbcaCliPath).
.EXAMPLE
    Import-EjbcaKeyRecoveryData -Username mig-1 -PfxPathOnCliHost /tmp/1.pfx -PfxPassword 'p' `
        -Transport @{ SshHost='ejbca'; DockerContainer='ejbca-ce'; Sudo=$true }
#>
function Import-EjbcaKeyRecoveryData {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$Username,
        [Parameter(Mandatory)][string]$PfxPathOnCliHost,
        [Parameter(Mandatory)][string]$PfxPassword,
        [string]$CertProfile = 'ENDUSER',
        [string]$EeProfile = 'EMPTY',
        [hashtable]$Transport = @{},
        [int]$TimeoutSeconds = 300
    )

    $cliArgs = @('ra', 'keyrecoveryimport', '-f', $PfxPathOnCliHost,
                 '--password', $PfxPassword, '--username', $Username,
                 '--certprofile', $CertProfile, '--eeprofile', $EeProfile)
    $t = @{ Arguments = $cliArgs; TimeoutSeconds = $TimeoutSeconds }
    foreach ($k in $Transport.Keys) { $t[$k] = $Transport[$k] }
    $r = Invoke-EjbcaCli @t

    $failed = ($r.ExitCode -ne 0) -or ($r.StdOut -match '(?m)\bERROR\b') -or ($r.StdErr -match '(?m)\bERROR\b')
    [pscustomobject]@{
        Username = $Username
        Success  = -not $failed
        ExitCode = $r.ExitCode
        Output   = ($r.StdOut + $r.StdErr)
    }
}
