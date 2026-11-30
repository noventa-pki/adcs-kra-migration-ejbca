<#
.SYNOPSIS
    One EJBCA end entity by its exact username (SOAP).
.DESCRIPTION
    findUser with "username equals". The username is not case-sensitive on EJBCA, and neither is this
    lookup. Returns $null when EJBCA has no end entity of that name. The object is what an editUser
    call needs to leave the end entity as it is: its CA, its certificate and end entity profiles, its
    subject DN and token.
.PARAMETER Username
    The end entity's username.
.PARAMETER BaseUri
    EJBCA base URI.
.PARAMETER ClientCertificate
    Client certificate (with private key) authorised for the EJBCA WS.
.PARAMETER AllowUntrustedCertificate
    Accept an EJBCA TLS certificate this machine does not trust (lab).
.PARAMETER TimeoutSeconds
    Timeout of the SOAP call.
.EXAMPLE
    Get-EjbcaEndEntity -Username 'mig-1a2b' -BaseUri https://ejbca:8443 -ClientCertificate $c
#>
function Get-EjbcaEndEntity {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$Username,
        [Parameter(Mandatory)][string]$BaseUri,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [switch]$AllowUntrustedCertificate,
        [int]$TimeoutSeconds = 60
    )
    $name = $Username.Trim()
    if (-not $name) { throw 'The username is empty.' }
    $hits = @(Find-EjbcaEndEntity -SearchText $name -Field Username -Match Equals -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
        -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds)
    $hit = @($hits | Where-Object { $_.Username -ceq $name }) | Select-Object -First 1
    if (-not $hit) { $hit = @($hits | Where-Object { $_.Username -eq $name }) | Select-Object -First 1 }
    $hit
}
