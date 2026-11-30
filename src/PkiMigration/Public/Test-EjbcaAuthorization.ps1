<#
.SYNOPSIS
    Asks EJBCA whether the WS client certificate may do something (WS isAuthorized), read-only.
.DESCRIPTION
    EJBCA answers true or false for one access rule. The rule a migration depends on and that nothing
    else shows before the first key fails is the right to revoke: every recovery makes EJBCA issue a
    certificate of its own, which the module revokes at once - an administrator without that right
    would fail every key at its revocation, after the import.
    Returns $null when EJBCA does not answer the question (an older EJBCA without the operation): then
    the right is not known, which is not the same as refused.
.PARAMETER Resource
    One access rule, e.g. '/ra_functionality/revoke_end_entity' or '/ra_functionality/keyrecovery'.
.PARAMETER BaseUri
    EJBCA base URI.
.PARAMETER ClientCertificate
    Client certificate (with private key) for the EJBCA WS.
.PARAMETER AllowUntrustedCertificate
    Accept an EJBCA TLS certificate this machine does not trust (lab).
.PARAMETER TimeoutSeconds
    Timeout of the SOAP call.
.OUTPUTS
    $true or $false when EJBCA answered; $null when it did not.
.EXAMPLE
    Test-EjbcaAuthorization -Resource '/ra_functionality/revoke_end_entity' -BaseUri https://ejbca:8443 -ClientCertificate $c
#>
function Test-EjbcaAuthorization {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][string]$Resource,
        [Parameter(Mandatory)][string]$BaseUri,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [switch]$AllowUntrustedCertificate,
        [int]$TimeoutSeconds = 30
    )
    if (-not $Resource.Trim()) { throw 'An access rule is required (e.g. /ra_functionality/revoke_end_entity).' }
    $r = Invoke-EjbcaSoap -Body ("<ws:isAuthorized><arg0>{0}</arg0></ws:isAuthorized>" -f (ConvertTo-SoapXmlText $Resource)) `
        -BaseUri $BaseUri -ClientCertificate $ClientCertificate -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
    $fault = Get-EjbcaSoapFault -Content $r.Content
    if ($fault) {
        Write-Verbose "EJBCA did not answer isAuthorized for '$Resource': $fault"
        return $null
    }
    $m = [regex]::Match($r.Content, '<return>\s*(true|false)\s*</return>')
    if (-not $m.Success) {
        Write-Verbose "EJBCA did not answer isAuthorized for '$Resource': $($r.Content)"
        return $null
    }
    ($m.Groups[1].Value -eq 'true')
}
