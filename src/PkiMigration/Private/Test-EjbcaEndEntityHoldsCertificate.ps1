<#
.SYNOPSIS
    Whether an EJBCA end entity holds a given certificate (SOAP findCerts).
.DESCRIPTION
    Tells the end entity a migration made for a certificate (or imported it under earlier) from one that only
    carries the same username: the certificate is matched by its serial number and, when an issuer DN is given,
    by its issuer. One SOAP call.
.PARAMETER Soap
    BaseUri, ClientCertificate, AllowUntrustedCertificate, TimeoutSeconds.
#>
function Test-EjbcaEndEntityHoldsCertificate {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][string]$Username,
        [Parameter(Mandatory)][AllowEmptyString()][string]$SerialNumber,
        [string]$IssuerDn,
        [Parameter(Mandatory)][hashtable]$Soap
    )
    if (-not (ConvertTo-PkiSerialKey $SerialNumber)) { return $false }
    $wantIssuer = if ($IssuerDn) { ConvertTo-NormalizedDn -Dn $IssuerDn } else { '' }
    $held = Get-EjbcaEndEntityCertificate -Username $Username @Soap
    foreach ($c in @($held.Certificates)) {
        if (-not (Test-SameSerialNumber $c.SerialNumber $SerialNumber)) { continue }
        if ($wantIssuer -and ((ConvertTo-NormalizedDn -Dn ([string]$c.Issuer)) -ne $wantIssuer)) { continue }
        return $true
    }
    return $false
}
