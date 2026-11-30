<#
.SYNOPSIS
    Tests whether a certificate carries a given Extended Key Usage OID.
.DESCRIPTION
    Reads the EKU extension (2.5.29.37) and checks its formatted value. This is robust even when
    .NET's X509Certificate2.EnhancedKeyUsageList fails to populate for some certificates (observed
    for Key Recovery Agent certificates).
#>
function Test-CertificateHasEku {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
        [Parameter(Mandatory)][string]$EkuOid
    )
    foreach ($ext in $Certificate.Extensions) {
        if ($ext.Oid -and $ext.Oid.Value -eq '2.5.29.37') {
            try {
                $f = $ext.Format($false)
                if ($f -and ($f -match [regex]::Escape($EkuOid)) ) { return $true }
            } catch { }
        }
    }
    return $false
}
