<#
.SYNOPSIS
    Tells whether a certificate was signed by the key of one of the given issuer certificates.
.DESCRIPTION
    A signature check and nothing else: no chain, no store. Returns $true when one of the issuer
    certificates signed it, $false when none of them did and the check could be made, and $null when
    it could not be made (the issuer key or the signature algorithm is not RSA). This is how the
    recovery tells a certificate EJBCA issued itself (during a key recovery) from one that was
    imported with an archived key, such as an AD CS original. Pure function.
.EXAMPLE
    Test-CertificateSignedBy -Certificate $c -IssuerCertificate $caCertificates
#>
function Test-CertificateSignedBy {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2[]]$IssuerCertificate
    )
    $helper = Get-PkiMigrationSignatureHelper
    $checked = $false
    foreach ($issuer in $IssuerCertificate) {
        $ok = $helper::Verify($Certificate.RawData, $issuer.RawData)
        if ($ok -eq $true) { return $true }
        if ($null -ne $ok) { $checked = $true }
    }
    if ($checked) { return $false }
    $null
}
