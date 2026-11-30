<#
.SYNOPSIS
    Resolves an X509Certificate2 for a given purpose (WS admin client cert, KRA cert, ...).
.DESCRIPTION
    The module permits using the Windows certificate user store for certificates used for
    AUTHENTICATION (the EJBCA WS admin client certificate) and for the AD CS KRA certificate - but NOT
    for the exported/recovered user certificates (those are handled entirely in memory).
    This helper returns a certificate from a PFX file or, if -Thumbprint is given, from a certificate
    store. For client-authentication certs the private key is required and exportability is not.
.PARAMETER Path
    PKCS#12/PFX file containing the certificate and (for client auth) its private key.
.PARAMETER Password
    Password of the PFX.
.PARAMETER Thumbprint
    Thumbprint of a certificate in a store (used instead of -Path).
.PARAMETER RequirePrivateKey
    Fail if the resolved certificate has no private key (default for client-auth use).
.EXAMPLE
    Resolve-ClientCertificate -Thumbprint 'ABCD...' -RequirePrivateKey     # from Cert:\CurrentUser\My
.EXAMPLE
    Resolve-ClientCertificate -Path .\SuperAdmin.p12 -Password 'p'
#>
function Resolve-ClientCertificate {
    [CmdletBinding()]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    param(
        [string]$Path,
        [string]$Password = '',
        [string]$Thumbprint,
        [System.Security.Cryptography.X509Certificates.StoreLocation]$StoreLocation = 'CurrentUser',
        [string]$StoreName = 'My',
        [switch]$RequirePrivateKey
    )

    $cert = $null
    if ($Thumbprint) {
        $tp = ($Thumbprint -replace '\s', '').ToUpperInvariant()
        $found = Get-ChildItem -Path "Cert:\$StoreLocation\$StoreName" |
            Where-Object { $_.Thumbprint -eq $tp } | Select-Object -First 1
        if (-not $found) { throw "Certificate '$Thumbprint' not found in Cert:\$StoreLocation\$StoreName." }
        $cert = $found
    } elseif ($Path) {
        # Client-auth certificates need a PERSISTENT key: EphemeralKeySet keys are not usable by
        # SChannel for TLS client authentication (handshake fails).
        $E = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]
        $cert = Get-CertificateFromPfx -Path $Path -Password $Password -KeyStorageFlags $E::Exportable
    } else {
        throw 'Provide either -Path (PFX) or -Thumbprint (store).'
    }

    if ($RequirePrivateKey -and -not $cert.HasPrivateKey) {
        throw "Certificate '$($cert.Thumbprint)' has no private key (required)."
    }
    $cert
}
