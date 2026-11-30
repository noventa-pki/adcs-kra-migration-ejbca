<#
.SYNOPSIS
    Proves that a private key corresponds to a certificate's public key.
.DESCRIPTION
    With -PrivateKey (the module's key object, Get-PfxKeyMaterial) and -PublicCertificate: an arithmetic
    proof in managed code - the key's modulus and exponent are the certificate's, p * q is the modulus, and
    the exponents and CRT parameters are consistent. No key object is created. Returns $true/$false.

    With -PrivateCertificate and -PublicCertificate, two certificates Windows holds a key of (the lab
    tools load a keystore with Windows to check it independently): signs a fixed challenge with the one
    key and verifies it with the other. Works for RSACng on .NET Framework where ExportParameters is
    unsupported. Returns $true/$false, or $null if it cannot be evaluated.
.PARAMETER PrivateKey
    The module's key object.
.PARAMETER PublicCertificate
    The certificate the key must belong to.
.PARAMETER PrivateCertificate
    A certificate whose Windows private key is used (legacy way).
#>
function Test-PrivateKeyCorrespondence {
    [CmdletBinding(DefaultParameterSetName = 'Certificate')]
    [OutputType([bool])]
    param(
        [Parameter(ParameterSetName = 'Certificate', Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$PrivateCertificate,
        [Parameter(ParameterSetName = 'Key', Mandatory)]$PrivateKey,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$PublicCertificate
    )

    if ($PSCmdlet.ParameterSetName -eq 'Key') {
        if (-not $PrivateKey -or $PrivateKey.GetType().FullName -ne 'PkiMigration.ManagedPkcs12.RsaPrivateKey') {
            throw 'PrivateKey must be the PrivateKey of Get-PfxKeyMaterial (the module''s own key object).'
        }
        if ($PrivateKey.IsCleared) { return $false }
        $p12 = Get-PkiMigrationPkcs12
        return ($null -eq $p12::VerifyKeyMatchesCertificate([byte[]]$PublicCertificate.RawData, $PrivateKey))
    }

    try {
        if (-not $PrivateCertificate.HasPrivateKey) { return $null }
        $priv = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($PrivateCertificate)
        $pub = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($PublicCertificate)
        if (-not $priv -or -not $pub) { return $null }

        $data = [System.Text.Encoding]::UTF8.GetBytes('pki-migration-roundtrip-proof')
        $sig = $priv.SignData($data, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        return $pub.VerifyData($data, $sig, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    } catch {
        return $null
    }
}
