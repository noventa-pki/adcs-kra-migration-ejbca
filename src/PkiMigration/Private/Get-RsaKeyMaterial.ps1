<#
.SYNOPSIS
    Extracts cryptographic material from an X509Certificate2 for comparison.
.DESCRIPTION
    Returns the DER SHA-256, the RSA public parameters (Modulus/Exponent) and a fingerprint of the
    private key when one is given or held. Pure function.

    The private key comes from one of two places:
      * -PrivateKey: the module's key object (Get-PfxKeyMaterial) - the way of every migrated key. Its
        fingerprint is the SHA-256 of the key in one canonical form, so the same key gives the same value
        whoever produced the keystore it came from. No key object is created.
      * a Windows private key the certificate itself holds (the TLS client certificate; certificates the
        lab tools load from a keystore with Windows): RSACng.ExportParameters is unsupported on .NET
        Framework, so the key is fingerprinted via the CNG PKCS#8 private blob, or through the private
        exponent. That value is not comparable with the one above.
.PARAMETER Certificate
    The certificate.
.PARAMETER PrivateKey
    The module's key object for this certificate (optional).
#>
function Get-RsaKeyMaterial {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
        $PrivateKey
    )

    $sha = [System.Security.Cryptography.SHA256]::Create()
    $derHash = [BitConverter]::ToString($sha.ComputeHash($Certificate.RawData)).Replace('-', '').ToLowerInvariant()

    $moduleKey = [bool]($PrivateKey -and $PrivateKey.GetType().FullName -eq 'PkiMigration.ManagedPkcs12.RsaPrivateKey' -and -not $PrivateKey.IsCleared)
    $result = [pscustomobject]@{
        Subject       = $Certificate.Subject
        SerialNumber  = $Certificate.SerialNumber
        DerSha256     = $derHash
        HasPrivateKey = [bool]($moduleKey -or $Certificate.HasPrivateKey)
        ModulusHex    = $null
        ExponentHex   = $null
        PrivateKeySha256 = $null
        KeyType       = $null
        KeySize       = $null
    }

    if ($Certificate.PublicKey.Oid.Value -eq '1.2.840.113549.1.1.1') {
        $result.KeyType = 'RSA'
        $rsaPub = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Certificate)
        if ($rsaPub) {
            try { $result.KeySize = $rsaPub.KeySize } catch { }
            $p = $rsaPub.ExportParameters($false)
            $result.ModulusHex = [BitConverter]::ToString($p.Modulus).Replace('-', '').ToLowerInvariant()
            $result.ExponentHex = [BitConverter]::ToString($p.Exponent).Replace('-', '').ToLowerInvariant()
        }
        if ($moduleKey) {
            $p12 = Get-PkiMigrationPkcs12
            $result.PrivateKeySha256 = [BitConverter]::ToString($p12::KeySha256($PrivateKey)).Replace('-', '').ToLowerInvariant()
        } elseif ($Certificate.HasPrivateKey) {
            $rsaPriv = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
            if ($rsaPriv) {
                # Prefer the deterministic CNG PKCS#8 blob (works for RSACng on .NET Framework).
                try {
                    $cng = $rsaPriv.Key
                    $blob = $cng.Export([System.Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)
                    $result.PrivateKeySha256 = [BitConverter]::ToString($sha.ComputeHash($blob)).Replace('-', '').ToLowerInvariant()
                } catch {
                    try {
                        $pp = $rsaPriv.ExportParameters($true)
                        $result.PrivateKeySha256 = [BitConverter]::ToString($sha.ComputeHash($pp.D)).Replace('-', '').ToLowerInvariant()
                    } catch {
                        $result.PrivateKeySha256 = $null  # non-exportable
                    }
                }
            }
        }
    }

    $result
}
