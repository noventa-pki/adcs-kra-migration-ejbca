<#
.SYNOPSIS
    Compares two certificates/keys and reports whether the key material matches.
.DESCRIPTION
    Returns an object with PublicKeyMatch (RSA modulus+exponent), PrivateKeyMatch and CertificateMatch
    (DER SHA-256 identical). Pure function; unit-testable without a lab.

    PrivateKeyMatch says whether the private key of one side is the key of the other side:
      * both keys given (-ReferencePrivateKey, -CandidatePrivateKey: the module's key objects from
        Get-PfxKeyMaterial): the two keys are compared parameter by parameter - in managed code, no key
        object. This is the proof of a migration: the key EJBCA handed back is the source key.
      * one key given: it is proven to belong to the other side's certificate (arithmetic proof).
      * no key given, but Windows holds a private key of both certificates (a keystore the lab tools
        loaded with Windows): a challenge is signed with the one and verified with the other.
      * one Windows key: the correspondence of that key and the other certificate.
      * otherwise $null: nothing to compare.
.PARAMETER ReferenceCertificate
    The authoritative (source) certificate.
.PARAMETER CandidateCertificate
    The certificate/key to verify (e.g. the recovered key).
.PARAMETER ReferencePrivateKey
    The module's key object of the reference key (optional).
.PARAMETER CandidatePrivateKey
    The module's key object of the candidate key (optional).
.EXAMPLE
    Test-KeyMaterialMatch -ReferenceCertificate $src -CandidateCertificate $rec.Certificate -CandidatePrivateKey $rec.PrivateKey
#>
function Test-KeyMaterialMatch {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ReferenceCertificate,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$CandidateCertificate,
        $ReferencePrivateKey,
        $CandidatePrivateKey
    )

    $a = Get-RsaKeyMaterial -Certificate $ReferenceCertificate
    $b = Get-RsaKeyMaterial -Certificate $CandidateCertificate

    $publicMatch = $false
    if ($a.ModulusHex -and $b.ModulusHex) {
        $publicMatch = ($a.ModulusHex -eq $b.ModulusHex) -and ($a.ExponentHex -eq $b.ExponentHex)
    }

    $keyType = 'PkiMigration.ManagedPkcs12.RsaPrivateKey'
    $refKey = if ($ReferencePrivateKey -and $ReferencePrivateKey.GetType().FullName -eq $keyType) { $ReferencePrivateKey } else { $null }
    $candKey = if ($CandidatePrivateKey -and $CandidatePrivateKey.GetType().FullName -eq $keyType) { $CandidatePrivateKey } else { $null }
    $refWindows = [bool]$ReferenceCertificate.HasPrivateKey
    $candWindows = [bool]$CandidateCertificate.HasPrivateKey

    $privateMatch = $null
    if ($refKey -and $candKey) {
        $p12 = Get-PkiMigrationPkcs12
        $privateMatch = [bool]$p12::KeysEqual($refKey, $candKey)
    } elseif ($refKey -or $candKey) {
        # one key: it must be the key of the other side's certificate
        if ($refKey) { $privateMatch = Test-PrivateKeyCorrespondence -PrivateKey $refKey -PublicCertificate $CandidateCertificate }
        else { $privateMatch = Test-PrivateKeyCorrespondence -PrivateKey $candKey -PublicCertificate $ReferenceCertificate }
    } elseif ($refWindows -and $candWindows) {
        $forward = Test-PrivateKeyCorrespondence -PrivateCertificate $ReferenceCertificate -PublicCertificate $CandidateCertificate
        $reverse = Test-PrivateKeyCorrespondence -PrivateCertificate $CandidateCertificate -PublicCertificate $ReferenceCertificate
        if ($null -ne $forward -and $null -ne $reverse) { $privateMatch = [bool]($forward -and $reverse) }
    } elseif ($refWindows -xor $candWindows) {
        if ($refWindows) { $privateMatch = Test-PrivateKeyCorrespondence -PrivateCertificate $ReferenceCertificate -PublicCertificate $CandidateCertificate }
        else { $privateMatch = Test-PrivateKeyCorrespondence -PrivateCertificate $CandidateCertificate -PublicCertificate $ReferenceCertificate }
    }

    [pscustomobject]@{
        PublicKeyMatch   = [bool]$publicMatch
        PrivateKeyMatch  = $privateMatch
        CertificateMatch = ($a.DerSha256 -eq $b.DerSha256)
        Reference        = $a
        Candidate        = $b
    }
}
