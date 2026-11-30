<#
.SYNOPSIS
    Builds a PKCS#12 containing a chosen certificate and an existing private key - in managed code, without any key object.
.DESCRIPTION
    Reproduces the EXACT artifact AD CS produced: the ORIGINAL certificate + the recovered private key.
    The recovered keystore is decrypted in the module's own managed code (Get-PfxKeyMaterial), the key is
    proven to be the original certificate's - an arithmetic proof: modulus and exponents against the
    certificate, p * q, the CRT parameters - and a new keystore is written around the original certificate,
    in memory. No certificate is imported into a store, and no CAPI or CNG key comes into existence: nothing
    is written to the operator's profile.

    Until 2026-11-25 this went through Windows: the keystore was loaded with an exportable key - which put a
    key-container file into the operator's profile for as long as the certificate contexts lived - the key was
    attached to the original certificate and exported again; and a keystore that Windows imported as a CNG key
    could not be rebuilt at all. Neither is the case now, whatever produced the keystore.

    The keystore written: PBES2, AES-256-CBC with PBKDF2-HMAC-SHA256 for the certificate and for the key,
    HMAC-SHA256 MAC - the iteration counts EJBCA 9.6.3 uses for its own (Private/ManagedPkcs12.cs, Build).
    One certificate, no chain; read by Windows, OpenSSL, Java and EJBCA alike.
.PARAMETER RecoveredPfxBytes
    The recovered keystore (certificate + private key).
.PARAMETER RecoveredPfxPassword
    Password of the recovered keystore.
.PARAMETER PrivateKey
    The key of that keystore, already read with Get-PfxKeyMaterial: the keystore is not read again. It is
    not cleared here - whoever owns it does that.
.PARAMETER OriginalCertificate
    The certificate to place in the output PKCS#12 (the key must be its key).
.PARAMETER Password
    Password for the output PKCS#12, as text.
.PARAMETER SecurePassword
    Password for the output PKCS#12 as a SecureString: its text never becomes a .NET string, which could
    not be wiped. Give either -Password or -SecurePassword, not both.
.PARAMETER OutputPfxPath
    Optional destination path for the rebuilt PKCS#12.
.OUTPUTS
    The keystore as bytes (one object).
.EXAMPLE
    $m = Get-PfxKeyMaterial -Bytes $recovered -Password $pw
    try { $bytes = New-PfxWithOriginalCertificate -PrivateKey $m.PrivateKey -OriginalCertificate $original -Password $pw } finally { $m.PrivateKey.Clear() }
#>
function New-PfxWithOriginalCertificate {
    [CmdletBinding(DefaultParameterSetName = 'Keystore')]
    [OutputType([byte[]])]
    param(
        [Parameter(ParameterSetName = 'Keystore', Mandatory)][byte[]]$RecoveredPfxBytes,
        [Parameter(ParameterSetName = 'Keystore')][AllowNull()][AllowEmptyString()][string]$RecoveredPfxPassword,
        # [object]: a [SecureString] parameter would print a password that arrives as text (Assert-PkiSecureString)
        [Parameter(ParameterSetName = 'Keystore')][object]$RecoveredPfxSecurePassword,
        [Parameter(ParameterSetName = 'Key', Mandatory)]$PrivateKey,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$OriginalCertificate,
        [AllowNull()][AllowEmptyString()][string]$Password,
        [object]$SecurePassword,
        [string]$OutputPfxPath
    )
    $hasText = $PSBoundParameters.ContainsKey('Password')
    $hasSecure = $PSBoundParameters.ContainsKey('SecurePassword')
    if ($hasText -and $hasSecure) { throw 'Give the output keystore''s password either as -Password or as -SecurePassword, not both.' }
    if (-not $hasText -and -not $hasSecure) { throw 'The output keystore''s password is missing: -Password or -SecurePassword.' }
    $hasRecText = $PSBoundParameters.ContainsKey('RecoveredPfxPassword')
    $hasRecSecure = $PSBoundParameters.ContainsKey('RecoveredPfxSecurePassword')
    if ($PSCmdlet.ParameterSetName -eq 'Keystore' -and $hasRecText -eq $hasRecSecure) { throw 'Give the recovered keystore''s password either as -RecoveredPfxPassword or as -RecoveredPfxSecurePassword.' }
    if ($hasRecSecure) { Assert-PkiSecureString -Parameter RecoveredPfxSecurePassword -Value $RecoveredPfxSecurePassword }
    # The keystore built here is handed out (or written to disk): it must not open without a password
    if (($hasText -and [string]::IsNullOrEmpty($Password)) -or ($hasSecure -and $SecurePassword.Length -lt 1)) {
        throw 'The output keystore''s password is empty: the keystore would open without a password. Give a password, or a random one (New-PkiMigrationRunPassword).'
    }
    if ($hasSecure) { Assert-PkiSecureString -Parameter SecurePassword -Value $SecurePassword }
    if ($OutputPfxPath) { $OutputPfxPath = ConvertTo-PkiFullPath $OutputPfxPath }

    $p12 = Get-PkiMigrationPkcs12
    $material = $null
    $key = $null
    try {
        if ($PSCmdlet.ParameterSetName -eq 'Keystore') {
            if ($hasRecSecure) { $material = Get-PfxKeyMaterial -Bytes $RecoveredPfxBytes -SecurePassword $RecoveredPfxSecurePassword }
            else { $material = Get-PfxKeyMaterial -Bytes $RecoveredPfxBytes -Password $RecoveredPfxPassword }
            $key = $material.PrivateKey
        } else {
            $key = $PrivateKey
            if (-not $key -or $key.GetType().FullName -ne 'PkiMigration.ManagedPkcs12.RsaPrivateKey') {
                throw 'PrivateKey must be the PrivateKey of Get-PfxKeyMaterial (the module''s own key object).'
            }
        }
        if ($key.IsCleared) { throw 'The private key was cleared; it cannot build a keystore.' }
        $certDer = [byte[]]$OriginalCertificate.RawData
        # Said plainly when the key is not this certificate's - in words, with the reason.
        $why = $p12::VerifyKeyMatchesCertificate($certDer, $key)
        if ($why) { throw "The recovered private key does not belong to the original certificate ($why)." }
        # The name a certificate store shows for the key: the common name of the certificate.
        $cn = [regex]::Match($OriginalCertificate.Subject, '(?:^|,\s*)CN=([^,]+)')
        $friendlyName = if ($cn.Success) { $cn.Groups[1].Value.Trim() } else { [string]$OriginalCertificate.Subject }
        if ($hasSecure) { $bytes = [byte[]]$p12::Build($certDer, $key, $SecurePassword, $friendlyName) }
        else { $bytes = [byte[]]$p12::Build($certDer, $key, $Password, $friendlyName) }
    } finally {
        if ($material) { $material.PrivateKey.Clear() }            # the key read here is not needed any more
    }
    if ($OutputPfxPath) { [System.IO.File]::WriteAllBytes($OutputPfxPath, $bytes) }
    return , $bytes
}
