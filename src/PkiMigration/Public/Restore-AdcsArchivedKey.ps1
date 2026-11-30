<#
.SYNOPSIS
    Decrypts a key-recovery blob into a PKCS#12 using the KRA certificate/private key.
.DESCRIPTION
    Key-recovery-agent role. Replaces `certutil -RecoverKey` with the documented CryptoAPI:

      1. decode the outer signed PKCS #7 (CryptMsgOpenToDecode) and take its inner content
         (CMSG_CONTENT_PARAM) - the enveloped PKCS #7 encrypted to the KRA certificate;
      2. decrypt it (CryptDecryptMessage) with the KRA private key found through the KRA certificate;
      3. the plaintext is a CAPI PRIVATEKEYBLOB; the module's managed code turns it into a PKCS#8 key in
         memory, picks the user certificate carried in the blob that the key belongs to, and writes a
         PKCS#12 around both (Private/ManagedPkcs12.cs). No CAPI or CNG key object is created for it:
         no key container, no key-container file in the profile.

    Where Windows looks for the KRA certificate: in a certificate store in memory that holds the KRA
    certificates, once per session (Get-PkiKraDecryptStore) - not in the operator's whole "My" store,
    which would be opened for every key (118 ms a key with a thousand certificates in it, measured in
    the lab; 4 ms with the store in memory). The store in memory holds copies of the certificates with
    their link to the private key, not the private keys.

    The executing account must hold the KRA certificate and its private key.

    The recovery blob can be supplied as a path (-RecoveryBlobPath), an in-memory string
    (-RecoveryBlobText) or DER bytes (-RecoveryBlobBytes). The rebuilt PKCS#12 is returned in
    .PfxBytes and is only written to disk when -OutputPfxPath is supplied - so a bytes-only
    (no-staging) pipeline can keep key material in memory. .Certificate is the public part of the
    certificate the keystore holds; the key is in .PfxBytes (Get-PfxKeyMaterial reads it).

    IMPORTANT - multiple / expired KRA certificates: a KRA host often holds SEVERAL KRA certificates
    (one per KRA generation / key rotation) and some may be EXPIRED. Expired KRA certificates are
    still REQUIRED to decrypt blobs that were encrypted to them. The decryption store search selects
    the KRA private key matching the blob's recipient, so ALL historical KRA certificates (valid and
    expired) must remain present in the store. This function enumerates the available KRA
    certificates (including expired) for the audit trail.
.PARAMETER RecoveryBlobPath
    Path to the .rec blob produced by Get-AdcsArchivedKey.
.PARAMETER RecoveryBlobText
    The recovery blob as text (PEM or base64), e.g. Get-AdcsArchivedKey -PassThru .RawOutput.
.PARAMETER RecoveryBlobBytes
    The recovery blob as DER bytes.
.PARAMETER OutputPfxPath
    Optional. When given, the rebuilt PKCS#12 is written here; when omitted nothing is written to disk.
.PARAMETER PfxPassword
    Password to protect the recovered PKCS#12, as text. A keystore that only travels through memory to
    EJBCA (the import) gets a random one-time password, for which this is right; for a password of a
    person there is -SecurePassword.
.PARAMETER SecurePassword
    The password as a SecureString (Read-Host -AsSecureString): its text never becomes a .NET string,
    which could not be wiped. Give either -PfxPassword or -SecurePassword, not both. Neither may be empty:
    the keystore written here holds a private key, and one that opens without a password is refused.
.PARAMETER StoreLocation
    Certificate store to look for KRA certificates in (default CurrentUser).
.PARAMETER KraCertificates
    Optional: the KRA certificates of that store as Get-AdcsKeyRecoveryAgentCertificate lists them, when the
    caller has listed them already (a run that recovers many keys lists them once). Without it the certificate
    store is walked here, for every call. The list is for the audit trail (.KraCertificates), for the warning
    when there is none, and for the store in memory the decryption uses (by their thumbprints).
.PARAMETER ForRestImport
    The keystore only travels through memory to EJBCA's REST import, protected with a random password, and
    never becomes a file: it is written with OpenSSL's default iteration counts (2,048) instead of EJBCA's
    (51,200 and 102,400). Building and reading it costs about 10 ms instead of about 200 ms. EJBCA takes
    either (verified on EJBCA CE 9.6.3). Not with -OutputPfxPath: a keystore on disk keeps EJBCA's counts,
    and so does one that a password of a person protects - the iteration count is what makes guessing such a
    password slow for whoever gets hold of the keystore.
.OUTPUTS
    PfxBytes (the keystore), Certificate (the public part of the certificate it holds), SerialNumber,
    EncryptionIterations and MacIterations (how the keystore is protected), KraCertificates (audit), and
    KeySha256: a fingerprint of the recovered key that does not reveal it - SHA-256 over the key's numbers,
    the same for the same key whoever encodes it. A run keeps the fingerprint and lets the keystore go:
    the key EJBCA hands back later is verified against it.
.EXAMPLE
    Restore-AdcsArchivedKey -RecoveryBlobPath .\R\x.rec -OutputPfxPath .\R\x.pfx -PfxPassword 'example-password'
.EXAMPLE
    $r = Restore-AdcsArchivedKey -RecoveryBlobText $blob.RawOutput -PfxPassword 'example-password'   # no file
.EXAMPLE
    $r = Restore-AdcsArchivedKey -RecoveryBlobText $blob.RawOutput -PfxPassword (New-PkiMigrationRunPassword) -ForRestImport   # for the REST import
.EXAMPLE
    $r = Restore-AdcsArchivedKey -RecoveryBlobText $blob.RawOutput -SecurePassword (Read-Host 'Keystore password' -AsSecureString) -OutputPfxPath .\R\x.pfx
#>
function Restore-AdcsArchivedKey {
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(ParameterSetName = 'Path', Mandatory)][string]$RecoveryBlobPath,
        [Parameter(ParameterSetName = 'Text', Mandatory)][string]$RecoveryBlobText,
        [Parameter(ParameterSetName = 'Bytes', Mandatory)][byte[]]$RecoveryBlobBytes,
        [string]$OutputPfxPath,
        [AllowNull()][AllowEmptyString()][string]$PfxPassword,
        # [object]: a [SecureString] parameter would print a password that arrives as text (Assert-PkiSecureString)
        [object]$SecurePassword,
        [System.Security.Cryptography.X509Certificates.StoreLocation]$StoreLocation = 'CurrentUser',
        [object[]]$KraCertificates,
        [switch]$ForRestImport,
        # Accepted for backward compatibility; unused (captured by the native CryptoAPI path).
        [string]$CertUtilPath = 'certutil',
        [int]$TimeoutSeconds = 300
    )
    if ($ForRestImport -and $OutputPfxPath) { throw '-ForRestImport is for a keystore that never becomes a file: it cannot be given with -OutputPfxPath.' }
    $hasText = $PSBoundParameters.ContainsKey('PfxPassword')
    $hasSecure = $PSBoundParameters.ContainsKey('SecurePassword')
    if ($hasText -and $hasSecure) { throw 'Give the keystore password either as -PfxPassword or as -SecurePassword, not both.' }
    if (-not $hasText -and -not $hasSecure) { throw 'The keystore password is missing: -PfxPassword or -SecurePassword.' }
    # The keystore written here holds a private key, so its password must be a real one: an empty password
    # (text, $null, an empty SecureString) is refused - the keystore would open without one - and so is text
    # given as -SecurePassword, without being repeated.
    if (($hasText -and [string]::IsNullOrEmpty($PfxPassword)) -or ($hasSecure -and $SecurePassword.Length -lt 1)) {
        throw 'The keystore password is empty: the keystore would open without a password. Give a password, or a random one (New-PkiMigrationRunPassword). Nothing was written.'
    }
    if ($hasSecure) { Assert-PkiSecureString -Parameter SecurePassword -Value $SecurePassword }
    # Both are read or written with .NET calls: a relative path is from the PowerShell location
    if ($RecoveryBlobPath) { $RecoveryBlobPath = ConvertTo-PkiFullPath $RecoveryBlobPath }
    if ($OutputPfxPath) { $OutputPfxPath = ConvertTo-PkiFullPath $OutputPfxPath }

    # --- resolve the recovery blob to DER (no file needed in Text/Bytes mode) --
    switch ($PSCmdlet.ParameterSetName) {
        'Bytes' { $der = $RecoveryBlobBytes }
        'Text' {
            $t = $RecoveryBlobText
            $der = if ($t -match '-----BEGIN') {
                [Convert]::FromBase64String((($t -replace '-----[^-]+-----', '') -replace '\s', ''))
            } else {
                [Convert]::FromBase64String(($t -replace '\s', ''))
            }
        }
        default {
            if (-not (Test-Path -LiteralPath $RecoveryBlobPath)) { throw "Recovery blob '$RecoveryBlobPath' not found." }
            $text = [System.IO.File]::ReadAllText($RecoveryBlobPath)
            $der = if ($text -match '-----BEGIN') {
                [Convert]::FromBase64String((($text -replace '-----[^-]+-----', '') -replace '\s', ''))
            } else {
                [System.IO.File]::ReadAllBytes($RecoveryBlobPath)
            }
        }
    }
    if (-not $der) { throw 'No recovery blob content supplied.' }

    # The KRA certificates (expired included), for the audit trail and the warning. Walking the certificate store
    # is the most expensive part of a recovery on a profile that holds many certificates (measured in the lab:
    # about 0.45 s per call with a thousand certificates in "My"), so a caller that recovers many keys lists them
    # once and hands the list in.
    if ($KraCertificates) { $kraCerts = @($KraCertificates) }
    else { $kraCerts = @(Get-AdcsKeyRecoveryAgentCertificate -StoreLocation $StoreLocation) }
    if ($kraCerts.Count -eq 0) {
        Write-Warning "No Key Recovery Agent certificate found in Cert:\$StoreLocation\My. A KRA certificate (valid or expired) with its private key must be present to decrypt the blob."
    }

    $native = Get-PkiMigrationNative
    $machineKeys = ($StoreLocation -eq 'LocalMachine')

    $enveloped = $native::InnerEnveloped($der)
    if (-not $enveloped) { throw 'Recovery blob is not a signed PKCS #7 message.' }

    # Where Windows looks for the KRA certificate: in a store in memory that holds the KRA certificates, once per
    # session (Get-PkiKraDecryptStore) - against the operator's store it would open that store for every key.
    # Without one (no KRA certificate known, none of them in the store): the operator's store itself, as for a
    # single key. A decryption that fails is tried once more with the store in memory built anew: the KRA
    # certificate, or its private key, may have been added since it was built.
    $thumbprints = @($kraCerts | Where-Object { $_ } | ForEach-Object { [string]$_.Thumbprint })
    $keyBlob = $null
    $decryptError = $null
    for ($attempt = 1; $attempt -le 2 -and -not $keyBlob; $attempt++) {
        $kraStore = $null
        try {
            $kraStore = Get-PkiKraDecryptStore -Location $StoreLocation -Thumbprints $thumbprints -Fresh:($attempt -eq 2)
            if ($kraStore) { $keyBlob = $native::DecryptEnvelopedIn($enveloped, $kraStore.DangerousGetHandle()) }
            else { $keyBlob = $native::DecryptEnveloped($enveloped, $machineKeys) }
        } catch {
            $decryptError = $_.Exception.Message
            if (-not $kraStore) { break }              # the operator's store itself was searched: a second time would fail alike
        }
    }
    if (-not $keyBlob) { throw "Could not decrypt the recovery blob (is the matching KRA certificate present, even if expired?): $decryptError" }

    # The plaintext is a CAPI PRIVATEKEYBLOB. It becomes a PKCS#8 key in memory (no key object, no key
    # container), and the keystore is written in managed code around the certificate of the blob that the
    # key belongs to - which is the arithmetic proof, not an export that happens to succeed. The key is
    # cleared as soon as the keystore is built; whoever needs it reads the keystore (Get-PfxKeyMaterial).
    $p12 = Get-PkiMigrationPkcs12
    $key = $p12::RsaPrivateFromCapiBlob([byte[]]$keyBlob)
    [Array]::Clear($keyBlob, 0, $keyBlob.Length)
    $count = $native::CertCount($der)
    $encryptionIterations = if ($ForRestImport) { [int]$p12::OpenSslIterations } else { [int]$p12::EjbcaEncryptionIterations }
    $macIterations = if ($ForRestImport) { [int]$p12::OpenSslIterations } else { [int]$p12::EjbcaMacIterations }
    $pfxBytes = $null
    $certificateDer = $null
    $keySha256 = $null
    $lastError = $null
    try {
        for ($i = 0; $i -lt $count; $i++) {
            $certBytes = $native::Cert($der, $i)
            if (-not $certBytes) { continue }
            $why = $p12::VerifyKeyMatchesCertificate([byte[]]$certBytes, $key)
            if (-not $why) { $certificateDer = [byte[]]$certBytes; $lastError = $null; break }
            $lastError = $why
        }
        if (-not $certificateDer) {
            throw "Could not rebuild a PKCS#12: no certificate in the recovery blob belongs to the recovered private key. $lastError"
        }
        # the key's fingerprint, taken while the key is here: a run keeps it and lets the keystore go
        $keySha256 = [string]$p12::KeySha256Hex($key)
        if ($hasSecure) { $pfxBytes = [byte[]]$p12::Build($certificateDer, $key, $SecurePassword, $null, $encryptionIterations, $macIterations) }
        else { $pfxBytes = [byte[]]$p12::Build($certificateDer, $key, $PfxPassword, $null, $encryptionIterations, $macIterations) }
    } finally {
        $key.Clear()
    }

    # The certificate of the rebuilt keystore (its public part; the key stays in the keystore).
    $certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($certificateDer)

    # Only touch the filesystem if the caller asked for a file.
    $path = $null
    if ($OutputPfxPath) {
        if (Test-Path -LiteralPath $OutputPfxPath) { Remove-Item -LiteralPath $OutputPfxPath -Force }
        [System.IO.File]::WriteAllBytes($OutputPfxPath, $pfxBytes)
        $path = (Resolve-Path -LiteralPath $OutputPfxPath).Path
    }

    [pscustomobject]@{
        Path            = $path
        Length          = $pfxBytes.Length
        PfxBytes        = $pfxBytes
        Certificate     = $certificate
        SerialNumber    = $certificate.SerialNumber
        KeySha256       = $keySha256
        # how the keystore is protected (the iteration counts it was built with)
        EncryptionIterations = $encryptionIterations
        MacIterations        = $macIterations
        KraCertificates = $kraCerts   # audit: all KRA certs considered (incl. expired)
        RawOutput       = ''
    }
}
