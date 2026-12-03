<#
.SYNOPSIS
    Reads a PKCS#12 keystore in managed code and hands out its certificate and its private key as bytes.
.DESCRIPTION
    No CAPI or CNG key object is created: the keystore is decrypted in the module's own managed code
    (Private/ManagedPkcs12.cs), so nothing is written to the profile of the operator - no key
    container, no key-container file. (Windows used to get a key object for every keystore it opened
    or built.)

    What can be read: PBES2 (AES-128/192/256-CBC and 3DES with PBKDF2-HMAC-SHA-1/256/384/512) and the
    older schemes (3DES, 2DES, RC2-40/128, RC4-40/128 with the PKCS#12 KDF and SHA-1), with an HMAC
    SHA-1/224/256/384/512 MAC or none - what OpenSSL, Java, EJBCA and Windows write. One RSA private
    key, two primes, with its CRT parameters. Anything else says so.

    Either encoding of ASN.1: DER, and BER without lengths (each constructed element ended by two zero
    octets) with OCTET STRINGs in segments - the form BouncyCastle stores a keystore in, which an EJBCA
    that stores it that way answers a recovery with.

    The result's PrivateKey is the module's key object: its bytes are not a property (PowerShell would
    print them), and Clear() zeroes them - and the eight numbers the key was parsed into. Whoever called
    this clears the key when done with it.

    The result's KeySha256 is a fingerprint of the key: SHA-256 over its numbers in one canonical form,
    the same for the same key whoever encoded the keystore. It does not reveal the key, so it can be kept
    and compared when the key itself is gone (that is how a migration verifies a key).

    The password can be given as a SecureString (-SecurePassword): its text then never becomes a .NET
    string, which could not be wiped. With -Password the text is a string until the garbage collector
    takes it - good enough for the random one-time passwords the module makes, not for a password of a
    person.

    The certificate Windows must hold the key of - the TLS client certificate - is not read here:
    Resolve-ClientCertificate loads that from the store or a file.
.PARAMETER Path
    The keystore file.
.PARAMETER Bytes
    The keystore as bytes.
.PARAMETER Password
    The keystore's password, as text (an empty string for one without).
.PARAMETER SecurePassword
    The keystore's password as a SecureString (Read-Host -AsSecureString, a PasswordBox's SecurePassword).
    Give either -Password or -SecurePassword, not both.
.OUTPUTS
    Certificate (X509Certificate2, the public part only, of the certificate the key belongs to),
    PrivateKey (PkiMigration.ManagedPkcs12.RsaPrivateKey), Certificates (every certificate of the
    keystore, public part only), Schemes (how it was protected), MacVerified, KeySha256.
.EXAMPLE
    $m = Get-PfxKeyMaterial -Path .\source.pfx -Password $pw
    try { ... $m.Certificate ... $m.PrivateKey ... $m.KeySha256 ... } finally { $m.PrivateKey.Clear() }
.EXAMPLE
    $m = Get-PfxKeyMaterial -Path .\source.pfx -SecurePassword (Read-Host 'Password' -AsSecureString)
#>
function Get-PfxKeyMaterial {
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(ParameterSetName = 'Path', Mandatory)][string]$Path,
        [Parameter(ParameterSetName = 'Bytes', Mandatory)][byte[]]$Bytes,
        [Parameter(ParameterSetName = 'Path')][Parameter(ParameterSetName = 'Bytes')][AllowNull()][AllowEmptyString()][string]$Password,
        # [object]: a [SecureString] parameter would print a password that arrives as text (Assert-PkiSecureString)
        [Parameter(ParameterSetName = 'Path')][Parameter(ParameterSetName = 'Bytes')][object]$SecurePassword
    )

    $hasText = $PSBoundParameters.ContainsKey('Password')
    $hasSecure = $PSBoundParameters.ContainsKey('SecurePassword')
    if ($hasText -and $hasSecure) { throw 'Give the keystore''s password either as -Password or as -SecurePassword, not both.' }
    if (-not $hasText -and -not $hasSecure) { throw 'The keystore''s password is missing: -Password (an empty string for a keystore without one) or -SecurePassword.' }
    if ($hasSecure) { Assert-PkiSecureString -Parameter SecurePassword -Value $SecurePassword }

    $p12 = Get-PkiMigrationPkcs12
    if ($PSCmdlet.ParameterSetName -eq 'Path') {
        $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $data = [System.IO.File]::ReadAllBytes($full)
    } else {
        $data = [byte[]]$Bytes
    }
    try {
        if ($hasSecure) { $content = $p12::Read($data, $SecurePassword) }
        else { $content = $p12::Read($data, $Password) }
    } catch {
        $inner = $_.Exception.InnerException
        if (-not $inner) { $inner = $_.Exception }
        throw "The keystore could not be read: $($inner.Message)"
    }
    try {
        if ($content.Keys.Count -eq 0) { throw 'The keystore holds no private key.' }
        if ($content.Keys.Count -gt 1) { throw ("The keystore holds {0} private keys; one was expected." -f $content.Keys.Count) }
        $certIndex = $p12::CertificateOfKey($content, 0)
        if ($certIndex -lt 0) { throw 'No certificate of the keystore belongs to its private key.' }
        $certs = New-Object System.Collections.Generic.List[object]
        foreach ($c in $content.Certificates) { $certs.Add([System.Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$c.Der)) }
        $key = $content.Keys[0]
        [pscustomobject]@{
            Certificate     = $certs[$certIndex]
            PrivateKey      = $key
            Certificates    = $certs.ToArray()
            Schemes         = @($content.Schemes)
            MacVerified     = [bool]$content.MacVerified
            KeySha256       = [string]$p12::KeySha256Hex($key)
        }
    } catch {
        $content.Clear()
        throw
    }
}
