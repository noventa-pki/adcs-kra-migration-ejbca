<#
.SYNOPSIS
    Recovers an archived key from EJBCA as a PKCS#12 (SOAP): with the ORIGINAL certificate, and never leaving a certificate of EJBCA's own usable.
.DESCRIPTION
    Two modes (both over SOAP - no CLI JVM):
      * Two-step: the caller marks the certificate (Set-EjbcaKeyRecoveryState) then this function calls
        `pkcs12Req(username, password, hardTokenSN, keySpec, keyAlg)`.
      * Single call: pass -SingleCallEnroll with -SerialNumber/-IssuerDn and this calls
        `keyRecoverEnroll(username, certSNinHex, issuerDN, password, hardTokenSN)` which marks AND
        recovers in one atomic operation (the end-entity password must already be set).

    What EJBCA puts around the recovered key depends on the end entity's profile:
      * "Reuse old certificate" off (the default): EJBCA issues a certificate of its own. It is a by-product
        nobody should use, so this function REVOKES it right away (revokeCert, then checkRevokationStatus);
        -KeepIssuedCertificate leaves it valid on request. A revocation EJBCA refuses is an error of this
        function: the key counts as not recovered and no keystore is written, and the error names the
        certificate that is still valid (also in its Data, as IssuedSerial and IssuedIssuer).
      * "Reuse old certificate" on: EJBCA hands the ORIGINAL certificate back with the key and issues
        nothing. Then nothing is revoked either (NoCertificateIssued = $true). EJBCA does this only when
        its CA is the CA that signed the original certificate; with a placeholder CA (the source CA's DN,
        another key) it refuses the recovery, and the error says so (Data: EjbcaRefusedReuse).
    (Both on EJBCA Community Edition 9.6.3, verified 2026-11-25.)

    The certificate that is revoked is read from the keystore EJBCA answers, and it is never the original:
    the keystore's certificate is compared with what is known of the original - -SerialNumber, or
    -ReferenceCertificate - and when neither is given, with the certificates the end entity had BEFORE
    the recovery. A certificate that was there before is never revoked. When it cannot be told (no serial,
    no reference, and EJBCA did not list the end entity's certificates), nothing is revoked and nothing is
    handed out.

    With -ReuseOriginalCertificate the keystore handed out is rebuilt with the key and the ORIGINAL
    certificate only (the one EJBCA answered with, or the original fetched byte-identical from EJBCA via
    findCerts) - exactly the artifact AD CS produced. The original must be on the end entity: asked for and
    not found, the recovery fails. The key is never handed out with a certificate of EJBCA's own in place
    of the original.

    The source CA's key is never needed for any of this: with a placeholder CA on EJBCA, keep "Reuse old
    certificate" off, and every recovery issues (and revokes) a certificate of EJBCA's own.
.PARAMETER Username
    End-entity username.
.PARAMETER Password
    End-entity password: sent to EJBCA for the recovery, and the password of the keystore EJBCA answers
    with. A one-time value - every recovery uses it up; the end entity is locked afterwards with another.
    Without -KeystorePassword it also protects the rebuilt keystore.
.PARAMETER KeystorePassword
    The password of the rebuilt keystore (with -ReuseOriginalCertificate), as a SecureString: a password
    of a person, whose text never becomes a .NET string and never leaves this computer - EJBCA is given
    -Password. Without it the rebuilt keystore is protected with -Password.
.PARAMETER BaseUri
    EJBCA base URI.
.PARAMETER ClientCertificate
    Client certificate (with private key) authorised for the EJBCA WS.
.PARAMETER SingleCallEnroll
    Use keyRecoverEnroll (mark+recover in one SOAP call). Requires -SerialNumber and -IssuerDn.
.PARAMETER SerialNumber
    Certificate serial number (hex) of the certificate whose key is recovered - for -SingleCallEnroll,
    and to tell the keystore's certificate from that one.
.PARAMETER IssuerDn
    Issuer DN - for -SingleCallEnroll.
.PARAMETER OutputPfxPath
    Optional path to persist the recovered PKCS#12.
.PARAMETER ReuseOriginalCertificate
    Rebuild the PKCS#12 with the ORIGINAL certificate and the key, nothing else.
.PARAMETER KeyOnly
    Nothing is handed out, so no keystore is built for it: the result carries the key EJBCA answered with and,
    with -ReuseOriginalCertificate, the original certificate as EJBCA holds it (looked up as always). The
    rebuild of the keystore and its read-back, about 0.4 s, are left out. KeystoreBytes is $null. A migration
    that delivers no keystore verifies its keys with this. Not with -OutputPfxPath.
.PARAMETER ReferenceCertificate
    The original certificate: used with -ReuseOriginalCertificate (matched by DER SHA-256) and to tell
    the keystore's certificate from the original.
.PARAMETER KeepIssuedCertificate
    Leave the certificate EJBCA issues for this recovery valid (default: revoke it).
.PARAMETER RevocationReason
    The CRL reason used for that revocation (default 0, Unspecified).
.OUTPUTS
    Username, KeystoreBytes ($null with -KeyOnly), Length, PfxPath, Certificate (X509Certificate2, the public
    part of the one in the returned keystore), PrivateKey (the recovered key: the module's key object -
    ToPkcs8() gives its
    bytes, Clear() zeroes them; the caller clears it when done), IssuedCertificate (the certificate EJBCA
    issued for this recovery, $null when it issued none),
    IssuedCertificateSerial, IssuedCertificateRevoked, IssuedCertificateKept, NoCertificateIssued
    (EJBCA handed the original back and issued nothing), OriginalCertificateReused, SingleCall, HttpStatus,
    KeySha256 (a fingerprint of the recovered key: SHA-256 over the key's numbers, lower-case hex. It does not
    reveal the key - a run keeps it, or compares it with the fingerprint of the key that was imported).
.EXAMPLE
    Get-EjbcaRecoveredKey -Username mig-1 -Password 'p' -BaseUri https://ejbca -ClientCertificate $c `
        -AllowUntrustedCertificate -SingleCallEnroll -SerialNumber $s -IssuerDn $dn `
        -ReuseOriginalCertificate -ReferenceCertificate $src -OutputPfxPath .\1.pfx
.EXAMPLE
    $secure = Read-Host 'Password of the keystore' -AsSecureString
    Get-EjbcaRecoveredKey -Username mig-1 -Password (New-PkiMigrationRunPassword) -KeystorePassword $secure -BaseUri https://ejbca -ClientCertificate $c `
        -AllowUntrustedCertificate -SingleCallEnroll -SerialNumber $s -IssuerDn $dn -ReuseOriginalCertificate -OutputPfxPath .\1.pfx
#>
function Get-EjbcaRecoveredKey {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$Username,
        [Parameter(Mandatory)][string]$Password,
        # [object]: a [SecureString] parameter would print a password that arrives as text (Assert-PkiSecureString)
        [object]$KeystorePassword,
        [Parameter(Mandatory)][string]$BaseUri,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [switch]$SingleCallEnroll,
        [string]$SerialNumber,
        [string]$IssuerDn,
        [int]$KeySize = 2048,
        [string]$KeyAlg = 'RSA',
        [string]$OutputPfxPath,
        [switch]$ReuseOriginalCertificate,
        [switch]$KeyOnly,
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$ReferenceCertificate,
        [switch]$KeepIssuedCertificate,
        [ValidateSet(0, 1, 2, 3, 4, 5, 6, 8, 9, 10)][int]$RevocationReason = 0,
        [switch]$AllowUntrustedCertificate,
        [int]$TimeoutSeconds = 60
    )
    if ($KeyOnly -and $OutputPfxPath) { throw '-KeyOnly hands out no keystore: it cannot be given with -OutputPfxPath.' }
    # $null is "not given" (the bulk script names the parameter with $null when the operator gave no password)
    if ($null -ne $KeystorePassword) { Assert-PkiSecureString -Parameter KeystorePassword -Value $KeystorePassword }
    # the keystore is written with a .NET call: a relative path is from the PowerShell location, as everywhere else
    if ($OutputPfxPath) { $OutputPfxPath = ConvertTo-PkiFullPath $OutputPfxPath }
    $soap = @{ BaseUri = $BaseUri; ClientCertificate = $ClientCertificate; AllowUntrustedCertificate = $AllowUntrustedCertificate; TimeoutSeconds = $TimeoutSeconds }
    # EJBCA compares serial numbers without their leading zeros
    $hex = { param([string]$s) ([string]$s -replace '[^0-9A-Fa-f]', '').TrimStart('0').ToUpperInvariant() }

    # Without a serial and a reference the keystore's certificate is told from the original by age: was it
    # on the end entity before the recovery? So the end entity's certificates are listed first. Only a
    # list with at least one certificate tells anything (the original must be on it); otherwise it is
    # not told, and then nothing is revoked - see below.
    $listedBefore = $false
    $knownBefore = @()
    if (-not $SerialNumber -and -not $ReferenceCertificate) {
        try {
            $knownBefore = @((Get-EjbcaEndEntityCertificate -Username $Username @soap).Certificates | ForEach-Object { [string]$_.SerialNumber })
            $listedBefore = (@($knownBefore).Count -gt 0)
        } catch { $knownBefore = @(); $listedBefore = $false }
    }

    $useEnroll = $SingleCallEnroll -and $SerialNumber -and $IssuerDn
    if ($useEnroll) {
        $body = "<ws:keyRecoverEnroll><arg0>$(ConvertTo-SoapXmlText $Username)</arg0><arg1>$(ConvertTo-SoapXmlText $SerialNumber)</arg1><arg2>$(ConvertTo-SoapXmlText $IssuerDn)</arg2><arg3>$(ConvertTo-SoapXmlText $Password)</arg3><arg4>NULL</arg4></ws:keyRecoverEnroll>"
    } else {
        $body = "<ws:pkcs12Req><arg0>$(ConvertTo-SoapXmlText $Username)</arg0><arg1>$(ConvertTo-SoapXmlText $Password)</arg1><arg2>NULL</arg2><arg3>$KeySize</arg3><arg4>$(ConvertTo-SoapXmlText $KeyAlg)</arg4></ws:pkcs12Req>"
    }
    $r = Invoke-EjbcaSoap -Body $body @soap

    if ($r.Content -match '<faultstring>(.*?)</faultstring>') {
        $fault = $Matches[1]
        if ($fault -match 'does not verify using CA-certificate') {
            $e = New-Object System.InvalidOperationException("EJBCA refused the recovery of '$Username' and issued nothing: it tried to hand the original certificate back (the end entity's profile has 'Reuse old certificate' on) but could not verify that certificate with the CA $(if ($IssuerDn) { "'$IssuerDn'" } else { 'of that DN' }) - which is what a placeholder CA is: the source CA's DN, another key. Give the end entity a profile without 'Reuse old certificate' (for one: Set-EjbcaEndEntityPassword -EeProfile), or import the issuing CA into EJBCA with its key. EJBCA left the end entity in the state 'generated'. ($fault)")
            $e.Data['EjbcaRefusedReuse'] = $true
            throw $e
        }
        throw "EJBCA recovery fault: $fault"
    }
    if ($r.Content -notmatch '<keystoreData>(.*?)</keystoreData>') {
        throw "EJBCA recovery returned no keystoreData. Response: $($r.Content)"
    }

    $bytes = ConvertFrom-DoubleBase64 -Text $Matches[1]
    # Read in managed code (Get-PfxKeyMaterial): no key object for the recovered key. The key travels with
    # the result as the module's key object; on every way out that hands out nothing it is cleared.
    $material = Get-PfxKeyMaterial -Bytes $bytes -Password $Password
    $certificate = $material.Certificate

    # Is the certificate in the keystore the original (or another one the end entity had before), i.e. did
    # EJBCA issue nothing? That one is never revoked.
    $returnedOriginal = $false
    $keystoreSerial = [string]$certificate.SerialNumber
    if ($SerialNumber -and ((& $hex $keystoreSerial) -ne '') -and ((& $hex $keystoreSerial) -eq (& $hex $SerialNumber))) {
        $returnedOriginal = $true
    } elseif ($ReferenceCertificate -and ($ReferenceCertificate.Thumbprint -eq $certificate.Thumbprint)) {
        $returnedOriginal = $true
    } elseif ($listedBefore) {
        foreach ($s in $knownBefore) {
            if ((& $hex $keystoreSerial) -ne '' -and ((& $hex $keystoreSerial) -eq (& $hex $s))) { $returnedOriginal = $true; break }
        }
    }
    # Not told: nothing says whether the keystore's certificate is the original or one EJBCA issued.
    if (-not ($returnedOriginal -or $SerialNumber -or $ReferenceCertificate -or $listedBefore)) {
        $e = New-Object System.InvalidOperationException("The certificate in the keystore EJBCA answered for '$Username' ($keystoreSerial) cannot be told from the original: no -SerialNumber and no -ReferenceCertificate were given, and EJBCA listed no certificate of the end entity before the recovery. Nothing was revoked and no keystore is handed out: the original certificate is never revoked.")
        $e.Data['OriginalReturned'] = $true
        $e.Data['KeystoreCertificateSerial'] = $keystoreSerial
        $e.Data['KeystoreCertificateIssuer'] = [string]$certificate.Issuer
        $material.PrivateKey.Clear()
        throw $e
    }

    # The certificate EJBCA issued for this recovery (a by-product nobody should use), or none
    $issued = $null
    $issuedSerial = $null
    $issuedIssuer = $null
    $issuedRevoked = $false
    if (-not $returnedOriginal) {
        $issued = $certificate
        $issuedSerial = $keystoreSerial
        $issuedIssuer = [string]$issued.Issuer
    }

    # First, before anything is done with the keystore: whatever happens to the rebuild below, the
    # certificate EJBCA issued must not stay usable.
    if ($issued -and -not $KeepIssuedCertificate) {
        try {
            $null = Revoke-EjbcaCertificate -SerialNumber $issuedSerial -IssuerDn $issuedIssuer -Reason $RevocationReason `
                -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
                -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
            $issuedRevoked = $true
        } catch {
            $e = New-Object System.InvalidOperationException(
                "The certificate EJBCA issued for the recovery ($issuedSerial) could not be revoked, so it stays valid until it is: $($_.Exception.Message)",
                $_.Exception)
            $e.Data['IssuedSerial'] = $issuedSerial
            $e.Data['IssuedIssuer'] = $issuedIssuer
            $material.PrivateKey.Clear()
            throw $e
        }
    }

    $reused = $false
    if ($ReuseOriginalCertificate) {
        $original = $certificate           # handed back by EJBCA itself: nothing to look up
        $lookupError = $null
        if (-not $returnedOriginal) {
            try {
                $ee = Get-EjbcaEndEntityCertificate -Username $Username @soap
                if ($ReferenceCertificate) {
                    $refSha = (Get-RsaKeyMaterial -Certificate $ReferenceCertificate).DerSha256
                    $original = $ee.Certificates | Where-Object { (Get-RsaKeyMaterial -Certificate $_).DerSha256 -eq $refSha } | Select-Object -First 1
                }
                if (-not $original) {
                    $newSha = (Get-RsaKeyMaterial -Certificate $certificate).DerSha256
                    $original = $ee.Certificates | Where-Object { (Get-RsaKeyMaterial -Certificate $_).DerSha256 -ne $newSha } | Select-Object -First 1
                }
            } catch { $lookupError = $_.Exception }
        }
        if ($lookupError -or -not $original) {
            $fate = if ($issuedRevoked) { "the certificate EJBCA issued for the recovery ($issuedSerial) was revoked" }
                    elseif ($KeepIssuedCertificate) { "the certificate EJBCA issued for the recovery ($issuedSerial) is left valid, as asked (-KeepIssuedCertificate)" }
                    else { "the certificate EJBCA issued for the recovery ($issuedSerial) could not be revoked, so it stays valid until it is" }
            $why = if ($lookupError) { "The original certificate could not be looked up on the end entity '$Username' ($($lookupError.Message))" }
                   else { "The original certificate is not on the end entity '$Username' in EJBCA" }
            $e = New-Object System.InvalidOperationException("$why, so no keystore with it can be made: $fate. Nothing is handed out.", $lookupError)
            $e.Data['OriginalMissing'] = $true
            if ($issued) {
                $e.Data['IssuedSerial'] = $issuedSerial
                $e.Data['IssuedIssuer'] = $issuedIssuer
                $e.Data['IssuedRevoked'] = $issuedRevoked
            }
            $material.PrivateKey.Clear()
            throw $e
        }
        $reused = $true
        if ($KeyOnly) {
            # Nothing is handed out: the key EJBCA answered with, and the original certificate as EJBCA holds it.
            $certificate = $original
        } else {
            # No temp file: the rebuilt keystore is returned as bytes and only written to disk when the
            # caller asked for a path. (This used to drop a private-key PKCS#12 in %TEMP% per key.) Built in
            # managed code around the original certificate and the key just read.
            try {
                if ($KeystorePassword) { $bytes = New-PfxWithOriginalCertificate -PrivateKey $material.PrivateKey -OriginalCertificate $original -SecurePassword $KeystorePassword }
                else { $bytes = New-PfxWithOriginalCertificate -PrivateKey $material.PrivateKey -OriginalCertificate $original -Password $Password }
            } catch {
                # EJBCA has issued a certificate by now (it is in the keystore it answered), and it has
                # been revoked above unless the caller asked to keep it. Whoever has to deal with it must
                # know which one: the error carries its serial number and issuer.
                $e = New-Object System.InvalidOperationException("The keystore EJBCA answered could not be rebuilt with the original certificate: $($_.Exception.Message)", $_.Exception)
                if ($issued) {
                    $e.Data['IssuedSerial'] = $issuedSerial
                    $e.Data['IssuedIssuer'] = $issuedIssuer
                    $e.Data['IssuedRevoked'] = $issuedRevoked
                }
                $material.PrivateKey.Clear()
                throw $e
            }
            # and read back, so that what is handed out is a keystore this module reads: the original
            # certificate, and the key
            if ($KeystorePassword) { $rebuilt = Get-PfxKeyMaterial -Bytes $bytes -SecurePassword $KeystorePassword }
            else { $rebuilt = Get-PfxKeyMaterial -Bytes $bytes -Password $Password }
            $material.PrivateKey.Clear()
            $material = $rebuilt
            $certificate = $material.Certificate
        }
    }

    if ($OutputPfxPath) { [System.IO.File]::WriteAllBytes($OutputPfxPath, $bytes) }

    [pscustomobject]@{
        Username                  = $Username
        KeystoreBytes             = if ($KeyOnly) { $null } else { $bytes }
        Length                    = if ($KeyOnly) { 0 } else { $bytes.Length }
        PfxPath                   = if ($OutputPfxPath) { (Resolve-Path -LiteralPath $OutputPfxPath).Path } else { $null }
        Certificate               = $certificate
        # the recovered key, as the module's key object (the bytes are not a property: ToPkcs8() gives them,
        # Clear() zeroes them). The caller clears it when done with it.
        PrivateKey                = $material.PrivateKey
        # the key's fingerprint: it does not reveal the key, so it can be kept and compared
        KeySha256                 = [string](& (Get-Module PkiMigration) { param($k) (Get-PkiMigrationPkcs12)::KeySha256Hex($k) } $material.PrivateKey)
        IssuedCertificate         = $issued
        IssuedCertificateSerial   = $issuedSerial
        IssuedCertificateRevoked  = if ($issued) { $issuedRevoked } else { $null }
        IssuedCertificateKept     = [bool]($issued -and $KeepIssuedCertificate)
        NoCertificateIssued       = [bool]$returnedOriginal
        OriginalCertificateReused = $reused
        SingleCall                = [bool]$useEnroll
        HttpStatus                = $r.StatusCode
    }
}
