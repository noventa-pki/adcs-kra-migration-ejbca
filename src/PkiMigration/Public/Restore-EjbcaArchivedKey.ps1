<#
.SYNOPSIS
    Recovers one archived key from EJBCA into a PKCS#12 that holds the ORIGINAL certificate and nothing else.
.DESCRIPTION
    For one end entity and one of its original certificates (the AD CS certificate the migration
    brought over), all over SOAP:

      resolve      The certificate is read from EJBCA (getCertificate). It must be one of the end
                   entity's certificates and not revoked.
      setpassword  The end entity is given a fresh random password: a recovery consumes it. It is not
                   the password of the keystore: that one never leaves this computer.
      recover      keyRecoverEnroll for that certificate. EJBCA answers a keystore with the key, wrapped
                   in a NEW certificate of its own; the module rebuilds the keystore so that it holds
                   the original certificate with the recovered key. (When the end entity's profile has
                   "Reuse old certificate" on - and EJBCA's CA is the CA that signed the original -
                   EJBCA hands the original back and issues nothing: NoCertificateIssued.)
      verify       The certificate in that keystore is byte-identical to the original one, and the
                   private key in it is proven to be the original certificate's key (an arithmetic
                   proof in managed code: modulus and exponent against the certificate, p * q, the CRT
                   parameters).
                   Anything else is a failure, and the keystore is not written.
      revoke       The certificate EJBCA issued in "recover" is revoked again (unless
                   -KeepIssuedCertificate): it is a by-product nobody should use. EJBCA refusing is a
                   failure like any other: the keystore is not handed out while that certificate is usable.
                   Nothing to do when EJBCA issued none.
                   When the recovery fails after EJBCA issued a certificate, the result names it: revoked,
                   or - with -KeepIssuedCertificate - left valid (IssuedCertificateKept), as in a recovery
                   that succeeded.
      write        The keystore (certificate + key, no chain) is written to -OutputPfxPath.
      lock         The end entity is put back to "generated" with a new random password that is never
                   stored (unless -SkipEndEntityLock). EJBCA refusing this is a warning in .Warnings.

    The keystore password is -SecurePassword (a SecureString: its text never becomes a .NET string, which
    could not be wiped), or -PfxPassword (text), or a random one that is returned once in .Password when
    none is given. It protects the keystore that is written - and nothing else: EJBCA never gets it. It
    is not journaled and must not be logged.

    The keystore is read and rebuilt in the module's managed code: no CAPI or CNG key object, no
    key-container file in the profile (Private/ManagedPkcs12.cs).

    When a step up to "revoke" fails, nothing is written, the end entity is locked again and whatever
    EJBCA had issued by then is revoked (again, if the revocation was what failed; a second refusal is
    a warning); .Step and .Error say what failed. The result object always comes back: check .Outcome.
.PARAMETER Username
    The end entity's username.
.PARAMETER SerialNumber
    Serial number (hex) of the ORIGINAL certificate whose key is recovered.
.PARAMETER IssuerDn
    Issuer DN of that certificate.
.PARAMETER BaseUri
    EJBCA base URI.
.PARAMETER ClientCertificate
    Client certificate (with private key) authorised for the EJBCA WS.
.PARAMETER OutputPfxPath
    Where the keystore is written. The folder is created when needed; an existing file is overwritten.
.PARAMETER PfxPassword
    Password of the keystore, as text. Empty: a random one. At least 8 characters when given. For a
    password of a person there is -SecurePassword, whose text never becomes a .NET string.
.PARAMETER SecurePassword
    Password of the keystore as a SecureString (Read-Host -AsSecureString, a PasswordBox's
    SecurePassword). Give either -PfxPassword or -SecurePassword, not both. At least 8 characters.
.PARAMETER KeepIssuedCertificate
    Leave the certificate EJBCA issues during the recovery valid (default: revoke it).
.PARAMETER RevocationReason
    The CRL reason used for that revocation (default 0, Unspecified).
.PARAMETER SkipEndEntityLock
    Leave the end entity as the recovery leaves it (default: lock it).
.PARAMETER JournalPath
    Journal file (JSON lines): created when missing, appended otherwise. One 'Step' record per step
    and one 'Recovery' record at the end. Never the password.
.PARAMETER Reference
    Ticket number and the like: goes into the journal records.
.PARAMETER AllowUntrustedCertificate
    Accept an EJBCA TLS certificate this machine does not trust (lab).
.PARAMETER TimeoutSeconds
    Timeout of a SOAP call.
.OUTPUTS
    Outcome (Recovered or Failed), Step, Error, Username, SerialNumber, IssuerDn, SubjectDn,
    Thumbprint, Sha256, PfxPath, Password (only when it was generated), PasswordSecure (the keystore
    password as a SecureString: the generated one too), PasswordGenerated,
    KeyVerified, CertificateVerified, IssuedCertificateSerial, IssuedCertificateRevoked,
    IssuedCertificateKept, NoCertificateIssued, EndEntityLocked, JournalPath, Reference, Warnings.
    Do not write this object to a log: it may carry the password.
.EXAMPLE
    Restore-EjbcaArchivedKey -Username 'mig-1a2b' -SerialNumber 1A2B -IssuerDn 'CN=CA1,DC=lab' `
        -BaseUri https://ejbca:8443 -ClientCertificate $c -OutputPfxPath .\u1.pfx -JournalPath .\recovery.jsonl -Reference 'INC-4711'
.EXAMPLE
    $secure = Read-Host 'Password of the keystore' -AsSecureString
    Restore-EjbcaArchivedKey -Username 'mig-1a2b' -SerialNumber 1A2B -IssuerDn 'CN=CA1,DC=lab' -SecurePassword $secure `
        -BaseUri https://ejbca:8443 -ClientCertificate $c -OutputPfxPath .\u1.pfx -JournalPath .\recovery.jsonl -Reference 'INC-4711'
#>
function Restore-EjbcaArchivedKey {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$Username,
        [Parameter(Mandatory)][string]$SerialNumber,
        [Parameter(Mandatory)][string]$IssuerDn,
        [Parameter(Mandatory)][string]$BaseUri,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [Parameter(Mandatory)][string]$OutputPfxPath,
        [AllowNull()][AllowEmptyString()][string]$PfxPassword,
        # [object]: a [SecureString] parameter would print a password that arrives as text (Assert-PkiSecureString)
        [object]$SecurePassword,
        [switch]$KeepIssuedCertificate,
        [ValidateSet(0, 1, 2, 3, 4, 5, 6, 8, 9, 10)][int]$RevocationReason = 0,
        [switch]$SkipEndEntityLock,
        [string]$JournalPath,
        [string]$Reference,
        [switch]$AllowUntrustedCertificate,
        [int]$TimeoutSeconds = 300
    )
    # First of all: text given as -SecurePassword is refused without being repeated
    if ($null -ne $SecurePassword) { Assert-PkiSecureString -Parameter SecurePassword -Value $SecurePassword }
    $serial = ($SerialNumber -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    if (-not $serial) { throw "SerialNumber '$SerialNumber' contains no hex digits." }
    $issuer = ($IssuerDn -replace ',\s+', ',').Trim()
    if (-not $issuer) { throw 'IssuerDn is required.' }
    $user = $Username.Trim()
    if (-not $user) { throw 'The username is empty.' }
    if ($PfxPassword -and $SecurePassword) { throw 'Give the keystore password either as -PfxPassword or as -SecurePassword, not both.' }
    if ($PfxPassword -and $PfxPassword.Length -lt 8) { throw 'The keystore password must have at least 8 characters.' }
    if ($SecurePassword -and $SecurePassword.Length -lt 8) { throw 'The keystore password must have at least 8 characters.' }
    # .NET writes a relative path against the process's directory, not PowerShell's location
    $OutputPfxPath = ConvertTo-PkiFullPath $OutputPfxPath
    if ($JournalPath) { $JournalPath = ConvertTo-PkiFullPath $JournalPath }
    if ($JournalPath) {
        try {
            if (-not (Test-Path -LiteralPath $JournalPath)) { New-PkiMigrationJournal -Path $JournalPath -Metadata @{ Run = 'key-recovery' } | Out-Null }
        } catch { Write-Warning "The journal '$JournalPath' could not be created: $($_.Exception.Message)"; $JournalPath = $null }
    }

    $result = [ordered]@{
        Outcome = 'Failed'; Step = 'init'; Error = $null
        Username = $user; SerialNumber = $serial; IssuerDn = $issuer
        SubjectDn = $null; Thumbprint = $null; Sha256 = $null
        PfxPath = $null; Password = $null; PasswordSecure = $null; PasswordGenerated = $false
        KeyVerified = $false; CertificateVerified = $false
        IssuedCertificateSerial = $null; IssuedCertificateRevoked = $null; IssuedCertificateKept = $false
        NoCertificateIssued = $false
        EndEntityLocked = $null
        JournalPath = $JournalPath; Reference = $Reference
        Warnings = New-Object System.Collections.Generic.List[string]
    }
    # The journal is what remains of a recovery: what was done, to which certificate - never a password.
    function Add-RecoveryJournal([string]$RecordType, [hashtable]$Fields) {
        if (-not $JournalPath) { return }
        $entry = @{ RecordType = $RecordType; Username = $user; SerialNumber = $serial; Reference = $Reference }
        foreach ($k in $Fields.Keys) { $entry[$k] = $Fields[$k] }
        try { Add-PkiMigrationJournalEntry -Path $JournalPath -Entry $entry } catch { }
    }
    function Lock-Entity {
        # EJBCA leaves an end entity that was armed for a recovery in the key-recovery state, ready for
        # another attempt with the password that was set: "generated" is what a completed recovery leaves.
        if ($SkipEndEntityLock -or -not $ee) { return }
        try {
            $lock = Lock-EjbcaEndEntity -Username $user -Password (New-PkiMigrationRunPassword) -SubjectDn ([string]$ee.SubjectDn) -SubjectAltName ([string]$ee.SubjectAltName) -BaseUri $BaseUri `
                -ClientCertificate $ClientCertificate -CaName $ee.CaName -CertProfile $ee.CertificateProfile -EeProfile $ee.EndEntityProfile `
                -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
            $result.EndEntityLocked = [bool]$lock.Success
            if (-not $lock.Success) { $result.Warnings.Add("End entity '$user' could not be locked: $($lock.Output)") }
        } catch { $result.EndEntityLocked = $false; $result.Warnings.Add("End entity '$user' could not be locked: $($_.Exception.Message)") }
    }
    function Revoke-Issued {
        try {
            $rv = Revoke-EjbcaCertificate -SerialNumber $issuedSerial -IssuerDn $issuedIssuer -Reason $RevocationReason `
                -BaseUri $BaseUri -ClientCertificate $ClientCertificate -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
            $result.IssuedCertificateRevoked = [bool]$rv.Revoked
        } catch {
            $result.IssuedCertificateRevoked = $false
            $result.IssuedCertificateKept = $true
            $result.Warnings.Add("The certificate EJBCA issued for the recovery ($issuedSerial) could NOT be revoked: $($_.Exception.Message)")
        }
    }

    $ref = $null; $rec = $null; $ee = $null
    $issuedSerial = $null; $issuedIssuer = $null
    $armed = $false        # the end entity was given a password for this recovery
    $written = $false      # the verified keystore is on disk: the recovery itself succeeded
    $keystorePassword = $null
    $keystorePasswordSecure = $null
    $eePassword = $null
    try {
        $result.Step = 'resolve'
        Add-RecoveryJournal 'Step' @{ Step = 'resolve' }
        $ref = Get-EjbcaCertificateBySerial -SerialNumber $serial -IssuerDn $issuer -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
            -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
        if (-not $ref) { throw "EJBCA does not hold a certificate with serial $serial issued by '$issuer'." }
        $refMaterial = Get-RsaKeyMaterial -Certificate $ref
        $result.SubjectDn = $ref.Subject
        $result.Thumbprint = $ref.Thumbprint
        $result.Sha256 = $refMaterial.DerSha256
        $status = Get-EjbcaCertificateStatus -SerialNumber $serial -IssuerDn $issuer -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
            -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
        if (-not $status.Present) { throw "EJBCA does not list certificate $serial issued by '$issuer'." }
        if ($status.Revoked) { throw "Certificate $serial is revoked on EJBCA ($($status.ReasonName)): a recovery does not hand out its key." }

        $ee = Get-EjbcaEndEntity -Username $user -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
            -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
        if (-not $ee) { throw "EJBCA has no end entity '$user'." }
        if (-not $ee.CaName) { throw "End entity '$user' has no CA on EJBCA." }
        $owned = @((Get-EjbcaEndEntityCertificate -Username $user -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
            -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds).Certificates | Where-Object { $_.SerialNumber -eq $serial })
        if ($owned.Count -eq 0) { throw "Certificate $serial is not one of the certificates of end entity '$user'." }

        $result.Step = 'setpassword'
        Add-RecoveryJournal 'Step' @{ Step = 'setpassword' }
        # The end entity is armed with a random one-time password of its own: the recovery uses it up, and it
        # is not the password of the keystore that is handed out. So the keystore password - a password of a
        # person - is never sent to EJBCA.
        $eePassword = New-PkiMigrationRunPassword
        if ($SecurePassword) { $keystorePasswordSecure = $SecurePassword }
        elseif ($PfxPassword) {
            $keystorePassword = $PfxPassword
            $keystorePasswordSecure = ConvertTo-SecureString -String $PfxPassword -AsPlainText -Force
        } else {
            $keystorePassword = New-PkiMigrationRunPassword
            $keystorePasswordSecure = ConvertTo-SecureString -String $keystorePassword -AsPlainText -Force
            $result.PasswordGenerated = $true
        }
        $sp = Set-EjbcaEndEntityPassword -Username $user -Password $eePassword -SubjectDn ([string]$ee.SubjectDn) -SubjectAltName ([string]$ee.SubjectAltName) -BaseUri $BaseUri `
            -ClientCertificate $ClientCertificate -CaName $ee.CaName -CertProfile $ee.CertificateProfile -EeProfile $ee.EndEntityProfile `
            -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
        if (-not $sp.Success) { throw "Setting the password of end entity '$user' failed: $($sp.Output)" }
        $armed = $true

        $result.Step = 'recover'
        Add-RecoveryJournal 'Step' @{ Step = 'recover' }
        $rec = Get-EjbcaRecoveredKey -Username $user -Password $eePassword -KeystorePassword $keystorePasswordSecure -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
            -AllowUntrustedCertificate:$AllowUntrustedCertificate -SingleCallEnroll -SerialNumber $serial -IssuerDn $issuer `
            -ReuseOriginalCertificate -ReferenceCertificate $ref -KeepIssuedCertificate -TimeoutSeconds $TimeoutSeconds
        # (-KeepIssuedCertificate: the revocation is this function's own step below, after the keystore was
        # verified and before it is written, so that the journal shows it where it happens)
        # Without the original in the keystore, what EJBCA returned IS its own certificate (none when the end
        # entity's profile reuses the original: then EJBCA handed the original back and issued nothing)
        $result.NoCertificateIssued = [bool]$rec.NoCertificateIssued
        $issuedCert = if ($rec.OriginalCertificateReused) { $rec.IssuedCertificate } else { $rec.Certificate }
        if ($issuedCert) {
            # kept as text: the certificate objects (and their key handles) are released below
            $issuedSerial = $issuedCert.SerialNumber
            $issuedIssuer = $issuedCert.Issuer
            $result.IssuedCertificateSerial = $issuedSerial
        }

        $result.Step = 'verify'
        Add-RecoveryJournal 'Step' @{ Step = 'verify' }
        if (-not $rec.OriginalCertificateReused) { throw 'EJBCA returned the key with a certificate of its own instead of the original one.' }
        $delivered = Get-RsaKeyMaterial -Certificate $rec.Certificate -PrivateKey $(if ($rec.PSObject.Properties['PrivateKey']) { $rec.PrivateKey } else { $null })
        $result.CertificateVerified = ($delivered.DerSha256 -eq $refMaterial.DerSha256)
        # the key EJBCA handed back is proven to be the original certificate's key - in managed code
        $corresponds = if ($rec.PSObject.Properties['PrivateKey']) { Test-PrivateKeyCorrespondence -PrivateKey $rec.PrivateKey -PublicCertificate $ref }
                       else { Test-PrivateKeyCorrespondence -PrivateCertificate $rec.Certificate -PublicCertificate $ref }
        $result.KeyVerified = ($corresponds -eq $true)
        if (-not $result.CertificateVerified) { throw 'The certificate in the keystore EJBCA answered is not the original certificate.' }
        if (-not $result.KeyVerified) { throw 'The recovered private key does not belong to the original certificate.' }

        $result.Step = 'revoke'
        if ($result.NoCertificateIssued) {
            # EJBCA handed the original certificate back (the end entity's profile has "Reuse old certificate"
            # on) and issued nothing: there is nothing to revoke.
            Add-RecoveryJournal 'Step' @{ Step = 'revoke'; Note = 'nothing to revoke: EJBCA issued no certificate (the end entity profile reuses the original)' }
        } elseif ($KeepIssuedCertificate) {
            $result.IssuedCertificateKept = [bool]$issuedSerial
        } elseif (-not $issuedSerial) {
            $result.IssuedCertificateKept = $true
            $result.Warnings.Add('EJBCA did not say which certificate it issued for the recovery, so nothing was revoked.')
        } else {
            Add-RecoveryJournal 'Step' @{ Step = 'revoke'; IssuedCertificateSerial = $issuedSerial }
            # Before the keystore is written, and strictly: it is not handed out while EJBCA's own certificate stays usable.
            try {
                $null = Revoke-EjbcaCertificate -SerialNumber $issuedSerial -IssuerDn $issuedIssuer -Reason $RevocationReason `
                    -BaseUri $BaseUri -ClientCertificate $ClientCertificate -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
                $result.IssuedCertificateRevoked = $true
            } catch {
                $result.IssuedCertificateRevoked = $false
                $result.IssuedCertificateKept = $true
                throw "The certificate EJBCA issued for the recovery ($issuedSerial) could not be revoked - it stays valid until it is: $($_.Exception.Message)"
            }
        }

        $result.Step = 'write'
        Add-RecoveryJournal 'Step' @{ Step = 'write' }
        $dir = Split-Path -Parent $OutputPfxPath
        if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
        [System.IO.File]::WriteAllBytes($OutputPfxPath, [byte[]]$rec.KeystoreBytes)
        $result.PfxPath = (Resolve-Path -LiteralPath $OutputPfxPath).Path
        $written = $true
    } catch {
        $result.Error = "$($result.Step): $($_.Exception.Message)"
        # When EJBCA's keystore could not be rebuilt, its certificate is known only from the error.
        $ex = $_.Exception
        while ($ex -and -not ($ex.Data -and $ex.Data.Contains('IssuedSerial'))) { $ex = $ex.InnerException }
        if ($ex) {
            $issuedSerial = [string]$ex.Data['IssuedSerial']
            $issuedIssuer = [string]$ex.Data['IssuedIssuer']
            $result.IssuedCertificateSerial = $issuedSerial
        }
    }
    # The key handles are not needed from here on: release them before anything else is asked of EJBCA.
    # (The certificates are public; the recovered key is the module's key object - cleared here, for it is
    # in the keystore on disk now and nowhere else.)
    if ($rec) {
        foreach ($c in @($rec.Certificate, $rec.IssuedCertificate)) { if ($c) { try { $c.Dispose() } catch { } } }
        if ($rec.PSObject.Properties['PrivateKey'] -and $rec.PrivateKey) { try { $rec.PrivateKey.Clear() } catch { } }
    }
    if ($ref) { try { $ref.Dispose() } catch { } }

    if (-not $written) {
        if ($armed) {
            Lock-Entity
            if ($issuedSerial -and -not $KeepIssuedCertificate) { Revoke-Issued }
        }
        if ($issuedSerial) {
            # The certificate EJBCA issued for this attempt is named even though nothing was handed out. One
            # that stays valid because the revocation was not asked for is named as kept, as in a recovery
            # that succeeded (until 2026-11-29 a failed one said neither, and the recovery wizard's failure
            # page spoke of a revoked certificate).
            if (-not $result.IssuedCertificateSerial) { $result.IssuedCertificateSerial = $issuedSerial }
            if ($KeepIssuedCertificate) { $result.IssuedCertificateRevoked = $false; $result.IssuedCertificateKept = $true }
        }
    } else {
        $result.Step = 'lock'
        if ($SkipEndEntityLock) {
            $result.EndEntityLocked = $false
        } else {
            Add-RecoveryJournal 'Step' @{ Step = 'lock' }
            Lock-Entity
        }
        $result.Step = 'done'
        $result.Outcome = 'Recovered'
    }
    if ($result.Outcome -eq 'Recovered' -and $result.PasswordGenerated) { $result.Password = $keystorePassword }
    if ($result.Outcome -eq 'Recovered') { $result.PasswordSecure = $keystorePasswordSecure }
    $result.Warnings = @($result.Warnings)
    Add-RecoveryJournal 'Recovery' @{
        Outcome = $result.Outcome; Step = $result.Step; Error = $result.Error
        SubjectDn = $result.SubjectDn; Thumbprint = $result.Thumbprint; Sha256 = $result.Sha256
        PfxPath = $result.PfxPath; PasswordGenerated = $result.PasswordGenerated
        KeyVerified = $result.KeyVerified; CertificateVerified = $result.CertificateVerified
        IssuedCertificateSerial = $result.IssuedCertificateSerial; IssuedCertificateRevoked = $result.IssuedCertificateRevoked
        IssuedCertificateKept = $result.IssuedCertificateKept; NoCertificateIssued = $result.NoCertificateIssued; EndEntityLocked = $result.EndEntityLocked
    }
    [pscustomobject]$result
}
