<#
.SYNOPSIS
    Reconciles the migrating keys against EJBCA state and reports migrated / not migrated (+ why).
.DESCRIPTION
    READ-ONLY by default: for each entry it looks up the end entity (SOAP findCerts) and checks that
    the ORIGINAL certificate is present (matched by serial, and by thumbprint when the source
    certificate/thumbprint is supplied). It does NOT change the CA, the certificates, the AD CS side,
    or the end entities, so it is safe to run after the migration as a reconciliation report.

    Verdicts:
      Migrated            - the certificate is there: on the expected end entity, or (when the entry
                            carries a serial and an issuer DN) found by serial in the CA store under
                            another end entity (MatchedBy = 'CaSerial', an "already migrated" reason)
      PresentButDifferent - a certificate is there, but not the one asked for (serial or thumbprint)
      NotMigrated         - nothing is there
      Unknown             - the lookups failed, so nothing can be said

    The only mutating option is -ProveKey: it performs an actual key recovery to prove the escrowed
    key is present and usable. NOTE: a recovery marks the certificate for recovery and, unless the
    end-entity profile has "Reuse old certificate" selected, EJBCA issues a NEW certificate for the
    recovered key. Use -ProveKey only when issuing a new certificate is acceptable.

    "Certificate present" alone is not proof of an escrowed key, so by default the verdict proves the
    CERTIFICATE; the KEY is proven only with -ProveKey.
.PARAMETER BaseUri
    EJBCA base URI.
.PARAMETER ClientCertificate
    WS admin certificate (with private key).
.PARAMETER Entries
    One object per key: EjbcaUsername (required), SerialNumber, IssuerDn; optionally SourceThumbprint
    or SourceCertificate (X509Certificate2) for a byte-level match.
.PARAMETER DefaultIssuerDn
    Issuer DN used when an entry does not carry one.
.PARAMETER ProveKey
    Opt-in: perform a recovery to prove the key. May issue a new certificate (see DESCRIPTION).
.PARAMETER PfxPassword
    End-entity password used by -ProveKey.
.PARAMETER NoSerialLookup
    Strict end-entity-only semantics: do not look the serial up in the CA store.
.EXAMPLE
    Test-EjbcaMigrationState -BaseUri https://ejbca:8443 -ClientCertificate $c -Entries $entries
#>
function Test-EjbcaMigrationState {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$BaseUri,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [Parameter(Mandatory)][object[]]$Entries,
        [string]$DefaultIssuerDn,
        [switch]$ProveKey,
        [string]$PfxPassword,
        [switch]$AllowUntrustedCertificate,
        [int]$TimeoutSeconds = 60,
        [switch]$NoSerialLookup
    )

    $out = New-Object System.Collections.Generic.List[object]
    foreach ($e in $Entries) {
        $username = $e.EjbcaUsername
        $serial = if ($e.SerialNumber) { ([string]$e.SerialNumber).ToUpperInvariant() } else { $null }
        $issuer = if ($e.IssuerDn) { $e.IssuerDn } else { $DefaultIssuerDn }

        $rec = @{
            EjbcaUsername      = $username
            SerialNumber       = $serial
            IssuerDn           = $issuer
            EndEntityPresent   = $false
            CertificatePresent = $false
            CertificateMatches = $null
            EjbcaThumbprint    = $null
            KeyVerified        = $null
            MatchedBy          = $null
            Verdict            = 'Unknown'
            Reason             = $null
        }
        $ejbcaCert = $null
        $eeCerts = @()
        $eeLookupError = $null
        $wantThumb = $null
        if ($e.SourceCertificate) { $wantThumb = ($e.SourceCertificate.Thumbprint -replace '\s', '').ToUpperInvariant() }
        elseif ($e.SourceThumbprint) { $wantThumb = ([string]$e.SourceThumbprint -replace '\s', '').ToUpperInvariant() }

        # End-entity lookup. A failure here (fault, transport, permissions) must NOT skip the serial
        # fallback below: the key may still exist in EJBCA under another end entity.
        try {
            $ee = Get-EjbcaEndEntityCertificate -Username $username -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
                -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
            $rec.EndEntityPresent = $true
            $eeCerts = @($ee.Certificates)

            if ($serial) {
                $ejbcaCert = $eeCerts | Where-Object { ([string]$_.SerialNumber).ToUpperInvariant() -eq $serial } | Select-Object -First 1
            } else {
                # No serial in the entry: the source thumbprint identifies the certificate, if supplied.
                if ($wantThumb) { $ejbcaCert = $eeCerts | Where-Object { ($_.Thumbprint -replace '\s', '').ToUpperInvariant() -eq $wantThumb } | Select-Object -First 1 }
            }
            # Only when the entry names neither does a lone certificate stand in for the key: a
            # certificate that carries another serial is NOT the requested one.
            if (-not $ejbcaCert -and -not $serial -and $eeCerts.Count -eq 1) { $ejbcaCert = $eeCerts[0] }
            if ($ejbcaCert) { $rec.MatchedBy = 'EndEntity' }
        } catch {
            $eeLookupError = $_.Exception.Message
        }

        # Fall back to a serial lookup in the CA's store: the key may already have been imported
        # under ANOTHER end entity (an earlier run or harness) - that is "already migrated", not a miss.
        if (-not $ejbcaCert -and $serial -and $issuer -and -not $NoSerialLookup) {
            try {
                $bySerial = Get-EjbcaCertificateBySerial -SerialNumber $serial -IssuerDn $issuer -BaseUri $BaseUri `
                    -ClientCertificate $ClientCertificate -AllowUntrustedCertificate:$AllowUntrustedCertificate `
                    -TimeoutSeconds $TimeoutSeconds
                if ($bySerial) {
                    $ejbcaCert = $bySerial
                    $rec.MatchedBy = 'CaSerial'
                }
            } catch {
                Write-Verbose ("Serial lookup failed for {0}: {1}" -f $serial, $_.Exception.Message)
            }
        }

        if (-not $ejbcaCert -and $eeCerts.Count -gt 0 -and -not $eeLookupError) {
            # The end entity exists and holds certificate(s), but neither they nor the CA store have the
            # requested one. Never dress that up as migrated.
            $rec.CertificatePresent = $true
            $rec.CertificateMatches = $false
            if ($eeCerts.Count -eq 1) { $rec.EjbcaThumbprint = ($eeCerts[0].Thumbprint -replace '\s', '').ToUpperInvariant() }
            $rec.Verdict = 'PresentButDifferent'
            $rec.Reason = if ($serial) {
                "end entity '$username' holds $($eeCerts.Count) certificate(s), none with serial $serial"
            } elseif ($wantThumb) {
                "end entity '$username' holds $($eeCerts.Count) certificate(s), none with the source thumbprint"
            } else {
                "end entity '$username' holds $($eeCerts.Count) certificates and the entry names no serial or thumbprint, so none can be confirmed as the requested one"
            }
        } elseif (-not $ejbcaCert) {
            if ($eeLookupError) {
                if ($eeLookupError -match '(?i)not found|no such|does not exist|EndEntity') {
                    $rec.Verdict = 'NotMigrated'
                    $rec.Reason = "end entity '$username' not found in EJBCA"
                } else {
                    $rec.Verdict = 'Unknown'
                    $rec.Reason = "lookup error: $eeLookupError"
                }
            } else {
                $rec.Verdict = 'NotMigrated'
                $rec.Reason = if ($serial) { "certificate $serial not found for end entity '$username'" } else { "end entity '$username' has no certificate" }
            }
        } else {
            try {
                $rec.CertificatePresent = $true
                $ejbcaThumb = ($ejbcaCert.Thumbprint -replace '\s', '').ToUpperInvariant()
                $rec.EjbcaThumbprint = $ejbcaThumb

                if ($wantThumb) { $rec.CertificateMatches = ($ejbcaThumb -eq $wantThumb) }

                if ($rec.CertificateMatches -eq $false) {
                    $rec.Verdict = 'PresentButDifferent'
                    $rec.Reason = "certificate present but thumbprint differs (ejbca $ejbcaThumb, source $wantThumb)"
                } else {
                    $rec.Verdict = 'Migrated'
                    $rec.Reason = if ($rec.MatchedBy -eq 'CaSerial') {
                        "already migrated: certificate $serial is present in EJBCA (found by serial in the CA store; it is not attached to end entity '$username')"
                    } else {
                        'certificate present in EJBCA'
                    }
                }
            } catch {
                $rec.Verdict = 'Unknown'
                $rec.Reason = "evaluation error: $($_.Exception.Message)"
            }
        }

        # Optional, MUTATING: prove the key by recovering it.
        if ($ProveKey -and $rec.Verdict -eq 'Migrated') {
            if ($rec.MatchedBy -eq 'CaSerial') {
                $rec.KeyVerified = $false
                $rec.Reason = "$($rec.Reason); -ProveKey skipped: the key proof needs the end entity that owns the certificate"
            } elseif (-not $PfxPassword) {
                $rec.KeyVerified = $false
                $rec.Reason = "$($rec.Reason); -ProveKey needs -PfxPassword"
            } else {
                try {
                    [void](Set-EjbcaKeyRecoveryState -Username $username -SerialNumber $serial -IssuerDn $issuer `
                        -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
                        -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds)
                } catch { }
                $refusedByGuard = $false       # the keystore's certificate could not be told from the original: nothing was revoked
                $refusedReuse = $false         # EJBCA refused the recovery: the profile reuses the original, which its CA could not verify
                $noneIssued = $false           # EJBCA handed the original certificate back and issued nothing
                $candKey = $null               # the recovered key (the module's key object), cleared below
                try {
                    # The serial number and the certificate tell the keystore EJBCA answers from the
                    # original: a certificate of EJBCA's own is revoked right there, the original never.
                    $rk = Get-EjbcaRecoveredKey -Username $username -Password $PfxPassword -BaseUri $BaseUri `
                        -ClientCertificate $ClientCertificate -AllowUntrustedCertificate:$AllowUntrustedCertificate `
                        -SerialNumber $serial -IssuerDn $issuer -ReferenceCertificate $ejbcaCert `
                        -TimeoutSeconds $TimeoutSeconds
                    if ($rk.PSObject.Properties['PrivateKey']) { $candKey = $rk.PrivateKey }
                    # the key EJBCA handed back must be the key of the EJBCA certificate: proven on the key itself
                    $m = Test-KeyMaterialMatch -ReferenceCertificate $ejbcaCert -CandidateCertificate $rk.Certificate -CandidatePrivateKey $candKey
                    $rec.KeyVerified = [bool]($m.PublicKeyMatch -and ($null -eq $m.PrivateKeyMatch -or $m.PrivateKeyMatch))
                    $rec.IssuedCertificateRevoked = [bool]$rk.IssuedCertificateRevoked
                    $noneIssued = [bool]$rk.NoCertificateIssued
                    if (-not $rec.KeyVerified) { $rec.Reason = "$($rec.Reason); recovered key does not match the EJBCA certificate" }
                } catch {
                    $rec.KeyVerified = $false
                    $rec.Reason = "$($rec.Reason); recovery failed: $($_.Exception.Message)"
                    $ex = $_.Exception
                    while ($ex -and -not ($ex.Data -and ($ex.Data.Contains('OriginalReturned') -or $ex.Data.Contains('EjbcaRefusedReuse')))) { $ex = $ex.InnerException }
                    $refusedByGuard = [bool]($ex -and $ex.Data.Contains('OriginalReturned'))
                    $refusedReuse = [bool]($ex -and $ex.Data.Contains('EjbcaRefusedReuse'))
                }
                if ($candKey) { try { $candKey.Clear() } catch { } }          # the proof is made; the key is not needed
                $rec.ProveKeyNote = if ($noneIssued) { 'a recovery was performed; EJBCA handed the original certificate back and issued none (the end entity profile reuses it)' }
                                    elseif ($rec.IssuedCertificateRevoked) { 'a recovery was performed; the certificate EJBCA issued for it was revoked again' }
                                    elseif ($refusedReuse) { 'the recovery was refused by EJBCA: the end entity profile reuses the original certificate, which EJBCA could not verify with its CA; nothing was issued' }
                                    elseif ($refusedByGuard) { 'the recovery was refused: the keystore''s certificate could not be told from the original; nothing was revoked' }
                                    else { 'a recovery was attempted; a certificate EJBCA issued for it may still be valid' }
            }
        }

        $out.Add([pscustomobject]$rec)
    }

    $migrated = @($out | Where-Object { $_.Verdict -eq 'Migrated' }).Count
    $bySerial = @($out | Where-Object { $_.Verdict -eq 'Migrated' -and $_.MatchedBy -eq 'CaSerial' }).Count
    $notMigrated = @($out | Where-Object { $_.Verdict -eq 'NotMigrated' }).Count
    $other = @($out | Where-Object { $_.Verdict -notin 'Migrated', 'NotMigrated' }).Count
    Write-Verbose ("Migration state: Migrated={0} (of which found by serial={1}) NotMigrated={2} Other={3}" -f $migrated, $bySerial, $notMigrated, $other)
    $out
}
