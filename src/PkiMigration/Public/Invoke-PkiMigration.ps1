<#
.SYNOPSIS
    Orchestrates the EJBCA-side migration and recovery of a set of external keys.
.DESCRIPTION
    For each plan entry: (optionally upload the PKCS#12 to the EJBCA CLI host), import the
    key as recovery data, set a known end-entity password, mark the key for recovery,
    recover it via SOAP pkcs12Req, revoke the certificate EJBCA issues for that recovery (it is a
    by-product nobody should use; Get-EjbcaRecoveredKey does it), and verify the recovered key against
    the source certificate. Every step is written to a JSON Lines journal. Returns a per-key summary
    (with IssuedCertificateSerial and IssuedCertificateRevoked per key).

    -KeepIssuedCertificate leaves the certificates EJBCA issues VALID instead. The summary and the
    journal then say so per key (IssuedCertificateKept, with the serial number): they stay valid until
    they are revoked (Revoke-EjbcaIssuedCertificate), and AD CS does not know them.
.PARAMETER Plan
    Output of New-PkiMigrationPlan (entries carry EjbcaUsername, optional SourcePfxPath,
    SerialNumber, IssuerDn, CertProfile, EeProfile).
.PARAMETER PfxPassword
    Password protecting the source PKCS#12, and the recovered PKCS#12 when -RecoveredPfxDirectory is
    given. The end-entity password on EJBCA is otherwise a one-off random value per key.
.PARAMETER JournalPath
    Journal file (created if missing).
.PARAMETER Transport
    Hashtable forwarded to Invoke-EjbcaCli (SshHost/SshUser/SshKeyFile/DockerContainer/Sudo/EjbcaCliPath).
    With SshHost and AutoDetectDeployment = $true, but neither a container nor a path, the deployment
    is found on the host (container or plain Linux) before anything is uploaded.
.PARAMETER BaseUri
    EJBCA base URI for the SOAP recovery step.
.PARAMETER ClientCertificate
    Authorised client certificate for the EJBCA WS.
.PARAMETER UploadPfx
    Upload each entry's local SourcePfxPath to the CLI host (requires Transport.SshHost; into the
    container when the transport names or detects one).
.PARAMETER RemoteStagingPath
    Directory on the CLI host for uploaded PKCS#12 files (default /tmp).
.PARAMETER ReferenceCertificateLookup
    Optional scriptblock that receives a plan entry and returns the reference X509Certificate2.
.PARAMETER SkipRecovery
    Import and verify only; do not mark/recover.
.PARAMETER KeepIssuedCertificate
    Leave the certificates EJBCA issues for the recoveries VALID instead of revoking them (default:
    revoke). The summary and the journal name each one (IssuedCertificateKept).
#>
function Invoke-PkiMigration {
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param(
        [Parameter(Mandatory)][object[]]$Plan,
        [Parameter(Mandatory)][string]$PfxPassword,
        [Parameter(Mandatory)][string]$JournalPath,
        [hashtable]$Transport = @{},
        [string]$BaseUri,
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [switch]$AllowUntrustedCertificate,
        [switch]$UploadPfx,
        [string]$RemoteStagingPath = '/tmp',
        [switch]$ReuseOriginalCertificate,
        [string]$RecoveredPfxDirectory,
        [string]$EjbcaCaName,
        [scriptblock]$ReferenceCertificateLookup,
        [switch]$SkipRecovery,
        [switch]$KeepIssuedCertificate,
        [int]$TimeoutSeconds = 300
    )

    if (-not (Test-Path -LiteralPath $JournalPath)) { New-PkiMigrationJournal -Path $JournalPath | Out-Null }
    # ssh and scp are native programs: they take a relative path from the directory the process was started
    # in, not from the PowerShell location. The key file and each keystore to upload are made full here.
    if ($Transport.SshKeyFile) { $Transport = $Transport.Clone(); $Transport.SshKeyFile = ConvertTo-PkiFullPath $Transport.SshKeyFile }

    # With AutoDetectDeployment in the transport (and neither a container nor a path), where and how
    # ejbca.sh runs is found on the host: in a container - then the uploaded keystores must be copied
    # into it - or on the host itself.
    if ($UploadPfx -and $Transport.SshHost -and -not $Transport.DockerContainer -and -not $Transport.EjbcaCliPath -and $Transport.AutoDetectDeployment) {
        $Transport = $Transport.Clone()
        $dep = Get-EjbcaDeployment -SshHost $Transport.SshHost -SshUser $(if ($Transport.SshUser) { $Transport.SshUser } else { 'root' }) -SshKeyFile $Transport.SshKeyFile
        if ($dep.Mode -eq 'Unknown') { throw "Could not determine the EJBCA deployment on $($Transport.SshHost): $($dep.Reason). Give Transport.DockerContainer or Transport.EjbcaCliPath." }
        if ($dep.DockerContainer) { $Transport.DockerContainer = $dep.DockerContainer; $Transport.ContainerRuntime = $dep.ContainerRuntime }
        if ($dep.EjbcaCliPath) { $Transport.EjbcaCliPath = $dep.EjbcaCliPath }
        if ($dep.Sudo -and -not $Transport.Contains('Sudo')) { $Transport.Sudo = $true }
    }

    $results = New-Object System.Collections.Generic.List[object]

    foreach ($item in $Plan) {
        $summary = [ordered]@{
            EjbcaUsername = $item.EjbcaUsername
            SearchToken   = $item.SearchToken
            Status        = 'Started'
            Imported      = $false
            Recovered     = $false
            KeyVerified   = $false
            # the certificate EJBCA issued for the recovery (a by-product), whether it was revoked again,
            # whether EJBCA issued none (the end entity profile reuses the original certificate), and whether
            # it was left valid on request (-KeepIssuedCertificate)
            NoCertificateIssued      = $false
            IssuedCertificateSerial  = $null
            IssuedCertificateRevoked = $null
            IssuedCertificateKept    = $false
            Error         = $null
        }
        $step = 'init'
        $rec = $null
        $eePassword = $null
        $caName = $null
        $subjectDn = $null
        $subjectAltName = ''
        try {
            # 1) reference certificate (for verification)
            $reference = $null
            $referenceKey = $null            # the source key as the module's key object; cleared when this key is done
            if ($ReferenceCertificateLookup) {
                $reference = & $ReferenceCertificateLookup $item
            } elseif ($item.SourcePfxPath -and (Test-Path -LiteralPath $item.SourcePfxPath)) {
                # read in managed code: no key object for the source key
                $source = Get-PfxKeyMaterial -Path $item.SourcePfxPath -Password $PfxPassword
                $reference = $source.Certificate
                $referenceKey = $source.PrivateKey
            }

            # 2) upload the PFX to the CLI host if requested
            $cliPath = $item.SourcePfxOnCliHost
            if ($UploadPfx -and $item.SourcePfxPath) {
                $step = 'upload'
                if (-not $Transport.SshHost) { throw 'UploadPfx requires Transport.SshHost.' }
                $localPfx = ConvertTo-PkiFullPath $item.SourcePfxPath
                $remoteName = [System.IO.Path]::GetFileName($localPfx)
                $remotePath = "$RemoteStagingPath/$remoteName"
                $scpArgs = @('-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no')
                if ($Transport.SshKeyFile) { $scpArgs += @('-i', $Transport.SshKeyFile) }
                $scpArgs += @($localPfx, "$(if ($Transport.SshUser) { $Transport.SshUser } else { 'root' })@$($Transport.SshHost):$remotePath")
                $scp = Invoke-NativeProcess -FilePath 'scp' -ArgumentList $scpArgs -TimeoutSeconds $TimeoutSeconds
                if ($scp.ExitCode -ne 0) { throw "scp failed: $($scp.StdErr)" }
                $cliPath = $remotePath
                if ($Transport.DockerContainer) {
                    $runtime = if ($Transport.ContainerRuntime) { $Transport.ContainerRuntime } else { 'docker' }
                    $cpCmd = "$(if ($Transport.Sudo) { 'sudo ' })$runtime cp '$remotePath' '$($Transport.DockerContainer):$remotePath'"
                    $cp = Invoke-SshCommand -SshHost $Transport.SshHost -SshUser $Transport.SshUser -SshKeyFile $Transport.SshKeyFile -Command $cpCmd -TimeoutSeconds $TimeoutSeconds
                    if ($cp.ExitCode -ne 0) { throw "docker cp failed: $($cp.StdErr)" }
                }
            }
            if (-not $cliPath) { throw 'No PKCS#12 path available on the EJBCA CLI host (set SourcePfxOnCliHost or use -UploadPfx).' }

            # 3) import
            $step = 'import'
            $imp = Import-EjbcaKeyRecoveryData -Username $item.EjbcaUsername -PfxPathOnCliHost $cliPath `
                -PfxPassword $PfxPassword -CertProfile $item.CertProfile -EeProfile $item.EeProfile `
                -Transport $Transport -TimeoutSeconds $TimeoutSeconds
            Add-PkiMigrationJournalEntry -Path $JournalPath -Entry @{ RecordType='Import'; EjbcaUsername=$item.EjbcaUsername; Success=$imp.Success; Output=$imp.Output }
            if (-not $imp.Success) { throw "keyrecoveryimport failed: $($imp.Output)" }
            $summary.Imported = $true

            if (-not $SkipRecovery) {
                # 4) set password (prefers SOAP editUser when the WS parameters and CA name are supplied)
                $step = 'setclearpwd'
                $caName = if ($item.CaName) { $item.CaName } else { $EjbcaCaName }
                $subjectDn = if ($reference) { [string]$reference.Subject } else { [string]$item.SubjectDn }
                $subjectAltName = ''
                if ([string]::IsNullOrWhiteSpace($subjectDn) -and $BaseUri -and $ClientCertificate) {
                    # Empty-subject (SAN-only) certificate: preserve the SAN EJBCA extracted on import.
                    try {
                        $eeInfo = Get-EjbcaEndEntity -Username $item.EjbcaUsername -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
                            -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
                        if ($eeInfo) {
                            if ($eeInfo.SubjectAltName) { $subjectAltName = [string]$eeInfo.SubjectAltName }
                            if ($eeInfo.SubjectDn) { $subjectDn = [string]$eeInfo.SubjectDn }
                        }
                    } catch { }
                }
                # A recovery needs the end entity re-armed with a password. Unless keystores are delivered
                # to disk (they are protected with -PfxPassword), it is a one-off random value, as in the
                # bulk script: nothing can be done with the end entity afterwards.
                $eePassword = if ($RecoveredPfxDirectory) { $PfxPassword } else { New-PkiMigrationRunPassword }
                $pwd = Set-EjbcaEndEntityPassword -Username $item.EjbcaUsername -Password $eePassword `
                    -SubjectDn ([string]$subjectDn) -SubjectAltName ([string]$subjectAltName) -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
                    -CaName $caName -CertProfile $item.CertProfile -EeProfile $item.EeProfile `
                    -AllowUntrustedCertificate:$AllowUntrustedCertificate -Transport $Transport -TimeoutSeconds $TimeoutSeconds
                Add-PkiMigrationJournalEntry -Path $JournalPath -Entry @{ RecordType='SetPassword'; EjbcaUsername=$item.EjbcaUsername; Method=$pwd.Method; Success=$pwd.Success; Output=$pwd.Output }

                # 5) mark for recovery (prefers the cheap SOAP keyRecover when WS params are present)
                $step = 'keyrecover'
                $mk = Set-EjbcaKeyRecoveryState -Username $item.EjbcaUsername -SerialNumber $item.SerialNumber `
                    -IssuerDn $item.IssuerDn -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
                    -AllowUntrustedCertificate:$AllowUntrustedCertificate -Transport $Transport -TimeoutSeconds $TimeoutSeconds
                Add-PkiMigrationJournalEntry -Path $JournalPath -Entry @{ RecordType='KeyRecover'; EjbcaUsername=$item.EjbcaUsername; Method=$mk.Method; Success=$mk.Success; Output=$mk.Output }

                # 6) recover
                $step = 'recover'
                if (-not $BaseUri -or -not $ClientCertificate) { throw 'Recovery requires -BaseUri and -ClientCertificate.' }
                $pfxOut = $null
                if ($RecoveredPfxDirectory) {
                    if (-not (Test-Path -LiteralPath $RecoveredPfxDirectory)) { New-Item -ItemType Directory -Force -Path $RecoveredPfxDirectory | Out-Null }
                    $pfxOut = Join-Path $RecoveredPfxDirectory ("$($item.EjbcaUsername).pfx")
                }
                # -SerialNumber / -ReferenceCertificate tell the keystore EJBCA answers from the original: a
                # certificate of EJBCA's own is revoked right there, the original never (it comes back when the
                # end entity profile reuses it - then nothing is issued either).
                $rec = Get-EjbcaRecoveredKey -Username $item.EjbcaUsername -Password $eePassword -BaseUri $BaseUri `
                    -ClientCertificate $ClientCertificate -AllowUntrustedCertificate:$AllowUntrustedCertificate `
                    -SerialNumber $item.SerialNumber -IssuerDn $item.IssuerDn `
                    -ReuseOriginalCertificate:$ReuseOriginalCertificate -ReferenceCertificate $reference `
                    -KeepIssuedCertificate:$KeepIssuedCertificate -OutputPfxPath $pfxOut -KeyOnly:(-not $pfxOut) -TimeoutSeconds $TimeoutSeconds
                $summary.Recovered = $true
                $summary.RecoveredPfxPath = $rec.PfxPath
                $summary.OriginalCertificateReused = [bool]$rec.OriginalCertificateReused
                # Nothing of EJBCA's own stays usable after this run: the certificate it issued is revoked
                # (Get-EjbcaRecoveredKey did that, or threw), or it issued none. Except in a run that asked to
                # leave it valid (-KeepIssuedCertificate): then that is what the summary says.
                $summary.NoCertificateIssued = [bool]$rec.NoCertificateIssued
                if (-not $summary.NoCertificateIssued) {
                    $summary.IssuedCertificateSerial = [string]$rec.IssuedCertificateSerial
                    $summary.IssuedCertificateRevoked = [bool]$rec.IssuedCertificateRevoked
                    $summary.IssuedCertificateKept = [bool]$rec.IssuedCertificateKept
                }

                # 7) verify: the recovered key is the source key (both compared in managed code), the
                # certificate handed out is the original
                $step = 'verify'
                if ($reference) {
                    $candidateKey = if ($rec.PSObject.Properties['PrivateKey']) { $rec.PrivateKey } else { $null }
                    $match = Test-KeyMaterialMatch -ReferenceCertificate $reference -ReferencePrivateKey $referenceKey `
                        -CandidateCertificate $rec.Certificate -CandidatePrivateKey $candidateKey
                    $summary.KeyVerified = [bool]$match.PublicKeyMatch
                    if ($null -ne $match.PrivateKeyMatch) { $summary.PrivateKeyMatch = [bool]$match.PrivateKeyMatch }
                    Add-PkiMigrationJournalEntry -Path $JournalPath -Entry @{ RecordType='Verify'; EjbcaUsername=$item.EjbcaUsername; PublicKeyMatch=$match.PublicKeyMatch; PrivateKeyMatch=$match.PrivateKeyMatch; CertificateMatch=$match.CertificateMatch }
                }
            }

            $summary.Status = 'Completed'
        } catch {
            $summary.Status = 'Failed'
            $summary.Error = "${step}: $($_.Exception.Message)"
            # The certificate EJBCA issued before the step failed is named by the recovery's error.
            $ex = $_.Exception
            while ($ex -and -not ($ex.Data -and $ex.Data.Contains('IssuedSerial'))) { $ex = $ex.InnerException }
            if ($ex) {
                $summary.IssuedCertificateSerial = [string]$ex.Data['IssuedSerial']
                $summary.IssuedCertificateRevoked = [bool]$ex.Data['IssuedRevoked']
                # In a run that leaves the certificates valid, one that is still valid after a failed key was
                # left valid on request, not by a refused revocation.
                if ($KeepIssuedCertificate -and $summary.IssuedCertificateSerial -and -not $summary.IssuedCertificateRevoked) { $summary.IssuedCertificateKept = $true }
            }
            Add-PkiMigrationJournalEntry -Path $JournalPath -Entry @{ RecordType='Error'; EjbcaUsername=$item.EjbcaUsername; Step=$step; Message=$_.Exception.Message }
            if ($step -in 'keyrecover', 'recover', 'verify' -and $eePassword) {
                # The end entity was just re-armed for a recovery that did not complete: EJBCA leaves it
                # ready for another attempt, so put it back to GENERATED (as the bulk script does).
                try {
                    $lock = Lock-EjbcaEndEntity -Username $item.EjbcaUsername -Password $eePassword -SubjectDn ([string]$subjectDn) `
                        -SubjectAltName ([string]$subjectAltName) `
                        -BaseUri $BaseUri -ClientCertificate $ClientCertificate -CaName $caName `
                        -CertProfile $item.CertProfile -EeProfile $item.EeProfile `
                        -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
                    $summary.EndEntityLocked = [bool]$lock.Success
                    if (-not $lock.Success) { $summary.LockError = [string]$lock.Output }
                } catch {
                    $summary.EndEntityLocked = $false
                    $summary.LockError = $_.Exception.Message
                }
            }
        }

        # the keys of this entry are not needed any more (they are in the keystores, protected)
        foreach ($k in @($referenceKey, $(if ($rec) { $rec.PrivateKey } else { $null }))) { if ($k) { try { $k.Clear() } catch { } } }
        $rec = $null
        $referenceKey = $null
        Add-PkiMigrationJournalEntry -Path $JournalPath -Entry @{ RecordType='Result'; EjbcaUsername=$item.EjbcaUsername; Status=$summary.Status; Imported=$summary.Imported; Recovered=$summary.Recovered; KeyVerified=$summary.KeyVerified; Error=$summary.Error; EndEntityLocked=$summary.EndEntityLocked; LockError=$summary.LockError; NoCertificateIssued=$summary.NoCertificateIssued; IssuedCertificateSerial=$summary.IssuedCertificateSerial; IssuedCertificateRevoked=$summary.IssuedCertificateRevoked; IssuedCertificateKept=$summary.IssuedCertificateKept }
        $results.Add([pscustomobject]$summary)
    }

    Write-Output -NoEnumerate $results.ToArray()
}
