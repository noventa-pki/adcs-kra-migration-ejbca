<#
.SYNOPSIS
    The certificates EJBCA holds for one end entity, and which of them carry an imported key (SOAP).
.DESCRIPTION
    findCerts for the end entity, then two things per certificate that EJBCA does not say by itself:

      Source       Original   signed by nobody whose certificate EJBCA holds for the end entity's CA:
                             it came from elsewhere, imported with an archived key - the AD CS
                             certificate the migration brought over
                   EjbcaIssued  signed by the EJBCA CA: issued by EJBCA itself, either a normal
                             enrollment or the by-product of a key recovery (EJBCA hands a recovered
                             key back wrapped in a NEW certificate of its own)
                   Unknown    the signature could not be checked (not RSA)
                   This is a signature check against the CA certificates of the end entity's CA
                   (getLastCAChain); no chain is built and no certificate store is read.

      Revoked      checkRevokationStatus per certificate.

    Recoverable marks a certificate that is not revoked and may hold the archived key: an Original.
    The one exception is an end entity that has no Original at all - every certificate of it is signed
    by the EJBCA CA. That is what an EJBCA looks like that holds the issuing CA's own key (the CA
    keystore was imported): the AD CS originals are signed by that key too, so the signature cannot tell
    them from EJBCA's own certificates, and only the recovery attempt can (EJBCA refuses the key for a
    certificate it issued itself). Then ToldApart is $false and every certificate that is not revoked
    may be picked. Whether EJBCA really holds the archived key of one of them is only known when the
    recovery is attempted (Restore-EjbcaArchivedKey).
.PARAMETER Username
    The end entity's username.
.PARAMETER CaName
    The end entity's CA on EJBCA. Looked up with the end entity when not given.
.PARAMETER BaseUri
    EJBCA base URI.
.PARAMETER ClientCertificate
    Client certificate (with private key) authorised for the EJBCA WS.
.PARAMETER AllowUntrustedCertificate
    Accept an EJBCA TLS certificate this machine does not trust (lab).
.PARAMETER TimeoutSeconds
    Timeout of a SOAP call.
.OUTPUTS
    One object per certificate, newest first: Username, CaName, SerialNumber, SubjectDn, IssuerDn,
    NotBeforeUtc, NotAfterUtc, Thumbprint, Sha256, Source, SourceText, SignedByEjbcaCa, Revoked,
    ReasonName, StatusError, ToldApart, Recoverable, Certificate.
.EXAMPLE
    Get-EjbcaArchivedCertificate -Username 'mig-1a2b' -BaseUri https://ejbca:8443 -ClientCertificate $c
#>
function Get-EjbcaArchivedCertificate {
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param(
        [Parameter(Mandatory)][string]$Username,
        [string]$CaName,
        [Parameter(Mandatory)][string]$BaseUri,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [switch]$AllowUntrustedCertificate,
        [int]$TimeoutSeconds = 60
    )
    if (-not $CaName) {
        $ee = Get-EjbcaEndEntity -Username $Username -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
            -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
        if (-not $ee) { throw "EJBCA has no end entity '$Username'." }
        $CaName = [string]$ee.CaName
    }
    if (-not $CaName) { throw "End entity '$Username' has no CA on EJBCA: its certificates cannot be told apart." }
    # (no @() around it: the chain comes back as one array, and @() would wrap that array again)
    $chain = Get-EjbcaCaCertificateChain -CaName $CaName -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
        -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
    if ($chain.Count -eq 0) { throw "EJBCA lists no certificate for CA '$CaName'." }

    $found = Get-EjbcaEndEntityCertificate -Username $Username -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
        -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($cert in @($found.Certificates)) {
        $signed = Test-CertificateSignedBy -Certificate $cert -IssuerCertificate $chain
        $source = if ($signed -eq $true) { 'EjbcaIssued' } elseif ($signed -eq $false) { 'Original' } else { 'Unknown' }
        $revoked = $null
        $reasonName = $null
        $statusError = $null
        try {
            $st = Get-EjbcaCertificateStatus -SerialNumber $cert.SerialNumber -IssuerDn $cert.Issuer -BaseUri $BaseUri `
                -ClientCertificate $ClientCertificate -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
            if ($st.Present) { $revoked = [bool]$st.Revoked; $reasonName = $st.ReasonName } else { $statusError = 'EJBCA does not list this certificate' }
        } catch { $statusError = $_.Exception.Message }
        $km = Get-RsaKeyMaterial -Certificate $cert
        $rows.Add([pscustomobject]@{
            Username          = $Username
            CaName            = $CaName
            SerialNumber      = $cert.SerialNumber
            SubjectDn         = $cert.Subject
            IssuerDn          = $cert.Issuer
            NotBeforeUtc      = $cert.NotBefore.ToUniversalTime()
            NotAfterUtc       = $cert.NotAfter.ToUniversalTime()
            Thumbprint        = $cert.Thumbprint
            Sha256            = $km.DerSha256
            Source            = $source
            SourceText        = switch ($source) { 'Original' { 'Imported original' } 'EjbcaIssued' { 'Issued by EJBCA' } default { 'Not checked' } }
            SignedByEjbcaCa   = ($signed -eq $true)
            Revoked           = $revoked
            ReasonName        = $reasonName
            StatusError       = $statusError
            Certificate       = $cert
        })
    }
    $list = $rows.ToArray()
    # Is there an imported original among them? Only then does the signature tell the two kinds apart.
    $toldApart = @($list | Where-Object { $_.Source -eq 'Original' }).Count -gt 0
    foreach ($row in $list) {
        $candidate = if ($toldApart) { $row.Source -eq 'Original' } else { $row.Source -ne 'Unknown' }
        $row | Add-Member -NotePropertyName ToldApart -NotePropertyValue $toldApart
        $row | Add-Member -NotePropertyName Recoverable -NotePropertyValue ([bool]($candidate -and ($row.Revoked -eq $false)))
    }
    $list
}
