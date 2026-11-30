<#
.SYNOPSIS
    Says what a key recovery will do with the certificate - before anything is imported - and refuses what EJBCA would refuse.
.DESCRIPTION
    Read-only on EJBCA and on AD CS. It reads the end entity profile the run gives its end entities
    (Get-EjbcaEndEntityProfile) and, when that profile reuses the original certificate, compares the CA on
    EJBCA that has the source issuer DN with the source CA's certificate:

      Reuse off (the default)   every recovery makes EJBCA issue a certificate of its own. The module
                                revokes it right away; nothing of EJBCA's own stays usable.
      Reuse on, same CA         EJBCA hands the ORIGINAL certificate back with the key and issues nothing.
      Reuse on, another CA      EJBCA REFUSES every recovery ("Generated certificate does not verify using
                                CA-certificate"): what happens with a placeholder CA, the source CA's DN
                                with another key. Ok = $false, RefusedByEjbca = $true.
      Reuse on, CA not compared no source CA certificate was given (or the EJBCA CA's could not be read):
                                IssuingCaOnEjbca = $null, and the summary says it was not checked.

    Also refused: a profile that does not allow a clear-text password, which the module gives every end
    entity for a recovery (EJBCA: "Clearpassword (used in batch processing) cannot be used").

    Call it before keys are recovered from AD CS or imported - with the issuer DN and the source CA's
    configuration or certificate - so that a setting that fails every key is found out first. Verified on
    EJBCA Community Edition 9.6.3 on 2026-11-25.
.PARAMETER EeProfile
    The end entity profile the run uses (the bulk script's -EeProfile). Default: EMPTY.
.PARAMETER IssuerDn
    The source issuer DN: the DN of the EJBCA CA that will take over the keys.
.PARAMETER AdcsCaConfig
    The source CA's configuration: its certificate is read from AD CS when -SourceCaCertificate is not given.
.PARAMETER SourceCaCertificate
    The source CA's certificate.
.PARAMETER BaseUri
    EJBCA base URI.
.PARAMETER ClientCertificate
    Client certificate (with private key) authorised for the EJBCA WS.
.PARAMETER AllowUntrustedCertificate
    Accept an EJBCA TLS certificate this machine does not trust (lab).
.PARAMETER TimeoutSeconds
    Timeout of each SOAP call.
.OUTPUTS
    Profile, ProfileFound, ReuseOldCertificate, ClearTextPassword, TargetCaName, IssuingCaOnEjbca ($true,
    $false, or $null when not compared), RefusedByEjbca, Ok, Summary (one or two sentences for a log or a screen).
.EXAMPLE
    Test-EjbcaRecoveryCertificate -EeProfile EMPTY -IssuerDn 'CN=Root,DC=lab' -AdcsCaConfig 'CA01\Root' `
        -BaseUri https://ejbca:8443 -ClientCertificate $c -AllowUntrustedCertificate
#>
function Test-EjbcaRecoveryCertificate {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string]$EeProfile = 'EMPTY',
        [string]$IssuerDn,
        [string]$AdcsCaConfig,
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$SourceCaCertificate,
        [Parameter(Mandatory)][string]$BaseUri,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [switch]$AllowUntrustedCertificate,
        [int]$TimeoutSeconds = 60
    )
    $soap = @{ BaseUri = $BaseUri; ClientCertificate = $ClientCertificate; AllowUntrustedCertificate = $AllowUntrustedCertificate; TimeoutSeconds = $TimeoutSeconds }
    $r = [ordered]@{
        Profile = $EeProfile.Trim(); ProfileFound = $null; ReuseOldCertificate = $null; ClearTextPassword = $null
        TargetCaName = $null; IssuingCaOnEjbca = $null; RefusedByEjbca = $false
        Ok = $true; Summary = $null
    }
    $problems = New-Object System.Collections.Generic.List[string]

    $p = Get-EjbcaEndEntityProfile -Name $r.Profile @soap
    $r.ProfileFound = [bool]$p.Found
    if (-not $p.Found) {
        $r.Ok = $false
        $r.Summary = "EJBCA has no end entity profile '$($r.Profile)' (the profile the keys are imported with)."
        return [pscustomobject]$r
    }
    $r.ReuseOldCertificate = [bool]$p.ReuseOldCertificate
    $r.ClearTextPassword = [bool]$p.ClearTextPassword
    if (-not $r.ClearTextPassword) {
        $problems.Add("the end entity profile '$($r.Profile)' does not allow a clear-text password, which the run gives every end entity for its recovery (in the profile: 'Clear text password' - Use)")
    }

    $what = 'every recovery makes EJBCA issue a certificate of its own, which the run revokes right away'
    if ($r.ReuseOldCertificate) {
        $what = "the end entity profile '$($r.Profile)' reuses the original certificate: EJBCA hands it back with the key and issues nothing"
        # ... but only when the CA on EJBCA is the CA that signed the original certificates
        if (-not $SourceCaCertificate -and $AdcsCaConfig) {
            try { $SourceCaCertificate = (Get-AdcsCaCertificate -CaConfig $AdcsCaConfig).Certificate } catch { }
        }
        $ejbcaCaCert = $null
        if ($IssuerDn) {
            $t = Resolve-EjbcaTargetCa -IssuerDn $IssuerDn -Ca @(Get-EjbcaCa @soap)
            if ($t.Verdict -eq 'Found') {
                $r.TargetCaName = $t.TargetCaName
                # Get-EjbcaCaCertificateChain hands its list out as one object (so that an empty chain stays
                # an array): unwrap it until the certificates are the elements; the CA's own is the first.
                try {
                    $chain = @(Get-EjbcaCaCertificateChain -CaName $t.TargetCaName @soap)
                    while ($chain.Count -eq 1 -and $chain[0] -is [System.Array]) { $chain = @($chain[0]) }
                    $ejbcaCaCert = $chain | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509Certificate2] } | Select-Object -First 1
                } catch { $ejbcaCaCert = $null }
            }
        }
        if ($SourceCaCertificate -and $ejbcaCaCert) {
            $m = Test-KeyMaterialMatch -ReferenceCertificate $SourceCaCertificate -CandidateCertificate $ejbcaCaCert
            $r.IssuingCaOnEjbca = [bool]$m.PublicKeyMatch
            if ($r.IssuingCaOnEjbca) {
                $what += " - its CA '$($r.TargetCaName)' is the CA that signed the source certificates"
            } else {
                $r.RefusedByEjbca = $true
                $problems.Add("EJBCA's CA '$($r.TargetCaName)' is NOT the CA that signed the source certificates (another certificate under the source CA's DN: a placeholder): EJBCA refuses every recovery while the profile reuses the original certificate. Use an end entity profile without 'Reuse old certificate', or import the issuing CA into EJBCA with its key")
            }
        } else {
            $what += ' - not checked whether its CA is the CA that signed the source certificates; if it is not, EJBCA refuses every recovery'
        }
    }
    $r.Ok = ($problems.Count -eq 0)
    $r.Summary = (@($what) + @($problems | ForEach-Object { "; $_" })) -join ''
    [pscustomobject]$r
}
