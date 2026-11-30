<#
.SYNOPSIS
    Revokes the certificates EJBCA issued itself for one end entity (SOAP) - what earlier recoveries left behind.
.DESCRIPTION
    Every recovery makes EJBCA issue a certificate of its own around the recovered key. Recoveries made
    before the module revoked them (and a recovery whose revocation EJBCA refused) leave such
    certificates valid; this function revokes them for one end entity.

    Without -SerialNumber it takes the certificates of the end entity that EJBCA's own CA signed and
    that are not revoked (Get-EjbcaArchivedCertificate tells them from the imported original by their
    signatures) and never touches an imported original. When the end entity has no imported original
    among its certificates, the signature cannot tell the two kinds apart - that is the case when EJBCA
    holds the issuing CA's own key - and the function refuses: name the certificates with -SerialNumber.

    With -SerialNumber it revokes exactly those certificates of the end entity. An imported original is
    then left alone unless -Force is given (naming one by mistake must not revoke it).

    A certificate is revoked with Revoke-EjbcaCertificate, which checks that EJBCA reports it revoked.
    One that could not be revoked is in Failed and a warning - never a silent success.
.PARAMETER Username
    The end entity's username.
.PARAMETER SerialNumber
    Only these certificates (hex serial numbers).
.PARAMETER CaName
    The end entity's CA on EJBCA. Looked up with the end entity when not given.
.PARAMETER Force
    With -SerialNumber: revoke a certificate even where it is an imported original.
.PARAMETER Reason
    The CRL reason (default 0, Unspecified).
.PARAMETER BaseUri
    EJBCA base URI.
.PARAMETER ClientCertificate
    Client certificate (with private key) authorised for the EJBCA WS.
.PARAMETER AllowUntrustedCertificate
    Accept an EJBCA TLS certificate this machine does not trust (lab).
.PARAMETER TimeoutSeconds
    Timeout of a SOAP call.
.OUTPUTS
    Username, Revoked, AlreadyRevoked, Skipped, Failed, NotFound (each a list of serial numbers; Failed
    and Skipped say why).
.EXAMPLE
    Revoke-EjbcaIssuedCertificate -Username 'mig-1a2b' -BaseUri https://ejbca:8443 -ClientCertificate $c
.EXAMPLE
    Find-EjbcaEndEntity -SearchText 'ou=sales' -BaseUri https://ejbca:8443 -ClientCertificate $c |
        ForEach-Object { Revoke-EjbcaIssuedCertificate -Username $_.Username -BaseUri https://ejbca:8443 -ClientCertificate $c }
#>
function Revoke-EjbcaIssuedCertificate {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$Username,
        [string[]]$SerialNumber,
        [string]$CaName,
        [switch]$Force,
        [ValidateSet(0, 1, 2, 3, 4, 5, 6, 8, 9, 10)][int]$Reason = 0,
        [Parameter(Mandatory)][string]$BaseUri,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [switch]$AllowUntrustedCertificate,
        [int]$TimeoutSeconds = 60
    )
    $user = $Username.Trim()
    if (-not $user) { throw 'The username is empty.' }
    $rows = @(Get-EjbcaArchivedCertificate -Username $user -CaName $CaName -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
        -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds)

    $revoked = New-Object System.Collections.Generic.List[string]
    $already = New-Object System.Collections.Generic.List[string]
    $skipped = New-Object System.Collections.Generic.List[string]
    $failed = New-Object System.Collections.Generic.List[string]
    $notFound = New-Object System.Collections.Generic.List[string]
    # EJBCA compares serial numbers without their leading zero octet
    $same = { param($a, $b) (([string]$a -replace '[^0-9A-Fa-f]', '').TrimStart('0')) -eq (([string]$b -replace '[^0-9A-Fa-f]', '').TrimStart('0')) }

    if ($SerialNumber) {
        foreach ($s in $SerialNumber) {
            $hits = @($rows | Where-Object { & $same $_.SerialNumber $s })
            if ($hits.Count -eq 0) { $notFound.Add([string]$s); continue }
            $c = $hits[0]
            if ($c.Source -eq 'Original' -and -not $Force) {
                $skipped.Add(("{0}: an imported original, not a certificate EJBCA issued (-Force to revoke it anyway)" -f $c.SerialNumber))
                continue
            }
            if ($c.Revoked -eq $true) { $already.Add($c.SerialNumber); continue }
            if ($null -eq $c.Revoked) { $skipped.Add(("{0}: revocation state unknown ({1})" -f $c.SerialNumber, $c.StatusError)); continue }
            try {
                $null = Revoke-EjbcaCertificate -SerialNumber $c.SerialNumber -IssuerDn $c.IssuerDn -Reason $Reason `
                    -BaseUri $BaseUri -ClientCertificate $ClientCertificate -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
                $revoked.Add($c.SerialNumber)
            } catch {
                $failed.Add(("{0}: {1}" -f $c.SerialNumber, $_.Exception.Message))
                Write-Warning "Certificate $($c.SerialNumber) of '$user' could not be revoked: $($_.Exception.Message)"
            }
        }
    } else {
        if (@($rows | Where-Object { $_.Source -eq 'Original' }).Count -eq 0) {
            throw ("Cannot tell EJBCA's certificates from imported ones for end entity '{0}': none of its {1} certificate(s) is signed by another CA, so EJBCA may hold the issuing CA's key. Name the certificates with -SerialNumber." -f $user, $rows.Count)
        }
        foreach ($c in @($rows | Where-Object { $_.Source -eq 'EjbcaIssued' })) {
            if ($c.Revoked -eq $true) { $already.Add($c.SerialNumber); continue }
            if ($null -eq $c.Revoked) { $skipped.Add(("{0}: revocation state unknown ({1})" -f $c.SerialNumber, $c.StatusError)); continue }
            try {
                $null = Revoke-EjbcaCertificate -SerialNumber $c.SerialNumber -IssuerDn $c.IssuerDn -Reason $Reason `
                    -BaseUri $BaseUri -ClientCertificate $ClientCertificate -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
                $revoked.Add($c.SerialNumber)
            } catch {
                $failed.Add(("{0}: {1}" -f $c.SerialNumber, $_.Exception.Message))
                Write-Warning "Certificate $($c.SerialNumber) of '$user' could not be revoked: $($_.Exception.Message)"
            }
        }
    }
    if ($notFound.Count -gt 0) { Write-Warning ("Not certificates of end entity '{0}': {1}" -f $user, ($notFound -join ', ')) }

    [pscustomobject]@{
        Username        = $user
        Revoked         = $revoked.ToArray()
        AlreadyRevoked  = $already.ToArray()
        Skipped         = $skipped.ToArray()
        Failed          = $failed.ToArray()
        NotFound        = $notFound.ToArray()
    }
}
