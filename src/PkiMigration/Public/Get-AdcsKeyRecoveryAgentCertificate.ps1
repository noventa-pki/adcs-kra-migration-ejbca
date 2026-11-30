<#
.SYNOPSIS
    Lists Key Recovery Agent (KRA) certificates available to a KRA host (including expired ones).
.DESCRIPTION
    A KRA host may hold MULTIPLE KRA certificates - one per KRA generation/key rotation - and some of
    them may be EXPIRED. Expired KRA certificates are still REQUIRED to decrypt recovery blobs that
    were encrypted to them; never delete them until every archived key that used them has been
    migrated/recovered. This function enumerates the KRA certificates in a certificate store
    (CurrentUser or LocalMachine, My by default) and reports validity, private-key presence and
    whether each one is expired. certutil -RecoverKey automatically selects the KRA private key that
    matches the blob's recipient, so all historical KRA certificates (valid and expired) must remain
    present in the store for recovery to work.
.PARAMETER StoreLocation
    CurrentUser (default; the interactive KRA operator) or LocalMachine.
.PARAMETER StoreName
    Store name (default 'My').
.PARAMETER KraEkuOid
    Key Recovery Agent EKU OID (default 1.3.6.1.4.1.311.21.6).
.PARAMETER ValidOnly
    When set, return only non-expired KRA certificates. Default: return ALL (including expired), which
    is what recovery typically needs.
.EXAMPLE
    Get-AdcsKeyRecoveryAgentCertificate | Format-Table Subject,Thumbprint,NotAfter,IsExpired,HasPrivateKey
#>
function Get-AdcsKeyRecoveryAgentCertificate {
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param(
        [System.Security.Cryptography.X509Certificates.StoreLocation]$StoreLocation = 'CurrentUser',
        [string]$StoreName = 'My',
        [string]$KraEkuOid = '1.3.6.1.4.1.311.21.6',
        [switch]$ValidOnly
    )

    $path = "Cert:\$StoreLocation\$StoreName"
    if (-not (Test-Path -LiteralPath $path)) { throw "Certificate store '$path' not found." }

    $now = Get-Date
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($c in Get-ChildItem -Path $path) {
        if (-not (Test-CertificateHasEku -Certificate $c -EkuOid $KraEkuOid)) { continue }
        $expired = ($c.NotAfter -lt $now)
        if ($ValidOnly -and $expired) { continue }
        $out.Add([pscustomobject]@{
            Subject        = $c.Subject
            Thumbprint     = $c.Thumbprint
            NotBefore      = $c.NotBefore
            NotAfter       = $c.NotAfter
            IsExpired      = $expired
            HasPrivateKey  = $c.HasPrivateKey
            StoreLocation  = $StoreLocation
            StoreName      = $StoreName
        })
    }
    Write-Output $out.ToArray()
}
