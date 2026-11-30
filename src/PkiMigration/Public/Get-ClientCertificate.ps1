<#
.SYNOPSIS
    Lists candidate client certificates from a Windows certificate store for EJBCA WS auth.
.DESCRIPTION
    Enumerates the store (default CurrentUser\My) and returns certificates that have a private key.
    By default a certificate is included when it carries the Client Authentication EKU
    (1.3.6.1.5.5.7.3.2) OR has no EKU extension (no EKU means unrestricted). Use
    -RequireClientAuthEku to insist on the ClientAuth EKU. HasClientAuthEku is reported per cert so a
    caller can filter further.
.PARAMETER StoreLocation
    CurrentUser (default) or LocalMachine.
.PARAMETER StoreName
    Store name (default My).
.PARAMETER RequireClientAuthEku
    Only return certificates whose EKU includes Client Authentication.
.EXAMPLE
    Get-ClientCertificate | Format-Table Subject,Thumbprint,NotAfter,HasClientAuthEku
#>
function Get-ClientCertificate {
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param(
        [System.Security.Cryptography.X509Certificates.StoreLocation]$StoreLocation = 'CurrentUser',
        [string]$StoreName = 'My',
        [switch]$RequireClientAuthEku
    )

    $clientAuthOid = '1.3.6.1.5.5.7.3.2'
    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($StoreName, $StoreLocation)
    $store.Open('ReadOnly')
    try {
        $out = New-Object System.Collections.Generic.List[object]
        foreach ($c in $store.Certificates) {
            if (-not $c.HasPrivateKey) { continue }
            $ekus = New-Object System.Collections.Generic.List[string]
            $hasEkuExt = $false
            foreach ($e in $c.Extensions) {
                if ($e -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
                    $hasEkuExt = $true
                    foreach ($u in $e.EnhancedKeyUsages) { $ekus.Add([string]$u.Value) }
                }
            }
            $hasClient = $ekus.Contains($clientAuthOid)
            if ($RequireClientAuthEku -and -not $hasClient) { continue }
            if (-not $RequireClientAuthEku -and $hasEkuExt -and -not $hasClient) { continue }
            $out.Add([pscustomobject]@{
                Subject          = $c.Subject
                Issuer           = $c.Issuer
                Thumbprint       = $c.Thumbprint
                NotAfter         = $c.NotAfter
                HasPrivateKey    = $true
                HasClientAuthEku = $hasClient
                Eku              = ($ekus -join ', ')
            })
        }
        Write-Output $out.ToArray()
    } finally { $store.Close() }
}
