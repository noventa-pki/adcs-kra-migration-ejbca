<#
.SYNOPSIS
    Returns a compiled TLS server-certificate validation callback that accepts any certificate.
.DESCRIPTION
    Used only when -AllowUntrustedCertificate is requested (lab / self-signed EJBCA). A PowerShell
    scriptblock does NOT work as the callback from parallel runspaces (the TLS thread has no runspace),
    so the callback is compiled once with Add-Type and reused process-wide.
#>
function Get-PkiMigTrustCallback {
    if (-not ('PkiMigTrust' -as [type])) {
        try {
            Add-Type -ErrorAction Stop -TypeDefinition @'
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public static class PkiMigTrust {
    public static bool Accept(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) { return true; }
}
'@
        } catch { }
    }
    if ('PkiMigTrust' -as [type]) {
        $mi = ([type]'PkiMigTrust').GetMethod('Accept')
        return [System.Delegate]::CreateDelegate([System.Net.Security.RemoteCertificateValidationCallback], $mi)
    }
    return $null
}
