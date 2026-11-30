<#
.SYNOPSIS
    Applies the process-wide TLS / connection settings used by the EJBCA HTTP helpers.
.DESCRIPTION
    Shared by Invoke-EjbcaSoap and Invoke-EjbcaRest so the settings cannot drift. ServicePointManager
    is process-wide, so this is run once by the caller (the parent runspace) and inherited by workers.

    -AllowUntrustedCertificate installs an accept-all server-certificate callback. Because that
    callback is process-wide, it is taken back out again by the next call that does NOT ask for it:
    otherwise one lab call would silently disable server-certificate validation for every later HTTPS
    request in the process. (Calls that run at the same time must therefore agree on the switch.)
#>
function Initialize-PkiMigTls {
    [CmdletBinding()]
    param(
        [switch]$AllowUntrustedCertificate
    )

    if ($AllowUntrustedCertificate) {
        # Lab only: accept the EJBCA self-signed TLS certificate. Uses a COMPILED callback (a PowerShell
        # scriptblock fails on the TLS thread when called from parallel runspaces).
        $cb = Get-PkiMigTrustCallback
        if ($cb) {
            if (-not $script:PkiMigCallbackOurs) {
                # remember what the process had before ours went in
                $script:PkiMigCallbackSaved = [System.Net.ServicePointManager]::ServerCertificateValidationCallback
                $script:PkiMigCallbackOurs = $true
            }
            $script:PkiMigCallbackDelegate = $cb
            [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $cb
        }
    } elseif ($script:PkiMigCallbackOurs) {
        # put the previous callback back, but only if nobody replaced ours in the meantime
        $current = [System.Net.ServicePointManager]::ServerCertificateValidationCallback
        if ($null -eq $current -or $current.Equals($script:PkiMigCallbackDelegate)) {
            [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $script:PkiMigCallbackSaved
        }
        $script:PkiMigCallbackOurs = $false
    }
    [System.Net.ServicePointManager]::Expect100Continue = $false
    try { [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12 } catch { }
    if ([System.Net.ServicePointManager]::DefaultConnectionLimit -lt 64) {
        [System.Net.ServicePointManager]::DefaultConnectionLimit = 64
    }
}
