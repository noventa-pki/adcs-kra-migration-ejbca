<#
.SYNOPSIS
    Tests whether key recovery is enabled in EJBCA System Configuration (and whether the admin may use it), read-only.
.DESCRIPTION
    Calls the SOAP keyRecover operation with a synthetic non-existent probe username. In EJBCA
    (RaMasterApiSessionBean.keyRecoverWS), GlobalConfiguration.getEnableKeyRecovery() is checked
    before looking up the end entity or modifying anything:

      * Key recovery disabled -> EJBCA answers KeyRecoveryNotAvailableException
        ("Key recovery must be enabled in the system configuration in order to execute this command.").
      * Key recovery enabled  -> EJBCA proceeds to findUser and answers NotFoundException
        ("Entity does not exist: ..."), leaving the database untouched.

    When key recovery is enabled, the function also asks isAuthorized for '/ra_functionality/keyrecovery'
    so a missing role rule surfaces before any import. Note: EJBCA's SOAP/REST APIs do not expose a CA's
    individual keyEncryptKey binding, so that binding must still be verified in Admin Web.
.PARAMETER BaseUri
    EJBCA base URI.
.PARAMETER ClientCertificate
    WS admin client certificate (with private key).
.PARAMETER AllowUntrustedCertificate
    Accept an EJBCA TLS certificate this machine does not trust (lab).
.PARAMETER TimeoutSeconds
    Timeout of each SOAP call.
.OUTPUTS
    Enabled ($true, $false, or $null when EJBCA did not give a conclusive answer),
    Authorized ($true, $false, or $null), Ok ($false only when disabled or unauthorized),
    Detail (one-line summary for logs/UI), Error (raw fault/exception text or $null).
.EXAMPLE
    Test-EjbcaKeyRecovery -BaseUri https://ejbca:8443 -ClientCertificate $c -AllowUntrustedCertificate
#>
function Test-EjbcaKeyRecovery {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$BaseUri,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [switch]$AllowUntrustedCertificate,
        [int]$TimeoutSeconds = 30
    )

    $probeUser = '__pkimig_keyrecovery_probe__'
    $body = "<ws:keyRecover><arg0>$probeUser</arg0><arg1>0</arg1><arg2>CN=pkimig-probe</arg2></ws:keyRecover>"
    $enabled = $null
    $authorized = $null
    $errorText = $null

    try {
        $r = Invoke-EjbcaSoap -Body $body -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
            -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
        $content = [string]$r.Content
        $fault = Get-EjbcaSoapFault -Content $content

        if ($content -match 'KeyRecoveryNotAvailableException' -or
            ($fault -and $fault -match '(?i)key\s*recovery\s+(must|have|has)\s+to\s+be\s+enabled|key\s*recovery\s+is\s+(not\s+enabled|disabled)')) {
            $enabled = $false
            $errorText = if ($fault) { $fault } else { 'Key recovery is disabled in EJBCA System Configuration.' }
        } elseif ($content -match 'NotFoundException' -or
                  ($fault -and $fault -match '(?i)Entity does not exist|User\s+.*\s+does not exist|No such end entity|Wrong username or password')) {
            $enabled = $true
            try {
                $authorized = Test-EjbcaAuthorization -Resource '/ra_functionality/keyrecovery' -BaseUri $BaseUri `
                    -ClientCertificate $ClientCertificate -AllowUntrustedCertificate:$AllowUntrustedCertificate `
                    -TimeoutSeconds $TimeoutSeconds
            } catch { $authorized = $null }
        } else {
            $errorText = if ($fault) { $fault } else { "unexpected response (HTTP $($r.StatusCode))" }
        }
    } catch {
        $errorText = $_.Exception.Message
    }

    if ($enabled -eq $false) {
        $detail = "key recovery is DISABLED in EJBCA System Configuration ($errorText). Enable it in EJBCA Admin Web (System Configuration -> Basic Configurations -> Enable Key Recovery -> Save) and ensure the target CA has an RSA keyEncryptKey."
        return [pscustomobject]@{ Enabled = $false; Authorized = $null; Ok = $false; Detail = $detail; Error = $errorText }
    }
    if ($enabled -eq $true) {
        if ($authorized -eq $false) {
            $detail = 'key recovery is enabled in EJBCA System Configuration, but this administrator certificate is NOT authorized for /ra_functionality/keyrecovery'
            return [pscustomobject]@{ Enabled = $true; Authorized = $false; Ok = $false; Detail = $detail; Error = $null }
        }
        $detail = 'key recovery is enabled in EJBCA System Configuration (confirm the target CA also has an RSA keyEncryptKey in Admin Web)'
        return [pscustomobject]@{ Enabled = $true; Authorized = $authorized; Ok = $true; Detail = $detail; Error = $null }
    }

    $detail = "could not determine whether key recovery is enabled on EJBCA ($errorText)"
    [pscustomobject]@{ Enabled = $null; Authorized = $null; Ok = $true; Detail = $detail; Error = $errorText }
}
