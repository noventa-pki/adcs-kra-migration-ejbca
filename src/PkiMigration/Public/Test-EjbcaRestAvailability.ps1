<#
.SYNOPSIS
    Tests whether the EJBCA REST v2 certificate API is enabled and reachable.
.DESCRIPTION
    GETs /ejbca/ejbca-rest-api/v2/certificate/status. When REST protocols are disabled EJBCA answers
    403 "This service has been disabled."; an unreachable host throws.

    Returns [bool] by default. With -Detailed, returns an object with Available, StatusCode and Error so
    the caller can distinguish "disabled" from "authentication/other".
#>
function Test-EjbcaRestAvailability {
    [CmdletBinding()]
    [OutputType([bool], [pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$BaseUri,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [switch]$AllowUntrustedCertificate,
        [int]$TimeoutSeconds = 30,
        [switch]$Detailed
    )

    $status = $null
    $errorText = $null
    try {
        $r = Invoke-EjbcaRest -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
            -Path '/ejbca/ejbca-rest-api/v2/certificate/status' -Method GET `
            -TimeoutSeconds $TimeoutSeconds -AllowUntrustedCertificate:$AllowUntrustedCertificate
        $status = $r.StatusCode
        if ($r.StatusCode -eq 200) {
            return $(if ($Detailed) { [pscustomobject]@{ Available = $true; StatusCode = 200; Error = $null } } else { $true })
        }
        $errorText = $r.Content
    } catch {
        $errorText = $_.Exception.Message
    }

    if ($Detailed) {
        [pscustomobject]@{ Available = $false; StatusCode = $status; Error = $errorText }
    } else {
        $false
    }
}
