<#
.SYNOPSIS
    Verifies WS connectivity to EJBCA and returns the server version (also warms the SOAP client).
.DESCRIPTION
    Calls the WS getEjbcaVersion operation. When -AllowUntrustedCertificate is used it also installs
    the process-wide TLS validation callback and connection settings, which are then inherited by
    parallel runspaces (ServicePointManager is process-wide). Call this once before starting workers.
.PARAMETER BaseUri
    EJBCA base URI.
.PARAMETER ClientCertificate
    WS admin client certificate (with private key).
#>
function Test-EjbcaConnection {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$BaseUri,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [switch]$AllowUntrustedCertificate,
        [int]$TimeoutSeconds = 30
    )
    $r = Invoke-EjbcaSoap -Body '<ws:getEjbcaVersion/>' -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
        -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
    if ($r.Content -match '<return>(.*?)</return>') { return $Matches[1] }
    if ($r.Content -match '<faultstring>(.*?)</faultstring>') { throw "EJBCA WS fault: $($Matches[1])" }
    throw "Unexpected WS response: $($r.Content)"
}
