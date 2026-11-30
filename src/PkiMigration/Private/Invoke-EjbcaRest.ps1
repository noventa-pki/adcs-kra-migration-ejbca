<#
.SYNOPSIS
    Sends a REST request to the EJBCA REST API and returns status + response text.
.DESCRIPTION
    EJBCA's REST API (like the WS API) is protected by mutual TLS. This helper uses
    HttpWebRequest for reliable client-certificate support on Windows PowerShell 5.1 and mirrors
    the TLS/connection handling of Invoke-EjbcaSoap.
#>
function Invoke-EjbcaRest {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$BaseUri,     # e.g. https://ejbca.example.com:8443
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [Parameter(Mandatory)][string]$Path,        # e.g. /ejbca/ejbca-rest-api/v2/certificate/status
        [ValidateSet('GET', 'POST', 'PUT', 'DELETE')][string]$Method = 'POST',
        [string]$JsonBody,
        [int]$TimeoutSeconds = 60,
        [switch]$AllowUntrustedCertificate
    )

    Initialize-PkiMigTls -AllowUntrustedCertificate:$AllowUntrustedCertificate

    $uri = ($BaseUri.TrimEnd('/')) + $Path
    $req = [System.Net.HttpWebRequest]::Create($uri)
    $req.Method = $Method
    $req.KeepAlive = $false
    $req.Proxy = $null
    $req.Accept = 'application/json'
    $req.ClientCertificates = New-Object System.Security.Cryptography.X509Certificates.X509CertificateCollection
    [void]$req.ClientCertificates.Add($ClientCertificate)
    $req.Timeout = $TimeoutSeconds * 1000

    if ($PSBoundParameters.ContainsKey('JsonBody') -and $JsonBody) {
        $req.ContentType = 'application/json'
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($JsonBody)
        $req.ContentLength = $bytes.Length
        $stream = $req.GetRequestStream()
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Close()
    } elseif ($Method -ne 'GET') {
        $req.ContentLength = 0
    }

    try {
        $resp = $req.GetResponse()
        $status = [int]$resp.StatusCode
        $reader = New-Object System.IO.StreamReader($resp.GetResponseStream())
        $content = $reader.ReadToEnd()
        $reader.Close(); $resp.Close()
    } catch [System.Net.WebException] {
        $webResp = $_.Exception.Response
        if ($webResp) {
            $status = [int]$webResp.StatusCode
            $reader = New-Object System.IO.StreamReader($webResp.GetResponseStream())
            $content = $reader.ReadToEnd()
            $reader.Close()
        } else {
            throw
        }
    }

    [pscustomobject]@{ StatusCode = $status; Content = $content }
}
