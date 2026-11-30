<#
.SYNOPSIS
    Posts a SOAP request to the EJBCA WS and returns the raw XML response.
.DESCRIPTION
    EJBCA WS is protected by mutual TLS. This helper POSTs a body (already containing
    <soap:Body> inner content or a full envelope) with a client certificate and returns
    the response text plus status. Uses HttpWebRequest for reliable client-certificate
    support on Windows PowerShell 5.1.
#>
function Invoke-EjbcaSoap {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$Body,
        [Parameter(Mandatory)][string]$BaseUri,     # e.g. https://ejbca.example.com
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [string]$Path = '/ejbca/ejbcaws/ejbcaws',
        [int]$TimeoutSeconds = 60,
        [string]$SoapAction = '',
        [switch]$AllowUntrustedCertificate
    )

    if (-not $Body.TrimStart().StartsWith('<')) { throw 'Body must be XML.' }

    # If caller passed only an operation element, wrap it in an envelope.
    if ($Body -notmatch 'soap:Envelope' -and $Body -notmatch 'soapenv:Envelope') {
        $Body = @"
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:ws="http://ws.protocol.core.ejbca.org/">
  <soapenv:Header/>
  <soapenv:Body>$Body</soapenv:Body>
</soapenv:Envelope>
"@
    }

    Initialize-PkiMigTls -AllowUntrustedCertificate:$AllowUntrustedCertificate

    $uri = ($BaseUri.TrimEnd('/')) + $Path
    $req = [System.Net.HttpWebRequest]::Create($uri)
    $req.Method = 'POST'
    $req.ContentType = 'text/xml; charset=utf-8'
    $req.KeepAlive = $false
    $req.Proxy = $null
    if ($SoapAction) { $req.Headers.Add('SOAPAction', $SoapAction) }
    $req.ClientCertificates = New-Object System.Security.Cryptography.X509Certificates.X509CertificateCollection
    [void]$req.ClientCertificates.Add($ClientCertificate)
    $req.Timeout = $TimeoutSeconds * 1000

    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Body)
    $req.ContentLength = $bytes.Length
    $stream = $req.GetRequestStream()
    $stream.Write($bytes, 0, $bytes.Length)
    $stream.Close()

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

    [pscustomobject]@{
        StatusCode = $status
        Content    = $content
    }
}
