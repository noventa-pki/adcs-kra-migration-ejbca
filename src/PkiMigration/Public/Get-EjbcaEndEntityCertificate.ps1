<#
.SYNOPSIS
    Returns the certificates EJBCA holds for an end entity (SOAP findCerts).
.DESCRIPTION
    Used to confirm that EJBCA stored the ORIGINAL externally-issued certificate, not just
    the key. Decodes the double-base64 certificateData payloads.
.PARAMETER Username
    End-entity username.
.PARAMETER BaseUri
    EJBCA base URI.
.PARAMETER ClientCertificate
    Authorised client certificate for the EJBCA WS.
#>
function Get-EjbcaEndEntityCertificate {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$Username,
        [Parameter(Mandatory)][string]$BaseUri,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [switch]$OnlyValid = $false,
        [switch]$AllowUntrustedCertificate,
        [int]$TimeoutSeconds = 60
    )

    $valid = if ($OnlyValid) { 'true' } else { 'false' }
    $body = "<ws:findCerts><arg0>$(ConvertTo-SoapXmlText $Username)</arg0><arg1>$valid</arg1></ws:findCerts>"
    $r = Invoke-EjbcaSoap -Body $body -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
        -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds

    if ($r.Content -match '<faultstring>(.*?)</faultstring>') {
        throw "EJBCA findCerts fault: $($Matches[1])"
    }

    $certs = New-Object System.Collections.Generic.List[object]
    foreach ($m in [regex]::Matches($r.Content, '<certificateData>(.*?)</certificateData>', 'Singleline')) {
        $bytes = ConvertFrom-DoubleBase64 -Text $m.Groups[1].Value
        try {
            $c = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$bytes)
            $certs.Add($c)
        } catch { }
    }

    [pscustomobject]@{
        Username = $Username
        Count    = $certs.Count
        Certificates = $certs.ToArray()
        HttpStatus   = $r.StatusCode
    }
}
