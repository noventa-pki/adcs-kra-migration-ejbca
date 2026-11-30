<#
.SYNOPSIS
    The certificate chain EJBCA holds for one of its CAs (WS getLastCAChain), newest CA certificate first.
.DESCRIPTION
    One SOAP call. A CA EJBCA does not have answers with a fault, which is thrown: an empty list would
    otherwise read as "a CA without certificate".
#>
function Get-EjbcaCaCertificateChain {
    [CmdletBinding()]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2[]])]
    param(
        [Parameter(Mandatory)][string]$CaName,
        [Parameter(Mandatory)][string]$BaseUri,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [switch]$AllowUntrustedCertificate,
        [int]$TimeoutSeconds = 60
    )
    $r = Invoke-EjbcaSoap -Body ("<ws:getLastCAChain><arg0>{0}</arg0></ws:getLastCAChain>" -f (ConvertTo-SoapXmlText $CaName)) `
        -BaseUri $BaseUri -ClientCertificate $ClientCertificate -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
    $fault = Get-EjbcaSoapFault -Content $r.Content
    if ($fault) { throw "EJBCA getLastCAChain fault for CA '$CaName': $fault" }
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($row in (ConvertFrom-EjbcaSoapReturn -Content $r.Content)) {
        if (-not $row.Contains('certificateData') -or -not $row['certificateData']) { continue }
        try {
            $list.Add([System.Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]](ConvertFrom-DoubleBase64 -Text $row['certificateData'])))
        } catch { }
    }
    , $list.ToArray()
}
