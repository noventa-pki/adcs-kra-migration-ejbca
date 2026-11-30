<#
.SYNOPSIS
    Whether EJBCA has revoked a certificate, and why (SOAP).
.DESCRIPTION
    The WS operation checkRevokationStatus. One SOAP call. EJBCA answers nothing at all for a serial
    number it does not hold: that is reported as Present = $false (an unknown CA is a fault, thrown).
.PARAMETER SerialNumber
    The certificate's serial number (hex).
.PARAMETER IssuerDn
    The issuer DN of the certificate.
.PARAMETER BaseUri
    EJBCA base URI.
.PARAMETER ClientCertificate
    Client certificate (with private key) authorised for the EJBCA WS.
.PARAMETER AllowUntrustedCertificate
    Accept an EJBCA TLS certificate this machine does not trust (lab).
.PARAMETER TimeoutSeconds
    Timeout of the SOAP call.
.OUTPUTS
    Present (EJBCA holds the certificate), Revoked, Reason, ReasonName, RevocationDateUtc,
    SerialNumber, IssuerDn.
.EXAMPLE
    Get-EjbcaCertificateStatus -SerialNumber 1A2B -IssuerDn 'CN=CA1,DC=lab' -BaseUri https://ejbca:8443 -ClientCertificate $c
#>
function Get-EjbcaCertificateStatus {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$SerialNumber,
        [Parameter(Mandatory)][string]$IssuerDn,
        [Parameter(Mandatory)][string]$BaseUri,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [switch]$AllowUntrustedCertificate,
        [int]$TimeoutSeconds = 60
    )
    $serial = ($SerialNumber -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    if (-not $serial) { throw "SerialNumber '$SerialNumber' contains no hex digits." }
    # EJBCA stores/looks up CA DNs without spaces after the separators.
    $issuer = ($IssuerDn -replace ',\s+', ',').Trim()
    if (-not $issuer) { throw 'IssuerDn is required for a status lookup.' }

    $r = Invoke-EjbcaSoap -Body ("<ws:checkRevokationStatus><arg0>{0}</arg0><arg1>{1}</arg1></ws:checkRevokationStatus>" -f `
        (ConvertTo-SoapXmlText $issuer), (ConvertTo-SoapXmlText $serial)) `
        -BaseUri $BaseUri -ClientCertificate $ClientCertificate -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
    $fault = Get-EjbcaSoapFault -Content $r.Content
    if ($fault) { throw "EJBCA checkRevokationStatus fault: $fault" }

    $rows = ConvertFrom-EjbcaSoapReturn -Content $r.Content
    if ($rows.Count -eq 0) {
        return [pscustomobject]@{
            Present = $false; Revoked = $null; Reason = $null; ReasonName = $null; RevocationDateUtc = $null
            SerialNumber = $serial; IssuerDn = $issuer
        }
    }
    $row = $rows[0]
    $reason = -1
    if ($row.Contains('reason')) { [void][int]::TryParse([string]$row['reason'], [ref]$reason) }
    # EJBCA answers the epoch for a certificate that is not revoked
    $date = $null
    if ($reason -ge 0 -and $row.Contains('revocationDate')) {
        $parsed = [datetime]::MinValue
        if ([datetime]::TryParse([string]$row['revocationDate'], [System.Globalization.CultureInfo]::InvariantCulture,
                [System.Globalization.DateTimeStyles]::RoundtripKind, [ref]$parsed)) { $date = $parsed.ToUniversalTime() }
    }
    [pscustomobject]@{
        Present            = $true
        Revoked            = ($reason -ge 0)
        Reason             = $reason
        ReasonName         = Get-EjbcaRevocationReasonName $reason
        RevocationDateUtc  = $date
        SerialNumber       = $serial
        IssuerDn           = $issuer
    }
}
