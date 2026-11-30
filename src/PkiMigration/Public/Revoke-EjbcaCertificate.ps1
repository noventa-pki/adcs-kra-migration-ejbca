<#
.SYNOPSIS
    Revokes one certificate on EJBCA and checks that EJBCA reports it as revoked (SOAP).
.DESCRIPTION
    The WS operation revokeCert(issuerDN, certificateSN, reason), then checkRevokationStatus: a
    revocation EJBCA accepted but does not report is thrown, not reported as a success. A certificate
    that is already revoked is left as it is (AlreadyRevoked). Revoking a certificate does not change
    its end entity's status and does not touch the end entity's other certificates.
    The reason should not be "key compromise" for a certificate nobody used: the default is
    Unspecified.
.PARAMETER SerialNumber
    The certificate's serial number (hex).
.PARAMETER IssuerDn
    The issuer DN of the certificate: the DN of an EJBCA CA.
.PARAMETER Reason
    The CRL reason (0 Unspecified, 4 Superseded, 5 Cessation of operation, ...).
.PARAMETER BaseUri
    EJBCA base URI.
.PARAMETER ClientCertificate
    Client certificate (with private key) authorised for the EJBCA WS.
.PARAMETER AllowUntrustedCertificate
    Accept an EJBCA TLS certificate this machine does not trust (lab).
.PARAMETER TimeoutSeconds
    Timeout of a SOAP call.
.OUTPUTS
    Revoked, AlreadyRevoked, Reason, ReasonName, RevocationDateUtc, SerialNumber, IssuerDn.
.EXAMPLE
    Revoke-EjbcaCertificate -SerialNumber 1A2B -IssuerDn 'CN=CA1,DC=lab' -BaseUri https://ejbca:8443 -ClientCertificate $c
#>
function Revoke-EjbcaCertificate {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$SerialNumber,
        [Parameter(Mandatory)][string]$IssuerDn,
        [ValidateSet(0, 1, 2, 3, 4, 5, 6, 8, 9, 10)][int]$Reason = 0,
        [Parameter(Mandatory)][string]$BaseUri,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [switch]$AllowUntrustedCertificate,
        [int]$TimeoutSeconds = 60
    )
    $serial = ($SerialNumber -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    if (-not $serial) { throw "SerialNumber '$SerialNumber' contains no hex digits." }
    $issuer = ($IssuerDn -replace ',\s+', ',').Trim()
    if (-not $issuer) { throw 'IssuerDn is required for a revocation.' }
    $common = @{ BaseUri = $BaseUri; ClientCertificate = $ClientCertificate; AllowUntrustedCertificate = $AllowUntrustedCertificate; TimeoutSeconds = $TimeoutSeconds }

    $before = Get-EjbcaCertificateStatus -SerialNumber $serial -IssuerDn $issuer @common
    if (-not $before.Present) { throw "EJBCA does not hold a certificate with serial $serial issued by '$issuer'." }
    $result = [ordered]@{
        Revoked = $true; AlreadyRevoked = [bool]$before.Revoked; Reason = $before.Reason
        ReasonName = $before.ReasonName; RevocationDateUtc = $before.RevocationDateUtc
        SerialNumber = $serial; IssuerDn = $issuer
    }
    if ($before.Revoked) { return [pscustomobject]$result }

    $r = Invoke-EjbcaSoap -Body ("<ws:revokeCert><arg0>{0}</arg0><arg1>{1}</arg1><arg2>{2}</arg2></ws:revokeCert>" -f `
        (ConvertTo-SoapXmlText $issuer), (ConvertTo-SoapXmlText $serial), $Reason) @common
    $fault = Get-EjbcaSoapFault -Content $r.Content
    if ($fault -and $fault -notmatch '(?i)revoked') { throw "EJBCA revokeCert fault: $fault" }

    $after = Get-EjbcaCertificateStatus -SerialNumber $serial -IssuerDn $issuer @common
    if (-not $after.Present -or -not $after.Revoked) {
        throw $(if ($fault) { "EJBCA revokeCert fault: $fault" } else { "EJBCA accepted the revocation of certificate $serial but does not report it as revoked." })
    }
    $result.Reason = $after.Reason
    $result.ReasonName = $after.ReasonName
    $result.RevocationDateUtc = $after.RevocationDateUtc
    [pscustomobject]$result
}
