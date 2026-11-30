<#
.SYNOPSIS
    Looks up an issued certificate in EJBCA by issuer DN and serial number, independent of an end entity.
.DESCRIPTION
    Calls the SOAP operation getCertificate(issuerDN, serialNumber), which searches the CA's certificate
    store. That also finds certificates that are NOT attached to the end entity we would expect - e.g. a
    key imported earlier under a different username - so a reconciliation can report "already migrated"
    instead of "not migrated".

    Returns $null when EJBCA has no certificate with that issuer/serial (the not-found fault is a normal
    outcome, not an error).
.PARAMETER SerialNumber
    Hex serial number, as X509Certificate2.SerialNumber produces it (case insensitive, separators ignored).
.PARAMETER IssuerDn
    Issuer DN of the CA (canonical form, without spaces after the separators).
.EXAMPLE
    Get-EjbcaCertificateBySerial -SerialNumber 7E00000567A2466E8DF88E012D000000000567 `
        -IssuerDn 'CN=PKIMIG-Root-CA,DC=pki-mig,DC=test' -BaseUri https://ejbca:8443 -ClientCertificate $c
#>
function Get-EjbcaCertificateBySerial {
    [CmdletBinding()]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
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
    if (-not $issuer) { throw 'IssuerDn is required for a serial lookup.' }

    # EJBCA signature: getCertificate(certSNinHex, issuerDN) - serial FIRST (see docs/ejbca-soap-api.md)
    $body = "<ws:getCertificate><arg0>$(ConvertTo-SoapXmlText $serial)</arg0><arg1>$(ConvertTo-SoapXmlText $issuer)</arg1></ws:getCertificate>"
    $r = Invoke-EjbcaSoap -Body $body -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
        -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds

    if ($r.Content -match '<faultstring>(.*?)</faultstring>') {
        $fault = $Matches[1]
        if ($fault -match '(?i)does not exist|not found|no such|none found|unknown serial|Invalid certificate') {
            Write-Verbose "No certificate for serial $serial / issuer '$issuer': $fault"
            return $null
        }
        throw "EJBCA getCertificate fault: $fault"
    }

    # getCertificate returns <certificateData> (base64 of base64); some builds answer <return>
    $m = [regex]::Match($r.Content, '<certificateData>(.*?)</certificateData>', 'Singleline')
    if (-not $m.Success) { $m = [regex]::Match($r.Content, '<return>(.*?)</return>', 'Singleline') }
    if (-not $m.Success) {
        Write-Verbose "getCertificate returned no certificate payload for serial $serial."
        return $null
    }

    # EJBCA answers with a double-base64 payload (like findCerts/pkcs12Req) - use the shared decoder
    $bytes = ConvertFrom-DoubleBase64 -Text $m.Groups[1].Value
    if (-not $bytes -or $bytes.Length -lt 3) {
        Write-Verbose "getCertificate returned an empty payload for serial $serial."
        return $null
    }
    [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$bytes)
}
