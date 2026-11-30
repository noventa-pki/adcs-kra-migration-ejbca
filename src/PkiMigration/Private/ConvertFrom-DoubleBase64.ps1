<#
.SYNOPSIS
    Decodes an EJBCA base64 payload that may be double-encoded.
.DESCRIPTION
    EJBCA SOAP methods such as pkcs12Req and findCerts return *double* base64 payloads:
    the DER bytes are base64-encoded and that ASCII string is then base64-encoded again in
    the XML. This helper whitespace-strips, decodes once, and if the result is still
    base64-looking ASCII (and not an ASN.1 SEQUENCE, 0x30) decodes a second time.
    Returns a byte[].
#>
function ConvertFrom-DoubleBase64 {
    [CmdletBinding()]
    [OutputType([byte[]])]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Text,
        [switch]$Single
    )

    $s = ($Text -replace '\s', '')
    if ([string]::IsNullOrEmpty($s)) { return , ([byte[]]@()) }

    $bytes = [System.Convert]::FromBase64String($s)
    if ($Single) { return , $bytes }

    if ($bytes.Length -ge 1 -and $bytes[0] -eq 0x30) {
        # Looks like an ASN.1 SEQUENCE already (single-encoded).
        return , $bytes
    }

    $ascii = [System.Text.Encoding]::ASCII.GetString($bytes)
    if ($ascii -match '^[A-Za-z0-9+/=\r\n]+$') {
        return , [System.Convert]::FromBase64String(($ascii -replace '\s', ''))
    }

    return , $bytes
}
