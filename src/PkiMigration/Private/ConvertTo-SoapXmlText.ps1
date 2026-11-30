<#
.SYNOPSIS
    Escapes a value for safe inclusion in a SOAP request body.
.DESCRIPTION
    The SOAP bodies in this module are built by string interpolation, and several interpolated values
    come from certificate contents (subject/issuer DNs) or from passwords. An unescaped '&' or '<'
    breaks the request, and a crafted DN such as "</arg0><arg1>..." would inject extra XML into an
    EJBCA admin call. Wrap every interpolated value with this helper.

    The error message never includes the value itself (it can be a password).
.EXAMPLE
    $body = "<ws:getCertificate><arg0>$serial</arg0><arg1>$(ConvertTo-SoapXmlText $issuer)</arg1></ws:getCertificate>"
#>
function ConvertTo-SoapXmlText {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()][AllowEmptyString()][string]$Value
    )

    if ($null -eq $Value) { return $null }
    try {
        [System.Security.SecurityElement]::Escape([string]$Value)
    } catch {
        throw ("Value of length {0} cannot be represented in XML ({1})." -f ([string]$Value).Length, $_.Exception.Message)
    }
}
