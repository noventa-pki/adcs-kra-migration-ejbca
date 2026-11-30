<#
.SYNOPSIS
    The short form of a certificate serial number under which EJBCA compares two.
.DESCRIPTION
    Hex digits only, without leading zeros, upper-case: EJBCA compares serial numbers without their leading
    zero octet, and the module writes them in different spellings (with separators, lower-case, padded).
.PARAMETER SerialNumber
    A serial number in any spelling.
#>
function ConvertTo-PkiSerialKey {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][AllowNull()][AllowEmptyString()][string]$SerialNumber
    )
    ([string]$SerialNumber -replace '[^0-9A-Fa-f]', '').TrimStart('0').ToUpperInvariant()
}
