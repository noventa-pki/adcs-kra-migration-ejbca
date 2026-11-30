<#
.SYNOPSIS
    Whether two serial numbers name the same certificate, whatever their spelling.
#>
function Test-SameSerialNumber {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][AllowNull()][AllowEmptyString()][string]$A,
        [Parameter(Mandatory)][AllowNull()][AllowEmptyString()][string]$B
    )
    $ka = ConvertTo-PkiSerialKey $A
    return ($ka -ne '' -and $ka -eq (ConvertTo-PkiSerialKey $B))
}
