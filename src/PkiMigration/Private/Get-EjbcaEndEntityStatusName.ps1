<#
.SYNOPSIS
    The name EJBCA gives to an end entity's status.
.DESCRIPTION
    EJBCA's WS answers with the number (EndEntityConstants); the name is what an operator reads.
    Pure function.
#>
function Get-EjbcaEndEntityStatusName {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][int]$Status)
    switch ($Status) {
        10 { 'New' }
        11 { 'Failed' }
        20 { 'Initialized' }
        30 { 'In process' }
        40 { 'Generated' }
        50 { 'Revoked' }
        60 { 'Historical' }
        70 { 'Key recovery' }
        default { "Status $Status" }
    }
}
