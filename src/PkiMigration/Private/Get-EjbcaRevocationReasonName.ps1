<#
.SYNOPSIS
    The name EJBCA gives to a certificate revocation reason.
.DESCRIPTION
    The number is the CRL reason EJBCA answers with (-1: not revoked); the name is what an operator
    reads. Pure function.
#>
function Get-EjbcaRevocationReasonName {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][int]$Reason)
    switch ($Reason) {
        -1 { 'Not revoked' }
        0 { 'Unspecified' }
        1 { 'Key compromise' }
        2 { 'CA compromise' }
        3 { 'Affiliation changed' }
        4 { 'Superseded' }
        5 { 'Cessation of operation' }
        6 { 'Certificate hold' }
        8 { 'Remove from CRL' }
        9 { 'Privileges withdrawn' }
        10 { 'AA compromise' }
        default { "Reason $Reason" }
    }
}
