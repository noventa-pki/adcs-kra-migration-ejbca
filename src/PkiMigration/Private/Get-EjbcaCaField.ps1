<#
.SYNOPSIS
    Reads one field of one CA over the EJBCA command line (ejbca.sh ca getcafield).
.DESCRIPTION
    For a CA that is known by name: its status ("1" = active) or its type (caTypeAsString). Returns
    the value as the command line reports it, or $null when it did not answer one. A command line
    that cannot be reached throws (Invoke-EjbcaCli). Reads only: nothing is changed on EJBCA.
.PARAMETER CaName
    The CA's name on EJBCA.
.PARAMETER Field
    The field: status, caTypeAsString, ...
.PARAMETER Transport
    How the EJBCA command line is reached (Invoke-EjbcaCli).
.PARAMETER TimeoutSeconds
    CLI timeout.
.EXAMPLE
    Get-EjbcaCaField -CaName 'PKIMIG-Root-CA' -Field status -Transport @{ SshHost = 'ejbca'; Sudo = $true }
#>
function Get-EjbcaCaField {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$CaName,
        [Parameter(Mandatory)][string]$Field,
        [Parameter(Mandatory)][hashtable]$Transport,
        [int]$TimeoutSeconds = 120
    )

    $t = @{ Arguments = @('ca', 'getcafield', '--caname', $CaName, '--field', $Field); TimeoutSeconds = $TimeoutSeconds }
    foreach ($k in $Transport.Keys) { $t[$k] = $Transport[$k] }
    $r = Invoke-EjbcaCli @t
    if (($r.StdOut + $r.StdErr) -match "returned value '(.*?)'") { return $Matches[1] }
    $null
}
