<#
.SYNOPSIS
    Says why an EJBCA CA that has a source issuer DN cannot take that CA's certificates - or that it can.
.DESCRIPTION
    Two things besides the DN make a CA unusable for a migration: it is not active, or it is not an
    X.509 CA. What is not known is not held against the CA: a status the caller could not read
    (the web service does not give it) counts as active.
    Returns $null when the CA can take the certificates, otherwise Code ('Inactive' or 'WrongType')
    and the Reason in words.
.PARAMETER Ca
    A CA object (from Get-EjbcaCa): Name, Status, CaTypeName.
.EXAMPLE
    Get-EjbcaCaSuitability -Ca $ca
#>
function Get-EjbcaCaSuitability {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]$Ca
    )

    $status = [string]$Ca.Status
    $typeName = [string]$Ca.CaTypeName
    if ($status -and $status -ne '1') {
        [pscustomobject]@{ Code = 'Inactive'; Reason = "CA '$($Ca.Name)' matched but status=$status (not active); activate it before migrating" }
    } elseif ($typeName -and $typeName -notmatch '(?i)x\.?509') {
        [pscustomobject]@{ Code = 'WrongType'; Reason = "CA '$($Ca.Name)' matched but is type '$typeName' (not X.509)" }
    } else {
        $null
    }
}
