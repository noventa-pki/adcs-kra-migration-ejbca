<#
.SYNOPSIS
    Says whether an EJBCA CA has a given DN: as its subject DN or as its issuer DN (both compared after normalisation).
.DESCRIPTION
    The one place that decides whether a CA "is" the CA of a source issuer DN: the key recovery and the
    REST key import are addressed by that DN. Pure function.
.PARAMETER Ca
    A CA object (from Get-EjbcaCa): SubjectDn and IssuerDn.
.PARAMETER Norm
    The source issuer DN after ConvertTo-NormalizedDn.
.EXAMPLE
    Test-EjbcaCaHasIssuerDn -Ca $ca -Norm (ConvertTo-NormalizedDn -Dn 'CN=Root,DC=lab')
#>
function Test-EjbcaCaHasIssuerDn {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]$Ca,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Norm
    )

    if (-not $Norm) { return $false }
    (ConvertTo-NormalizedDn -Dn ([string]$Ca.SubjectDn)) -eq $Norm -or
    (ConvertTo-NormalizedDn -Dn ([string]$Ca.IssuerDn)) -eq $Norm
}
