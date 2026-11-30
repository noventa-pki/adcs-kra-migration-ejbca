<#
.SYNOPSIS
    Completes a list of EJBCA CAs with the status and the type of those that have a given DN, read over the EJBCA command line.
.DESCRIPTION
    A list of CAs usually comes from the web service, which does not say whether a CA is active (nor,
    for sure, of which type it is). For the CAs of the list that have the DN - they are the ones that
    could be the target of a migration - both are read with Get-EjbcaCaField. Returns copies of the
    CA objects with what was read; a field that could not be read leaves its CA as it was. After the
    first failure nothing more is asked, so an unreachable command line costs one timeout.
    Returns List (the CAs) and Error (why nothing more was read, or $null).
.PARAMETER List
    The CAs (from Get-EjbcaCa).
.PARAMETER Norm
    The source issuer DN after ConvertTo-NormalizedDn.
.PARAMETER Transport
    How the EJBCA command line is reached (Invoke-EjbcaCli).
.PARAMETER TimeoutSeconds
    CLI timeout.
#>
function Update-EjbcaCaStatus {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$List,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Norm,
        [Parameter(Mandatory)][hashtable]$Transport,
        [int]$TimeoutSeconds = 120
    )

    $out = New-Object System.Collections.Generic.List[object]
    $failure = $null
    foreach ($c in $List) {
        $copy = $c
        if ($Norm -and -not $failure -and (Test-EjbcaCaHasIssuerDn -Ca $c -Norm $Norm)) {
            $copy = $c.PSObject.Copy()
            foreach ($spec in @(@{ Field = 'status'; Prop = 'Status' }, @{ Field = 'caTypeAsString'; Prop = 'CaTypeName' })) {
                try {
                    $v = Get-EjbcaCaField -CaName ([string]$c.Name) -Field $spec.Field -Transport $Transport -TimeoutSeconds $TimeoutSeconds
                } catch {
                    $failure = $_.Exception.Message
                    break
                }
                if ($null -eq $v) { continue }
                if ($copy.PSObject.Properties[$spec.Prop]) { $copy.($spec.Prop) = $v }
                else { $copy | Add-Member -NotePropertyName $spec.Prop -NotePropertyValue $v }
            }
        }
        $out.Add($copy)
    }
    [pscustomobject]@{ List = $out.ToArray(); Error = $failure }
}
