<#
.SYNOPSIS
    Returns which of the given serial numbers exist as issued certificates in the CA database (native ICertView).
.DESCRIPTION
    ONE view query lists the serial numbers of all issued certificates and the wanted ones are matched
    here: on the lab that is ~80 ms for 1,268 rows. (Querying per serial would be one COM round trip per
    key, and ICertView cannot OR several values of one column - a second SerialNumber restriction fails
    with E_INVALIDARG.)
    Used by the pre-flight source check, so a whole selection is verified in a single query.
    Returns the serial numbers that were found, in the order they were given (upper-case, as the view
    stores them). Whether a certificate also has an ARCHIVED key is not visible in this view.
.PARAMETER CaConfig
    CA configuration string.
.PARAMETER SerialNumbers
    Serial numbers to look for (any case; empty entries and duplicates ignored).
.EXAMPLE
    Find-AdcsSerialNumbers -CaConfig 'CA01\Root' -SerialNumbers 'AA..','BB..'
#>
function Find-AdcsSerialNumbers {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)][string]$CaConfig,
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$SerialNumbers
    )

    # (a HashSet, not Select-Object -Unique: that is quadratic and takes seconds for a large selection)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    $wanted = New-Object 'System.Collections.Generic.List[string]'
    foreach ($s in $SerialNumbers) {
        $upper = ([string]$s).ToUpperInvariant()
        if ($upper -and $seen.Add($upper)) { $wanted.Add($upper) }
    }
    if ($wanted.Count -eq 0) { return @() }

    $issued = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($row in @(Invoke-CertViewQuery -CaConfig $CaConfig -Column @('SerialNumber') -Restriction @(@{ Column = 'Disposition'; Operator = 'EQ'; Value = 20 }))) {
        $serial = ([string]$row.SerialNumber).ToUpperInvariant()
        if ($serial) { [void]$issued.Add($serial) }
    }
    @($wanted | Where-Object { $issued.Contains($_) })
}
