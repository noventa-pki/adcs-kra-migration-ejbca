<#
.SYNOPSIS
    Resolves a search token to exactly one row in the AD CS CA database.
.DESCRIPTION
    Uses the native certificate-services view (Invoke-CertViewQuery) to find the request that
    matches a certutil-style search token. Fails if the token is ambiguous or unknown.
.PARAMETER CaConfig
    CA configuration string.
.PARAMETER SearchToken
    Request id, serial number, common name, distinguished name or requester name.
#>
function Resolve-AdcsRequestRow {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$CaConfig,
        [Parameter(Mandatory)][string]$SearchToken
    )

    $columns = 'RequestID', 'SerialNumber', 'CommonName', 'DistinguishedName'
    foreach ($attempt in (Get-AdcsSearchAttempt -SearchToken $SearchToken)) {
        $rows = @(Invoke-CertViewQuery -CaConfig $CaConfig -Column $columns -Restriction @($attempt))
        if ($rows.Count -eq 1) { Write-Output $rows[0]; return }
        if ($rows.Count -gt 1) {
            $ids = ($rows | Select-Object -ExpandProperty RequestID) -join ', '
            throw "Search token '$SearchToken' matched $($rows.Count) CA requests (RequestID: $ids); refine the token."
        }
    }
    throw "No CA request found for search token '$SearchToken'."
}
