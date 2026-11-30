<#
.SYNOPSIS
    Maps a certutil-style search token to ordered CA-database view lookups.
.DESCRIPTION
    `certutil -GetKey <token>` accepts a request id, serial number, common name, distinguished
    name or requester name. This pure helper classifies the token and returns the lookups to try,
    in order, so the caller can stop at the first (unique) hit. Unit-testable.
.PARAMETER SearchToken
    The search token.
.EXAMPLE
    Get-AdcsSearchAttempt -SearchToken '7e00000105b3209b98e718a689000000000105'
#>
function Get-AdcsSearchAttempt {
    [CmdletBinding()]
    [OutputType([hashtable[]])]
    param(
        [Parameter(Mandatory)][string]$SearchToken
    )

    $token = $SearchToken.Trim()
    $attempts = New-Object System.Collections.Generic.List[object]

    # Prefer the more specific serial interpretation before a (short) numeric request id, so an
    # all-digit serial number is not silently resolved to an unrelated request.
    if ($token -match '^[0-9a-fA-F]{8,}$') {
        $attempts.Add(@{ Column = 'SerialNumber'; Value = $token.ToLowerInvariant() })
    }
    # A request id is a 32-bit integer. A number that does not fit in one is a serial number that happens to
    # consist of decimal digits only (how often depends on how the CA builds its serial numbers): it can then
    # only be found by its serial and by name. (Casting it threw, and with it the whole run: found with the
    # 4,595th key of a run of 15,000 in the lab.)
    if ($token -match '^\d+$') {
        $requestId = 0
        if ([int]::TryParse($token, [System.Globalization.NumberStyles]::Integer, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$requestId)) {
            $attempts.Add(@{ Column = 'RequestID'; Value = $requestId })
        }
    }
    $attempts.Add(@{ Column = 'CommonName';        Value = $token })
    $attempts.Add(@{ Column = 'DistinguishedName'; Value = $token })
    $attempts.Add(@{ Column = 'RequesterName';     Value = $token })

    Write-Output $attempts.ToArray()
}
