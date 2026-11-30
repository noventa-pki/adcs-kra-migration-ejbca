<#
.SYNOPSIS
    Builds and validates a migration plan.
.DESCRIPTION
    Normalises a set of source records into migration plan entries and validates them.
    Each entry describes one key to migrate: how to find the source certificate and how
    to name/import it in EJBCA. Throws if required fields are missing or duplicate EJBCA
    usernames are present. Pure function; unit-testable without a lab.
.PARAMETER InputObject
    Objects with at least a SearchToken (certutil -GetKey search token: CN, serial, SHA-1
    thumbprint, key id or UPN). Other fields: Subject, EjbcaUsername, CertProfile,
    EeProfile, CaConfig.
.PARAMETER Path
    Optional CSV containing the same columns.
.PARAMETER DefaultCertProfile
    Certificate profile used by keyrecoveryimport (default ENDUSER).
.PARAMETER DefaultEeProfile
    End-entity profile used by keyrecoveryimport (default EMPTY).
#>
function New-PkiMigrationPlan {
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param(
        [Parameter(ValueFromPipeline)][object[]]$InputObject,
        [string]$Path,
        [string]$DefaultCertProfile = 'ENDUSER',
        [string]$DefaultEeProfile = 'EMPTY',
        [string]$DefaultCaConfig
    )

    begin { $records = New-Object System.Collections.Generic.List[object] }
    process {
        if ($PSBoundParameters.ContainsKey('InputObject') -and $null -ne $InputObject) {
            foreach ($o in $InputObject) { $records.Add($o) }
        }
    }
    end {
        if ($Path) { $records.AddRange(@(Import-Csv -LiteralPath $Path)) }

        if ($records.Count -eq 0) { throw 'No migration records were supplied (use -InputObject or -Path).' }

        $plan = New-Object System.Collections.Generic.List[object]
        $index = 0
        foreach ($r in $records) {
            $index++
            if (-not $r.SearchToken) { throw "Record #$index is missing the required 'SearchToken' field." }

            $username = if ($r.EjbcaUsername) { $r.EjbcaUsername } else { 'mig-' + ($r.SearchToken -replace '[^A-Za-z0-9]', '-').ToLowerInvariant() }
            $plan.Add([pscustomobject]@{
                SearchToken      = [string]$r.SearchToken
                Subject          = if ($r.Subject) { [string]$r.Subject } else { $null }
                EjbcaUsername    = $username
                CertProfile      = if ($r.CertProfile) { [string]$r.CertProfile } else { $DefaultCertProfile }
                EeProfile        = if ($r.EeProfile) { [string]$r.EeProfile } else { $DefaultEeProfile }
                CaConfig         = if ($r.CaConfig) { [string]$r.CaConfig } else { $DefaultCaConfig }
                Status           = 'Planned'
            })
        }

        $dupes = $plan | Group-Object EjbcaUsername | Where-Object Count -gt 1
        if ($dupes) { throw "Duplicate EJBCA usernames in plan: $($dupes.Name -join ', ')" }

        Write-Output -NoEnumerate $plan.ToArray()
    }
}
