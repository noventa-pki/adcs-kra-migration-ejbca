<#
.SYNOPSIS
    Resolves an AD CS certificate template name to the value stored in the CA database's CertificateTemplate column.
.DESCRIPTION
    Unlike `certutil -view`, COM ICertView.SetRestriction does not translate a template name into its OID.
    In AD CS, Schema Version 1 templates are stored by short name (cn), whereas Schema Version 2/3/4
    templates (every duplicated/custom template) are stored by msPKI-Cert-Template-OID.

    Values that already look like an OID pass through unchanged. When Active Directory is unreachable or
    the template is unknown (or lacks OID/SchemaVersion metadata), the input value is returned unchanged.
.PARAMETER Template
    Template common name (cn), display name, or OID.
.PARAMETER Templates
    Optional template objects from Get-AdcsArchivalTemplate (queried on demand when omitted).
#>
function Resolve-AdcsTemplateValue {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()][AllowEmptyString()][string]$Template,
        [object[]]$Templates
    )

    if (-not $Template) { return $Template }
    $val = $Template.Trim()
    if (-not $val) { return $Template }
    if ($val -match '^\d+(?:\.\d+)+$') { return $val }

    $list = if ($PSBoundParameters.ContainsKey('Templates') -and $null -ne $Templates) {
        @($Templates)
    } else {
        try { @(Get-AdcsArchivalTemplate) } catch { @() }
    }
    if ($list.Count -eq 0) { return $val }

    $hit = @($list | Where-Object { $_.Name -eq $val }) | Select-Object -First 1
    if (-not $hit) {
        $hit = @($list | Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -eq $val }) | Select-Object -First 1
    }
    if (-not $hit) { return $val }

    if ($hit.PSObject.Properties['DatabaseValue'] -and $hit.DatabaseValue) {
        return [string]$hit.DatabaseValue
    }
    $ver = 1
    if ($hit.PSObject.Properties['SchemaVersion'] -and $null -ne $hit.SchemaVersion) {
        try { $ver = [int]$hit.SchemaVersion } catch { $ver = 1 }
    }
    $oid = if ($hit.PSObject.Properties['Oid']) { [string]$hit.Oid } else { '' }
    if ($ver -ge 2 -and $oid) { return $oid }
    return [string]$hit.Name
}
