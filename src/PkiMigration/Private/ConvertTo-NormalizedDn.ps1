<#
.SYNOPSIS
    Canonicalises a Distinguished Name so two spellings of the same DN compare equal.
.DESCRIPTION
    Normalises whitespace around commas and the '=', upper-cases attribute types, and sorts the RDNs
    so that RDN order and case differences (which AD CS and EJBCA may render differently) do not break
    the subject-DN match used for EJBCA target-CA selection. Comparison is done with the returned
    lower-case canonical string.

    Limitations: minimal handling of escaped commas and multi-valued RDNs; adequate for comparing a CA
    subject DN with an AD CS issuer DN.
.PARAMETER Dn
    The DN string, e.g. 'CN=PKIMIG-Root-CA,DC=pki-mig,DC=test'.
.EXAMPLE
    ConvertTo-NormalizedDn -Dn 'CN=Root,DC=lab'   # -> 'cn=root,dc=lab'
#>
function ConvertTo-NormalizedDn {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Dn
    )

    if (-not $Dn) { return '' }
    $parts = $Dn -split '(?<!\\),'
    $norm = New-Object System.Collections.Generic.List[string]
    foreach ($p in $parts) {
        $t = $p.Trim()
        if (-not $t) { continue }
        $eq = $t.IndexOf('=')
        if ($eq -lt 0) { $norm.Add($t.ToLowerInvariant()); continue }
        $key = $t.Substring(0, $eq).Trim().ToUpperInvariant()
        $val = ($t.Substring($eq + 1).Trim() -replace '\s+', ' ')
        $norm.Add("$key=$val")
    }
    (($norm | Sort-Object) -join ',').ToLowerInvariant()
}
