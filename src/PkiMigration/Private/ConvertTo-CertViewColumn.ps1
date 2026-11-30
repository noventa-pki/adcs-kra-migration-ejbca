<#
.SYNOPSIS
    Maps requested column names (certutil -out style) to CA-database view schema names.
.DESCRIPTION
    Pure helper. Accepts one or more comma separated lists and returns objects with the requested
    name and the corresponding view column. A small alias table covers certutil names that differ
    from the schema (for example Subject -> DistinguishedName). Unit-testable.
.PARAMETER Out
    One or more comma separated column lists, e.g. 'RequestID,SerialNumber'.
.PARAMETER Alias
    Optional hashtable of requested-name -> view-name aliases.
.EXAMPLE
    ConvertTo-CertViewColumn -Out 'RequestID,SerialNumber,Subject'
#>
function ConvertTo-CertViewColumn {
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Out,
        [hashtable]$Alias
    )

    $map = New-Object System.Collections.Generic.List[object]
    foreach ($list in $Out) {
        foreach ($raw in ($list -split ',')) {
            $name = $raw.Trim()
            if (-not $name) { continue }
            $view = if ($Alias -and $Alias.ContainsKey($name)) { $Alias[$name] } else { $name }
            $map.Add([pscustomobject]@{ Requested = $name; View = $view })
        }
    }
    Write-Output $map.ToArray()
}
