<#
.SYNOPSIS
    Parses certutil-style restrictions ('Col=Value;Col2=Value') into CA-database view restrictions.
.DESCRIPTION
    Pure helper. Numeric values are converted to Int32 so the view restriction matches numeric
    schema columns (for example Disposition). Names are mapped through an optional alias table.
    Unit-testable.
.PARAMETER Restrict
    Restriction string, e.g. 'Disposition=20' or 'Disposition=20;CertificateTemplate=ArchiveTpl'.
.PARAMETER Alias
    Optional hashtable of requested-name -> view-name aliases.
.EXAMPLE
    ConvertTo-CertViewRestriction -Restrict 'Disposition=20'
#>
function ConvertTo-CertViewRestriction {
    [CmdletBinding()]
    [OutputType([hashtable[]])]
    param(
        [string]$Restrict,
        [hashtable]$Alias
    )

    $list = New-Object System.Collections.Generic.List[object]
    if (-not $Restrict) { Write-Output $list.ToArray(); return }

    foreach ($clause in ($Restrict -split ';')) {
        if ($clause -match '^\s*([^=]+?)\s*=\s*(.*)$') {
            $column = $Matches[1].Trim()
            $raw = $Matches[2].Trim()
            if ($Alias -and $Alias.ContainsKey($column)) { $column = $Alias[$column] }
            $value = if ($raw -match '^\d+$') { [int]$raw } else { $raw }
            $list.Add(@{ Column = $column; Operator = 'EQ'; Value = $value })
        }
    }
    Write-Output $list.ToArray()
}
