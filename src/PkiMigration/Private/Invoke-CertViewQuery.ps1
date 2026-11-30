<#
.SYNOPSIS
    Queries the AD CS CA database with the native certificate-services view COM interface.
.DESCRIPTION
    Replaces `certutil -view` with the documented ICertView/ICertView2 interface (CCertView,
    ProgID CertificateAuthority.View). Columns are addressed by schema name (GetColumnIndex) and
    rows are read with IEnumCERTVIEWROW/IEnumCERTVIEWCOLUMN. Values are returned with the
    CV_OUT_BASE64HEADER flag, which yields the natural representation for string/number columns.

    COM objects are explicitly released and the run is GC-collected: each open view consumes a CA
    database session, and long loops (e.g. a per-key reconciliation) otherwise exhaust them.
.PARAMETER CaConfig
    CA configuration string, e.g. 'CA01\Contoso-Root-CA'.
.PARAMETER Column
    Result columns (schema names), e.g. 'RequestID','SerialNumber'.
.PARAMETER Restriction
    Zero or more restrictions: hashtables with Column, Operator ('EQ' default) and Value.
.EXAMPLE
    Invoke-CertViewQuery -CaConfig 'CA01\Root' -Column RequestID,SerialNumber -Restriction @{ Column='Disposition'; Value=20 }
#>
function Invoke-CertViewQuery {
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param(
        [Parameter(Mandatory)][string]$CaConfig,
        [Parameter(Mandatory)][string[]]$Column,
        [hashtable[]]$Restriction
    )

    # CVR_SEEK_* / CVR_SORT_* (certview.h)
    $seek = @{ EQ = 0x1; LT = 0x2; LE = 0x4; GE = 0x8; GT = 0x10 }
    $sortNone = 0

    $rows = New-Object System.Collections.Generic.List[object]
    $view = $null; $rowEnum = $null; $columnEnum = $null
    try {
        $view = New-Object -ComObject CertificateAuthority.View
        $null = $view.OpenConnection($CaConfig)

        $null = $view.SetResultColumnCount([int]$Column.Count)
        foreach ($name in $Column) {
            $index = $view.GetColumnIndex($false, $name)
            $null = $view.SetResultColumn($index)
        }
        if ($Restriction) {
            foreach ($r in $Restriction) {
                $operator = if ($r.Operator) { $seek[[string]$r.Operator] } else { $seek.EQ }
                $index = $view.GetColumnIndex($false, $r.Column)
                $null = $view.SetRestriction($index, $operator, $sortNone, $r.Value)
            }
        }

        $rowEnum = $view.OpenView()
        while (($row = $rowEnum.Next()) -ne -1) {
            $columnEnum = $rowEnum.EnumCertViewColumn()
            $record = [ordered]@{}
            while (($columnIndex = $columnEnum.Next()) -ne -1) {
                $record[$columnEnum.GetName()] = $columnEnum.GetValue(0)
            }
            [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($columnEnum)
            $columnEnum = $null
            $rows.Add([pscustomobject]$record)
        }
    } finally {
        foreach ($o in @($columnEnum, $rowEnum, $view)) {
            if ($o) { try { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($o) } catch { } }
        }
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
    }

    Write-Output $rows.ToArray()
}
