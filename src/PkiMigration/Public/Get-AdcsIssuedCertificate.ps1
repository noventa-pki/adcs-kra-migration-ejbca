<#
.SYNOPSIS
    Lists certificates issued by an AD CS CA.
.DESCRIPTION
    Uses the native certificate-services view (ICertView/CCertView) instead of `certutil -view`.
    Defaults to issued certificates (Disposition=20) but any restriction can be supplied.
.PARAMETER CaConfig
    CA configuration string, e.g. 'CA01\Contoso-Root-CA'.
.PARAMETER Restrict
    Restriction expression, e.g. 'Disposition=20' or 'Disposition=20;CertificateTemplate=ArchiveTpl'.
.PARAMETER Out
    Requested output columns (comma separated). 'Subject' is aliased to the view's DistinguishedName.
.EXAMPLE
    Get-AdcsIssuedCertificate -CaConfig 'PKIMIG-CA01\PKIMIG-Root-CA'
#>
function Get-AdcsIssuedCertificate {
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param(
        [Parameter(Mandatory)][string]$CaConfig,
        [string]$Restrict = 'Disposition=20',
        [string]$Out = 'RequestID,SerialNumber,NotBefore,NotAfter,Subject,Disposition,RequesterName',
        # Accepted for backward compatibility; unused (captured by the native ICertView path).
        [string]$CertUtilPath = 'certutil',
        [int]$TimeoutSeconds = 300
    )

    $alias = @{ 'Subject' = 'DistinguishedName' }
    $columns = @(ConvertTo-CertViewColumn -Out $Out -Alias $alias)
    if ($columns.Count -eq 0) { throw 'No output columns requested.' }
    $restrictions = @(ConvertTo-CertViewRestriction -Restrict $Restrict -Alias $alias)

    $viewColumns = @($columns | Select-Object -ExpandProperty View -Unique)
    $rows = @(Invoke-CertViewQuery -CaConfig $CaConfig -Column $viewColumns -Restriction $restrictions)

    foreach ($row in $rows) {
        $record = [ordered]@{}
        foreach ($c in $columns) { $record[$c.Requested] = $row.($c.View) }
        [pscustomobject]$record
    }
}
