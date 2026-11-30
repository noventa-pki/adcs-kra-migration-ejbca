<#
.SYNOPSIS
    The fault text of an EJBCA WS answer, or $null when there is none.
.DESCRIPTION
    EJBCA answers a failed call with HTTP 500 and a <faultstring> in the SOAP body. The text is what
    the caller shows, so it is collapsed to one line here. Pure function.
#>
function Get-EjbcaSoapFault {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Content
    )
    $m = [regex]::Match($Content, '<faultstring>(.*?)</faultstring>', 'Singleline')
    if (-not $m.Success) { return $null }
    ($m.Groups[1].Value -replace '\s+', ' ').Trim()
}
