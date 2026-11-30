<#
.SYNOPSIS
    Lists AD CS certificate templates and flags the ones that archive private keys.
.DESCRIPTION
    Enumerates pKICertificateTemplate objects under
    CN=Certificate Templates,CN=Public Key Services,CN=Services,<Configuration NC> and reads
    msPKI-Private-Key-Flag. The 0x1 bit (CT_FLAG_ARCHIVE) marks a template whose requests archive the
    private key to the CA, i.e. whose certificates can be migrated. Read-only.
.EXAMPLE
    Get-AdcsArchivalTemplate | Where-Object Archive
#>
function Get-AdcsArchivalTemplate {
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param()

    $out = New-Object System.Collections.Generic.List[object]
    try {
        $root = [ADSI]'LDAP://RootDSE'
        $cfg = [string]$root.configurationNamingContext[0]
        if ($cfg) {
            $ct = [ADSI]"LDAP://CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
            foreach ($t in $ct.Children) {
                $name = [string]$t.Properties['cn'].Value
                if (-not $name) { continue }
                $flag = 0
                $raw = $t.Properties['msPKI-Private-Key-Flag'].Value
                if ($null -ne $raw) { try { $flag = [int]$raw } catch { $flag = 0 } }
                $out.Add([pscustomobject]@{
                    Name       = $name
                    Archive    = (($flag -band 0x1) -ne 0)
                    Exportable = (($flag -band 0x10) -ne 0)
                    Flag       = $flag
                })
            }
        }
    } catch { }
    Write-Output $out.ToArray()
}
