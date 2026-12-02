<#
.SYNOPSIS
    Lists AD CS certificate templates and flags the ones that archive private keys.
.DESCRIPTION
    Enumerates pKICertificateTemplate objects under
    CN=Certificate Templates,CN=Public Key Services,CN=Services,<Configuration NC> and reads
    msPKI-Private-Key-Flag, msPKI-Cert-Template-OID, msPKI-Template-Schema-Version and displayName.
    The 0x1 bit (CT_FLAG_ARCHIVE) marks a template whose requests archive the private key to the CA,
    i.e. whose certificates can be migrated.

    In the AD CS CA database, Schema Version 1 templates are recorded in the CertificateTemplate column
    by their common name (Name), while Schema Version 2, 3 and 4 templates (every custom/duplicated
    template) are recorded by their OID (msPKI-Cert-Template-OID). DatabaseValue carries whichever value
    ICertView expects for that template. Read-only.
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
                $displayName = [string]$t.Properties['displayName'].Value
                if (-not $displayName) { $displayName = $name }
                $oid = [string]$t.Properties['msPKI-Cert-Template-OID'].Value
                if (-not $oid) { $oid = $null }
                $schemaVersion = 1
                $rawVer = $t.Properties['msPKI-Template-Schema-Version'].Value
                if ($null -ne $rawVer) { try { $schemaVersion = [int]$rawVer } catch { $schemaVersion = 1 } }
                $dbValue = if ($schemaVersion -ge 2 -and $oid) { $oid } else { $name }
                $out.Add([pscustomobject]@{
                    Name          = $name
                    DisplayName   = $displayName
                    Oid           = $oid
                    SchemaVersion = $schemaVersion
                    DatabaseValue = $dbValue
                    Archive       = (($flag -band 0x1) -ne 0)
                    Exportable    = (($flag -band 0x10) -ne 0)
                    Flag          = $flag
                })
            }
        }
    } catch { }
    Write-Output $out.ToArray()
}
