<#
.SYNOPSIS
    Lists AD CS CAs (enterprise CA servers) to choose a migration source.
.DESCRIPTION
    Enumerates enterprise CAs from Active Directory (pKIEnrollmentService objects under
    CN=Enrollment Services,CN=Public Key Services,CN=Services,<Configuration NC>) to give the CA name
    and DNS host, from which the CA configuration string ("<host>\<CA name>") is built. Falls back to
    CAs installed on the local machine (registry) for hosts that are not domain-joined or when
    -LocalOnly is used. Read-only.
.PARAMETER LocalOnly
    Skip the Active Directory lookup and list only local CAs from the registry.
.EXAMPLE
    Get-AdcsCaServer
#>
function Get-AdcsCaServer {
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param(
        [switch]$LocalOnly
    )

    $byConfig = @{}

    if (-not $LocalOnly) {
        try {
            $root = [ADSI]'LDAP://RootDSE'
            $cfg = [string]$root.configurationNamingContext[0]
            if ($cfg) {
                $es = [ADSI]"LDAP://CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg"
                foreach ($child in $es.Children) {
                    $name = [string]$child.Properties['cn'].Value
                    $dns = [string]$child.Properties['dNSHostName'].Value
                    if (-not $name) { continue }
                    $config = if ($dns) { "$dns\$name" } else { $null }
                    $subjectDn = $null
                    try {
                        $raw = $child.Properties['cACertificate'].Value
                        if ($raw) {
                            $der = if ($raw -is [byte[]]) { $raw } else { [byte[]]$raw[0] }
                            $subjectDn = ([System.Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$der)).Subject
                        }
                    } catch { }
                    $published = @()
                    try {
                        if ($child.Properties['certificateTemplates'].Count -gt 0) {
                            $published = @($child.Properties['certificateTemplates'] | ForEach-Object { [string]$_ } | Where-Object { $_ })
                        }
                    } catch { }
                    $key = if ($config) { $config.ToLowerInvariant() } else { ("ad:$name").ToLowerInvariant() }
                    $byConfig[$key] = [pscustomobject]@{ CaName = $name; DnsHost = $dns; Config = $config; SubjectDn = $subjectDn; PublishedTemplates = $published; Source = 'AD' }
                }
            }
        } catch { }
    }

    try {
        Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration' -ErrorAction SilentlyContinue | ForEach-Object {
            $name = Split-Path -Leaf $_.Name
            $dns = (Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue).CAServerName
            $config = if ($dns) { "$dns\$name" } else { "$env:COMPUTERNAME\$name" }
            $key = $config.ToLowerInvariant()
            if (-not $byConfig.ContainsKey($key)) {
                $byConfig[$key] = [pscustomobject]@{ CaName = $name; DnsHost = $dns; Config = $config; SubjectDn = $null; PublishedTemplates = @(); Source = 'Local' }
            }
        }
    } catch { }

    Write-Output ([object[]]($byConfig.Values | Sort-Object CaName))
}
