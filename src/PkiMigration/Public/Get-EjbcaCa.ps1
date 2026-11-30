<#
.SYNOPSIS
    Lists the CAs configured in EJBCA (name, subject/issuer DN, type).
.DESCRIPTION
    Two transports:
      * SOAP (preferred; needs only the base URI + a client certificate): EjbcaWS
        getAvailableCAs() returns name/id pairs and getLastCAChain(name) returns the CA
        certificate, from which the subject DN and expiry are read. No SSH/CLI required.
      * CLI fallback (ejbca.sh ca listcas) when no -BaseUri/-ClientCertificate is given.

    Each field is one call; for the SOAP path this is 1 + N calls (N = number of CAs).
    The CLI path throws when the command did not run (nothing listed would otherwise read as "no CA").
    Note: EJBCA does not expose the CA 'keyEncryptKey' here, so suitability for key recovery
    cannot be validated; a missing encryption key surfaces from the import/recovery call.
.PARAMETER BaseUri
    EJBCA base URI. When supplied with -ClientCertificate the SOAP path is used.
.PARAMETER ClientCertificate
    WS admin certificate (with private key) for mTLS.
.PARAMETER Transport
    Hashtable forwarded to Invoke-EjbcaCli (CLI fallback only): SshHost, SshUser, SshKeyFile, Sudo,
    DockerContainer, EjbcaCliPath, or AutoDetectDeployment to let the deployment be detected.
.PARAMETER IncludeDetails
    CLI path only: also read CA status and type name per CA.
.EXAMPLE
    Get-EjbcaCa -BaseUri https://ejbca:8443 -ClientCertificate $c -AllowUntrustedCertificate
#>
function Get-EjbcaCa {
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param(
        [string]$BaseUri,
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [hashtable]$Transport = @{},
        [switch]$IncludeDetails,
        [switch]$AllowUntrustedCertificate,
        [int]$TimeoutSeconds = 120
    )

    if ($BaseUri -and $ClientCertificate) {
        # --- SOAP: getAvailableCAs (name/id) then getLastCAChain (CA cert -> subject DN) ---
        $r = Invoke-EjbcaSoap -Body '<ws:getAvailableCAs/>' -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
            -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
        if ($r.Content -match '<faultstring>(.*?)</faultstring>') { throw "EJBCA getAvailableCAs fault: $($Matches[1])" }

        $names = New-Object System.Collections.Generic.List[string]
        foreach ($m in [regex]::Matches($r.Content, '<return>(.*?)</return>', 'Singleline')) {
            $inner = $m.Groups[1].Value
            if ($inner -match '<name>(.*?)</name>') { $names.Add($Matches[1]) }
            elseif ($inner -match '^\s*([^<>\s][^<>]*?)\s*$') { $names.Add($Matches[1].Trim()) }
        }

        $list = New-Object System.Collections.Generic.List[object]
        foreach ($n in $names) {
            $subjectDn = $null; $issuerDn = $null; $expire = $null
            try {
                $cr = Invoke-EjbcaSoap -Body ("<ws:getLastCAChain><arg0>{0}</arg0></ws:getLastCAChain>" -f (ConvertTo-SoapXmlText $n)) `
                    -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
                    -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
                if ($cr.Content -match '<certificateData>(.*?)</certificateData>') {
                    $b64 = ($Matches[1] -replace '\s', '')
                    $cert = $null
                    try { $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($b64)) } catch { }
                    if (-not $cert) {
                        try { $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]](ConvertFrom-DoubleBase64 -Text $b64)) } catch { }
                    }
                    if ($cert) { $subjectDn = $cert.Subject; $issuerDn = $cert.Issuer; $expire = $cert.NotAfter.ToString('u') }
                }
            } catch { }
            $list.Add([pscustomobject]@{ Name = $n; Id = $null; IssuerDn = $issuerDn; SubjectDn = $subjectDn; CaType = '1'; ExpireTime = $expire; Status = $null; CaTypeName = 'X.509' })
        }
        Write-Output $list.ToArray()
        return
    }

    # --- CLI fallback ---
    $t = @{ Arguments = @('ca', 'listcas'); TimeoutSeconds = $TimeoutSeconds }
    foreach ($k in $Transport.Keys) { $t[$k] = $Transport[$k] }
    $r = Invoke-EjbcaCli @t
    $text = ($r.StdOut + "`n" + $r.StdErr)
    # A command that did not run must not read as "EJBCA has no CA": the caller would be told to create one.
    $cliError = @(($text -split "`r?`n") | Where-Object { $_ -match '\bERROR\b|Exception|No such file|Permission denied|command not found|Could not resolve|Connection refused|timed out' } | Select-Object -First 1)
    if ($r.TimedOut -or ($null -ne $r.ExitCode -and $r.ExitCode -ne 0) -or $cliError.Count -gt 0) {
        $detail = if ($cliError.Count -gt 0) { $cliError[0].Trim() } else { '' }
        throw ("EJBCA CLI did not list the CAs (exit code {0}{1}): {2}{3}" -f $r.ExitCode, $(if ($r.TimedOut) { ', timed out' } else { '' }), $r.CommandLine,
               $(if ($detail) { " - $detail" } else { '' }))
    }

    $list = New-Object System.Collections.Generic.List[object]
    $cur = $null
    foreach ($line in ($text -split "`r?`n")) {
        # The CLI logs every line with a timestamp, a level, the class and the thread in front of the
        # message ("2026-11-24 12:38:55,285+0000 INFO  [org.ejbca.ui.cli.ca.CaListCAsCommand] (main) CA Name: ...").
        $line = $line -replace '^\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:[+-]\d{4}|Z)?\s+(?:(?:INFO|WARN|WARNING|ERROR|DEBUG|TRACE)\s+)?\[[^\]]*\]\s*\([^)]*\)\s*', ''
        if ($line -match '^CA Name:\s*(.+?)\s*$') {
            if ($cur) { $list.Add([pscustomobject]$cur) }
            $cur = [ordered]@{ Name = $Matches[1]; Id = $null; IssuerDn = $null; SubjectDn = $null; CaType = $null; ExpireTime = $null; Status = $null; CaTypeName = $null }
            continue
        }
        if (-not $cur) { continue }
        if ($line -match '^\s*Id:\s*(.+?)\s*$') { $cur.Id = $Matches[1] }
        elseif ($line -match '^\s*Issuer DN:\s*(.+?)\s*$') { $cur.IssuerDn = $Matches[1] }
        elseif ($line -match '^\s*Subject DN:\s*(.+?)\s*$') { $cur.SubjectDn = $Matches[1] }
        elseif ($line -match '^\s*Type:\s*(.+?)\s*$') { $cur.CaType = $Matches[1] }
        elseif ($line -match '^\s*Expire time:\s*(.+?)\s*$') { $cur.ExpireTime = $Matches[1] }
    }
    if ($cur) { $list.Add([pscustomobject]$cur) }

    if ($IncludeDetails) {
        # the status ("1" = active) and the type of every CA, one command line call per field
        foreach ($c in $list) {
            $c.Status = Get-EjbcaCaField -CaName $c.Name -Field 'status' -Transport $Transport -TimeoutSeconds $TimeoutSeconds
            $c.CaTypeName = Get-EjbcaCaField -CaName $c.Name -Field 'caTypeAsString' -Transport $Transport -TimeoutSeconds $TimeoutSeconds
        }
    }

    Write-Output $list.ToArray()
}
