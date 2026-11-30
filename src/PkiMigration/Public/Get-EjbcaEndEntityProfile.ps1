<#
.SYNOPSIS
    One setting of an EJBCA end entity profile that decides what a key recovery does with the certificate.
.DESCRIPTION
    Reads the profile over the web service (getAuthorizedEndEntityProfiles, getProfile) - read-only.

    Two settings matter for a migration:
      * ReuseOldCertificate - the profile's "Reuse old certificate" (Key recoverable). Off (the default):
        every recovery makes EJBCA issue a certificate of its own around the recovered key. On: EJBCA hands
        the ORIGINAL certificate back with the key and issues nothing - but only when the CA on EJBCA is the
        CA that signed the original certificate (it verifies the certificate with the CA's certificate).
        With a placeholder CA (the source CA's DN, another key) EJBCA REFUSES every recovery while this is on
        ("Generated certificate does not verify using CA-certificate").
      * ClearTextPassword - "Clear text password: Use". The module gives every end entity a password for the
        recovery (editUser with a clear password); without this setting EJBCA refuses that
        ("Clearpassword (used in batch processing) cannot be used").

    Both were verified on EJBCA Community Edition 9.6.3 (2026-11-25): the option exists there and works.
.PARAMETER Name
    Name of the end entity profile on EJBCA.
.PARAMETER BaseUri
    EJBCA base URI.
.PARAMETER ClientCertificate
    Client certificate (with private key) authorised for the EJBCA WS.
.PARAMETER AllowUntrustedCertificate
    Accept an EJBCA TLS certificate this machine does not trust (lab).
.PARAMETER TimeoutSeconds
    Timeout of each SOAP call.
.OUTPUTS
    Name, Id, Found, ReuseOldCertificate, ClearTextPassword, and WhatRecoveryDoes: a sentence on what a
    recovery of an end entity of this profile does with the certificate. When EJBCA does not list the profile:
    Found = $false and the settings are $null.
.EXAMPLE
    Get-EjbcaEndEntityProfile -Name EMPTY -BaseUri https://ejbca:8443 -ClientCertificate $c -AllowUntrustedCertificate
#>
function Get-EjbcaEndEntityProfile {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$BaseUri,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [switch]$AllowUntrustedCertificate,
        [int]$TimeoutSeconds = 60
    )
    $name = $Name.Trim()
    $soap = @{ BaseUri = $BaseUri; ClientCertificate = $ClientCertificate; AllowUntrustedCertificate = $AllowUntrustedCertificate; TimeoutSeconds = $TimeoutSeconds }
    $result = [ordered]@{
        Name = $name; Id = $null; Found = $false
        ReuseOldCertificate = $null; ClearTextPassword = $null
        WhatRecoveryDoes = $null
    }

    $r = Invoke-EjbcaSoap -Body '<ws:getAuthorizedEndEntityProfiles/>' @soap
    $fault = Get-EjbcaSoapFault -Content $r.Content
    if ($fault) { throw "EJBCA did not list the end entity profiles: $fault" }
    # (The answer parser returns its rows wrapped once: assign, do not wrap again in @().)
    $rows = ConvertFrom-EjbcaSoapReturn -Content $r.Content
    $hit = @($rows | Where-Object { [string]$_['name'] -eq $name }) | Select-Object -First 1
    if (-not $hit) { return [pscustomobject]$result }
    $id = [string]$hit['id']
    $result.Id = $id
    $result.Found = $true

    $r = Invoke-EjbcaSoap -Body "<ws:getProfile><arg0>$(ConvertTo-SoapXmlText $id)</arg0><arg1>eep</arg1></ws:getProfile>" @soap
    $fault = Get-EjbcaSoapFault -Content $r.Content
    if ($fault) { throw "EJBCA did not give the end entity profile '$name': $fault" }
    # the profile is the text of the answer's one <return> element (a base64 of the XML)
    $m = [regex]::Match($r.Content, '<return>(.*?)</return>', 'Singleline')
    if (-not $m.Success -or -not $m.Groups[1].Value.Trim()) { throw "EJBCA gave no end entity profile '$name'." }
    # The profile comes as serialized Java beans: a map of put(key, value). A setting that was never
    # switched on is simply absent (so false).
    $xml = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String((($m.Groups[1].Value) -replace '\s', '')))
    $entries = @{}
    foreach ($m in [regex]::Matches($xml, '<void method="put">\s*<(string|int)>([^<]+)</\1>\s*<(boolean|string|int|float)>([^<]*)</\3>')) {
        $entries[$m.Groups[2].Value] = $m.Groups[4].Value
    }
    # "Reuse old certificate" is a named entry; "Clear text password" is the Use flag (1000000) of field 2
    $result.ReuseOldCertificate = ([string]$entries['REUSECERTIFICATE'] -eq 'true')
    $result.ClearTextPassword = ([string]$entries['1000002'] -eq 'true')

    $result.WhatRecoveryDoes = if ($result.ReuseOldCertificate) {
        "issues NO certificate: EJBCA hands the original certificate back with the key (only when its CA is the CA that signed the original; otherwise it refuses the recovery)"
    } else {
        "issues a certificate of its own for every recovery (the module revokes it right away)"
    }
    [pscustomobject]$result
}
