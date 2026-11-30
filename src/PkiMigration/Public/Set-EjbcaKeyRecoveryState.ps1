<#
.SYNOPSIS
    Marks an archived key for recovery on an EJBCA CA.
.DESCRIPTION
    Two transports:
      * SOAP (preferred, cheap): operation keyRecover(username, serialNumber, issuerDn) — no CLI JVM.
      * CLI: `ra keyrecover -s <serial> --dn <issuer>` or `ra keyrecovernewest --username <u>`.
    The SOAP path needs -Username, -SerialNumber, -IssuerDn and the WS parameters; otherwise the CLI
    path is used. After this, a pkcs12Req recovery call returns the archived key.
.PARAMETER SerialNumber
    Certificate serial number (hex) of the archived certificate.
.PARAMETER IssuerDn
    Issuer DN of the archived certificate (the imported source CA).
.PARAMETER Username
    End-entity username.
.PARAMETER BaseUri
    EJBCA base URI. When supplied together with -ClientCertificate, the SOAP path is used.
.PARAMETER ClientCertificate
    Authorised client certificate for the EJBCA WS.
.PARAMETER Transport
    Hashtable forwarded to Invoke-EjbcaCli (used by the CLI path only).
#>
function Set-EjbcaKeyRecoveryState {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string]$SerialNumber,
        [string]$IssuerDn,
        [string]$Username,
        [string]$BaseUri,
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [switch]$AllowUntrustedCertificate,
        [hashtable]$Transport = @{},
        [int]$TimeoutSeconds = 300
    )

    $useSoap = $BaseUri -and $ClientCertificate -and $Username -and $SerialNumber -and $IssuerDn
    if ($useSoap) {
        $body = "<ws:keyRecover><arg0>$(ConvertTo-SoapXmlText $Username)</arg0><arg1>$(ConvertTo-SoapXmlText $SerialNumber)</arg1><arg2>$(ConvertTo-SoapXmlText $IssuerDn)</arg2></ws:keyRecover>"
        $r = Invoke-EjbcaSoap -Body $body -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
            -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
        $fault = $null
        if ($r.Content -match '<faultstring>(.*?)</faultstring>') { $fault = $Matches[1] }
        return [pscustomobject]@{
            Username = $Username
            Method   = 'SOAP'
            Success  = ($null -eq $fault)
            Output   = if ($fault) { $fault } else { 'keyRecover accepted' }
        }
    }

    if ($Username -and -not ($SerialNumber -and $IssuerDn)) {
        $cliArgs = @('ra', 'keyrecovernewest', '--username', $Username)
    } elseif ($SerialNumber -and $IssuerDn) {
        $cliArgs = @('ra', 'keyrecover', '-s', $SerialNumber, '--dn', $IssuerDn)
    } else {
        throw 'Provide -Username (with -BaseUri/-ClientCertificate/-SerialNumber/-IssuerDn for SOAP), or -SerialNumber with -IssuerDn for the CLI path.'
    }

    $t = @{ Arguments = $cliArgs; TimeoutSeconds = $TimeoutSeconds }
    foreach ($k in $Transport.Keys) { $t[$k] = $Transport[$k] }
    $r = Invoke-EjbcaCli @t
    $already = ($r.StdOut + $r.StdErr) -match 'already marked for recovery'
    [pscustomobject]@{
        Username      = $Username
        Method        = 'CLI'
        Success       = ($r.ExitCode -eq 0) -or $already
        AlreadyMarked = $already
        ExitCode      = $r.ExitCode
        Output        = ($r.StdOut + $r.StdErr)
    }
}
