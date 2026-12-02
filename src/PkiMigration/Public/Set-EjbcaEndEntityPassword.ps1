<#
.SYNOPSIS
    Sets a known clear-text password for an EJBCA end entity (needed for pkcs12Req recovery).
.DESCRIPTION
    Two transports:
      * SOAP (preferred, no CLI JVM): operation editUser(userDataVOWS) with clearPwd=true and a
        password. Requires -Username, -Password, -SubjectDn and the WS parameters.
      * CLI fallback: `ra setclearpwd <username> <password>` (the -Status is SOAP-only).
    EJBCA's external key import (`ra keyrecoveryimport`) sets a RANDOM password, so this step is
    required before pkcs12Req.

    -Status is the end-entity status sent with the password (SOAP path only):
      10  NEW        - the end entity may enroll / recover. Required before a key recovery.
      40  GENERATED  - the end entity cannot enroll again. What EJBCA itself sets after a successful
                       recovery; use it (see Lock-EjbcaEndEntity) when a recovery fails after the
                       password was set, so the end entity is not left re-armed.
    Revoking statuses are deliberately not offered here.
.PARAMETER Username
    End-entity username.
.PARAMETER Password
    Clear-text password to set.
.PARAMETER SubjectDn
    The end entity's subject DN (required by editUser validation, e.g. from the migrated certificate).
.PARAMETER BaseUri
    EJBCA base URI. When supplied together with -ClientCertificate and -SubjectDn, the SOAP path is used.
.PARAMETER ClientCertificate
    Authorised client certificate for the EJBCA WS.
.PARAMETER Transport
    Hashtable forwarded to Invoke-EjbcaCli (used by the CLI path only).
#>
function Set-EjbcaEndEntityPassword {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$Username,
        [Parameter(Mandatory)][string]$Password,
        [AllowNull()][AllowEmptyString()][string]$SubjectDn,
        [AllowNull()][AllowEmptyString()][string]$SubjectAltName = '',
        [string]$BaseUri,
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [string]$CaName = 'ManagementCA',
        [string]$CertProfile = 'ENDUSER',
        [string]$EeProfile = 'EMPTY',
        [ValidateSet(10, 40)][int]$Status = 10,
        [switch]$AllowUntrustedCertificate,
        [hashtable]$Transport = @{},
        [int]$TimeoutSeconds = 300
    )

    # An empty-subject (SAN-only) certificate has -SubjectDn '' explicitly supplied: stay on SOAP
    # instead of falling back to the CLI path.
    $useSoap = [bool]($BaseUri -and $ClientCertificate -and ($PSBoundParameters.ContainsKey('SubjectDn') -or $SubjectDn))
    if ($useSoap) {
        # values may come from certificate contents / user input - escape them for XML
        $eCaName = ConvertTo-SoapXmlText $CaName
        $eCertProfile = ConvertTo-SoapXmlText $CertProfile
        $eEeProfile = ConvertTo-SoapXmlText $EeProfile
        $ePassword = ConvertTo-SoapXmlText $Password
        $eSubjectDn = ConvertTo-SoapXmlText ([string]$SubjectDn)
        $eSubjectAltName = ConvertTo-SoapXmlText ([string]$SubjectAltName)
        $eUsername = ConvertTo-SoapXmlText $Username
        $userData = @"
<ws:editUser><arg0>
<caName>$eCaName</caName>
<certificateProfileName>$eCertProfile</certificateProfileName>
<clearPwd>true</clearPwd>
<endEntityProfileName>$eEeProfile</endEntityProfileName>
<keyRecoverable>true</keyRecoverable>
<password>$ePassword</password>
<sendNotification>false</sendNotification>
<status>$Status</status>
<subjectAltName>$eSubjectAltName</subjectAltName>
<subjectDN>$eSubjectDn</subjectDN>
<tokenType>USERGENERATED</tokenType>
<username>$eUsername</username>
</arg0></ws:editUser>
"@
        $r = Invoke-EjbcaSoap -Body $userData -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
            -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
        $fault = $null
        if ($r.Content -match '<faultstring>(.*?)</faultstring>') { $fault = $Matches[1] }
        return [pscustomobject]@{
            Username = $Username
            Method   = 'SOAP'
            Status   = $Status
            Success  = ($null -eq $fault)
            Output   = if ($fault) { $fault } else { "editUser accepted (status $Status)" }
        }
    }

    $t = @{ Arguments = @('ra', 'setclearpwd', $Username, $Password); TimeoutSeconds = $TimeoutSeconds }
    foreach ($k in $Transport.Keys) { $t[$k] = $Transport[$k] }
    $r = Invoke-EjbcaCli @t
    [pscustomobject]@{
        Username = $Username
        Method   = 'CLI'
        Status   = $Status
        Success  = ($r.ExitCode -eq 0)
        ExitCode = $r.ExitCode
        Output   = ($r.StdOut + $r.StdErr)
    }
}
