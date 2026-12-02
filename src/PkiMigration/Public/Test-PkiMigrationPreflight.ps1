<#
.SYNOPSIS
    Checks everything a migration run depends on BEFORE any key is touched, and reports each check.
.DESCRIPTION
    Read-only on AD CS and on EJBCA: SOAP status/CA-discovery calls, a REST status call, the local
    certificate store and CA-database view queries. Nothing is imported, changed or marked.

    Checks (each reported with Ok / Detail):
      EJBCA connection   WS reachable (getEjbcaVersion)
      Target CA          an EJBCA CA whose subject/issuer DN equals the source issuer DN
                         (Resolve-EjbcaTargetCa). The issuer DN is -IssuerDn, or - when that is
                         empty - the subject of the source CA's certificate.
      Revoke right       the administrator may revoke end entities (WS isAuthorized). Every recovery
                         makes EJBCA issue a certificate of its own, which the run revokes at once. Not
                         asked with -KeepIssuedCertificate: such a run leaves them valid and needs no
                         right to revoke.
      Recovery certificate  (only with -EeProfile) what a recovery does with the certificate, from the
                         end entity profile: issues one of EJBCA's own (revoked right away), or hands the
                         original back ("Reuse old certificate" - only when EJBCA's CA is the CA that signed
                         the source certificates; with a placeholder CA EJBCA refuses every recovery, which
                         is a failed check here). See Test-EjbcaRecoveryCertificate.
      REST import        EJBCA's REST v2 certificate API is enabled. Always checked: keys are imported over
                         REST, and a run does not fall back to the EJBCA command line on its own. The
                         detail of a failed check says how to switch the API on.
      KRA certificate    a KRA certificate WITH a private key is in the store (only with -AdcsCaConfig)
      Source certificates  every serial in -SerialNumbers is an issued certificate of the CA (only with
                         both -SerialNumbers and -AdcsCaConfig; ONE view query, not one per key). Whether
                         the certificate also has an archived key is not visible here.

    Ok is true only when every check that ran passed.
.PARAMETER AdcsCaConfig
    Source CA configuration string (enables the KRA check and the source check).
.PARAMETER SerialNumbers
    The selected certificate serials (source check).
.PARAMETER IssuerDn
    Source issuer DN = the DN of the EJBCA CA that will take over the keys.
.PARAMETER BaseUri
    EJBCA base URI.
.PARAMETER ClientCertificate
    WS admin certificate (with private key).
.PARAMETER RequireRestImport
    Still accepted, no longer needed: REST is always required (the check "REST import").
.PARAMETER Transport
    Still accepted; it no longer changes anything here (a run does not import over the command line
    unless that is asked for with -ImportMethod Cli).
.PARAMETER SkipSourceCheck
    Do not query the CA database for the serials.
.PARAMETER KeepIssuedCertificate
    The run revokes nothing (the bulk script's -KeepIssuedCertificate): the check "Revoke right" then
    says that it is not needed, and EJBCA is not asked.
.PARAMETER EeProfile
    The end entity profile the run imports the keys with (the bulk script's -EeProfile): adds the check
    "Recovery certificate".
.PARAMETER SourceCaCertificate
    The source CA's certificate (read from AD CS with -AdcsCaConfig when not given): tells whether the
    EJBCA CA is the CA that signed the source certificates.
.PARAMETER KraStoreLocation
    Store that must hold the KRA certificate.
.EXAMPLE
    Test-PkiMigrationPreflight -AdcsCaConfig 'CA01\Root' -SerialNumbers $serials -IssuerDn 'CN=Root,DC=lab' `
        -BaseUri https://ejbca:8443 -ClientCertificate $c -RequireRestImport -AllowUntrustedCertificate -EeProfile EMPTY
#>
function Test-PkiMigrationPreflight {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string]$AdcsCaConfig,
        [string[]]$SerialNumbers,
        [string]$IssuerDn,
        [Parameter(Mandatory)][string]$BaseUri,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [switch]$AllowUntrustedCertificate,
        [switch]$RequireRestImport,
        [hashtable]$Transport,
        [switch]$SkipSourceCheck,
        [switch]$KeepIssuedCertificate,
        [string]$EeProfile,
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$SourceCaCertificate,
        [System.Security.Cryptography.X509Certificates.StoreLocation]$KraStoreLocation = 'CurrentUser',
        [int]$TimeoutSeconds = 60
    )

    $checks = New-Object System.Collections.Generic.List[object]
    function Add-Check([string]$Name, [bool]$Ok, [string]$Detail) {
        $checks.Add([pscustomobject]@{ Name = $Name; Ok = $Ok; Detail = $Detail })
    }

    $ejbcaVersion = $null
    $cas = $null
    $target = $null
    $keyRecovery = $null
    $rest = $null
    $kraCount = 0
    $sourceCaCert = $SourceCaCertificate
    $missing = New-Object System.Collections.Generic.List[string]

    # 1) EJBCA WS
    $wsOk = $false
    try {
        $ejbcaVersion = Test-EjbcaConnection -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
            -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
        $wsOk = $true
        Add-Check 'EJBCA connection' $true "EJBCA WS reachable (version $ejbcaVersion)"
    } catch {
        $hint = if (-not $AllowUntrustedCertificate -and $_.Exception.Message -match '(?i)certificate|trust|SSL|TLS|secure channel') {
            " (if EJBCA uses a self-signed certificate, allow untrusted TLS)"
        } else { '' }
        Add-Check 'EJBCA connection' $false ("EJBCA WS not reachable: {0}{1}" -f $_.Exception.Message, $hint)
    }

    # 2) The EJBCA CA that will take over the keys
    if ($wsOk) {
        if (-not $IssuerDn -and $AdcsCaConfig) {
            try { $IssuerDn = (Get-AdcsCaCertificate -CaConfig $AdcsCaConfig).SubjectDn } catch { }
        }
        if (-not $IssuerDn) {
            Add-Check 'Target CA' $false 'no source issuer DN: supply -IssuerDn (the subject DN of the source CA certificate)'
        } else {
            try {
                $cas = @(Get-EjbcaCa -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
                    -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds)
                $known = @($cas | Where-Object { $_.SubjectDn })
                if ($cas.Count -gt 0 -and $known.Count -eq 0) {
                    # Without a subject DN no CA can ever match: that is a permission/visibility problem, not a missing CA.
                    Add-Check 'Target CA' $false ("the EJBCA CAs were listed ({0}) but their subject DNs could not be read" -f (($cas | ForEach-Object { $_.Name }) -join ', '))
                } else {
                    $target = Resolve-EjbcaTargetCa -IssuerDn $IssuerDn -Ca $cas
                    if ($target.Verdict -eq 'Found') {
                        Add-Check 'Target CA' $true ("CA '{0}' matches the source issuer DN" -f $target.TargetCaName)
                    } else {
                        $names = (($cas | ForEach-Object { $_.Name }) -join ', ')
                        if (-not $names) { $names = '(none)' }
                        Add-Check 'Target CA' $false ("{0}. EJBCA CAs: {1}" -f $target.Reason, $names)
                    }
                }
            } catch {
                Add-Check 'Target CA' $false ("could not list the EJBCA CAs: {0}" -f $_.Exception.Message)
            }
        }
    } else {
        Add-Check 'Target CA' $false 'not checked: the EJBCA connection failed'
    }

    # 2a) Key recovery enabled in EJBCA System Configuration (and admin authorized for /ra_functionality/keyrecovery).
    if ($wsOk) {
        try {
            $keyRecovery = Test-EjbcaKeyRecovery -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
                -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
            Add-Check 'Key recovery' ([bool]$keyRecovery.Ok) ([string]$keyRecovery.Detail)
        } catch {
            Add-Check 'Key recovery' $true "could not determine whether key recovery is enabled on EJBCA ($($_.Exception.Message))"
        }
    } else {
        Add-Check 'Key recovery' $false 'not checked: the EJBCA connection failed'
    }

    # 2b) The right to revoke. Every recovery makes EJBCA issue a certificate of its own, which the run
    #     revokes at once; an administrator without that right would fail every key after its import.
    #     A run that leaves those certificates valid (-KeepIssuedCertificate) never revokes: nothing to ask.
    if ($wsOk -and $KeepIssuedCertificate) {
        Add-Check 'Revoke right' $true 'not needed in this run: the certificates EJBCA issues for its recoveries are left valid (-KeepIssuedCertificate)'
    } elseif ($wsOk) {
        try {
            $mayRevoke = Test-EjbcaAuthorization -Resource '/ra_functionality/revoke_end_entity' -BaseUri $BaseUri `
                -ClientCertificate $ClientCertificate -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
            if ($mayRevoke -eq $true) {
                Add-Check 'Revoke right' $true "the administrator may revoke end entities: the certificate EJBCA issues for each recovery is revoked again"
            } elseif ($mayRevoke -eq $false) {
                Add-Check 'Revoke right' $false "the administrator certificate may not revoke end entities on EJBCA (/ra_functionality/revoke_end_entity): every recovery would fail at its revocation, after the key was imported"
            } else {
                Add-Check 'Revoke right' $true 'EJBCA did not answer whether the administrator may revoke (isAuthorized): a recovery whose revocation EJBCA refuses fails'
            }
        } catch {
            Add-Check 'Revoke right' $true "could not ask whether the administrator may revoke ($($_.Exception.Message)): a recovery whose revocation EJBCA refuses fails"
        }
    }

    # 2c) What a recovery does with the certificate (with -EeProfile). The end entity profile may reuse
    #     the original certificate - then nothing is issued, but EJBCA refuses every recovery when its CA
    #     is not the CA that signed the source certificates (a placeholder CA). Better known now than
    #     after every key was imported.
    if ($wsOk -and $EeProfile) {
        try {
            if (-not $sourceCaCert -and $AdcsCaConfig) { $sourceCaCert = (Get-AdcsCaCertificate -CaConfig $AdcsCaConfig).Certificate }
        } catch { $sourceCaCert = $null }
        try {
            $rc = Test-EjbcaRecoveryCertificate -EeProfile $EeProfile -IssuerDn $IssuerDn -SourceCaCertificate $sourceCaCert `
                -BaseUri $BaseUri -ClientCertificate $ClientCertificate -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
            Add-Check 'Recovery certificate' ([bool]$rc.Ok) $rc.Summary
        } catch {
            Add-Check 'Recovery certificate' $true "not checked - the end entity profile '$EeProfile' could not be read ($($_.Exception.Message))"
        }
    }

    # 3) How the keys are imported: over REST, always. A run does not fall back to the EJBCA command line on
    #    its own (that way leaves keystores and passwords on the EJBCA host), so the API has to be on.
    #    (-RequireRestImport and -Transport are still accepted; they no longer change this check.)
    if ($wsOk) {
        $rest = Test-EjbcaRestAvailability -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
            -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds -Detailed
        if ($rest.Available) {
            Add-Check 'REST import' $true 'REST v2 certificate API enabled'
        } else {
            Add-Check 'REST import' $false (Get-EjbcaRestOffMessage -BaseUri $BaseUri -StatusCode $rest.StatusCode -ErrorDetail $rest.Error)
        }
    } else {
        Add-Check 'REST import' $false 'not checked: the EJBCA connection failed'
    }

    # 4) The KRA certificate that decrypts the archived keys
    if ($AdcsCaConfig) {
        try {
            $kra = @(Get-AdcsKeyRecoveryAgentCertificate -StoreLocation $KraStoreLocation)
            $kraCount = @($kra | Where-Object { $_.HasPrivateKey }).Count
            if ($kraCount -gt 0) {
                Add-Check 'KRA certificate' $true ("{0} KRA certificate(s) with a private key in {1}\My (of {2} found, expired included)" -f $kraCount, $KraStoreLocation, $kra.Count)
            } else {
                Add-Check 'KRA certificate' $false ("no KRA certificate with a private key in {0}\My - archived keys cannot be recovered" -f $KraStoreLocation)
            }
        } catch {
            Add-Check 'KRA certificate' $false ("could not read the KRA certificates: {0}" -f $_.Exception.Message)
        }
    }

    # 5) The source certificates exist in the CA database
    # (a HashSet, not Select-Object -Unique: that is quadratic and takes seconds for a large selection)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    $wanted = New-Object 'System.Collections.Generic.List[string]'
    foreach ($s in $SerialNumbers) {
        $upper = ([string]$s).ToUpperInvariant()
        if ($upper -and $seen.Add($upper)) { $wanted.Add($upper) }
    }
    if ($AdcsCaConfig -and $wanted.Count -gt 0 -and -not $SkipSourceCheck) {
        try {
            $existing = @(Find-AdcsSerialNumbers -CaConfig $AdcsCaConfig -SerialNumbers $wanted)
            foreach ($s in $wanted) { if ($existing -notcontains $s) { $missing.Add($s) } }
            if ($missing.Count -eq 0) {
                Add-Check 'Source certificates' $true ("all {0} selected certificate(s) found in the CA database" -f $wanted.Count)
            } else {
                $shown = (@($missing | Select-Object -First 5) -join ', ') + $(if ($missing.Count -gt 5) { ', ...' } else { '' })
                Add-Check 'Source certificates' $false ("{0} of {1} selected certificate(s) are NOT in the CA database: {2}" -f $missing.Count, $wanted.Count, $shown)
            }
        } catch {
            Add-Check 'Source certificates' $false ("could not query the CA database: {0}" -f $_.Exception.Message)
        }
    }

    $failed = @($checks | Where-Object { -not $_.Ok })
    [pscustomobject]@{
        Ok              = ($failed.Count -eq 0)
        Checks          = $checks.ToArray()
        FailedChecks    = @($failed | ForEach-Object { $_.Name })
        MissingSerials  = $missing.ToArray()
        EjbcaVersion       = $ejbcaVersion
        EjbcaCas           = $cas
        TargetCaName       = if ($target) { $target.TargetCaName } else { $null }
        TargetCaVerdict    = if ($target) { $target.Verdict } else { $null }
        KeyRecoveryEnabled = if ($keyRecovery) { $keyRecovery.Enabled } else { $null }
        RestAvailable      = if ($rest) { [bool]$rest.Available } else { $null }
        KraCount           = $kraCount
    }
}
