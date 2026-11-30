<#
.SYNOPSIS
    Imports one or more external PKCS#12 keystores into EJBCA as key-recovery data over REST.
.DESCRIPTION
    Uses the EJBCA REST *Key Import* endpoint (no CLI, no SSH):

        POST /ejbca/ejbca-rest-api/v2/certificate/{issuer_dn}/keyimport

    Each keystore is written as the EE's "old" certificate (CertificateData) and its key is
    re-wrapped with the target CA's keyEncryptKey into KeyRecoveryData, exactly like
    `ra keyrecoveryimport`. It is BULK: pass many keystores in one call. This removes the per-key
    EJBCA CLI JVM start.

    The request DTO is snake_case; the keystore field is `keystore` (base64 P12), NOT the
    `base64_keystore` shown in some docs (that returns 400 on 9.6.3).

    The REST protocol must be enabled on EJBCA
    (`ejbca.sh config protocols enable --name 'REST Certificate Management V2'`).
.PARAMETER BaseUri
    EJBCA base URI, e.g. https://ejbca.example.com:8443.
.PARAMETER ClientCertificate
    WS admin certificate (with private key) for mTLS.
.PARAMETER IssuerDn
    Subject DN of the CA that will take over key management (must exist in EJBCA).
.PARAMETER Keystores
    Objects with Username and either PfxBytes (in-memory PKCS#12 bytes) or PfxPath, plus an optional
    PfxPassword (falls back to -PfxPassword).
.PARAMETER PfxPassword
    Default password for keystores that do not carry their own.
.PARAMETER CertificateProfile / EndEntityProfile
    Profiles for the created end entities (defaults ENDUSER / EMPTY).
.EXAMPLE
    Import-EjbcaKeyRecoveryDataRest -BaseUri https://ejbca:8443 -ClientCertificate $c `
        -IssuerDn 'CN=Root,DC=lab' -Keystores $ks -AllowUntrustedCertificate
#>
function Import-EjbcaKeyRecoveryDataRest {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$BaseUri,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [Parameter(Mandatory)][string]$IssuerDn,
        [Parameter(Mandatory)][object[]]$Keystores,
        [string]$PfxPassword,
        [string]$CertificateProfile = 'ENDUSER',
        [string]$EndEntityProfile = 'EMPTY',
        [switch]$AllowUntrustedCertificate,
        [int]$TimeoutSeconds = 300
    )

    # EJBCA stores a CA subject DN without spaces after the separators and resolves the REST
    # {issuer_dn} path segment against it literally. Normalise "CN=X, DC=y" -> "CN=X,DC=y",
    # otherwise the lookup fails with HTTP 400 "CA does not exist. CA DN: ...".
    $IssuerDn = ($IssuerDn -replace ',\s+', ',').Trim()
    $encodedIssuer = [uri]::EscapeDataString($IssuerDn)
    $path = "/ejbca/ejbca-rest-api/v2/certificate/$encodedIssuer/keyimport"

    $items = @()
    foreach ($k in $Keystores) {
        # Keystore material can be supplied in memory (PfxBytes) or from a file (PfxPath). Bytes keeps
        # key material out of the filesystem (no staging).
        $kBytes = $k.PfxBytes
        if ($kBytes) {
            $bytes = [byte[]]$kBytes
        } elseif ($k.PfxPath) {
            $bytes = [System.IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $k.PfxPath).Path)
        } else {
            throw "Keystore '$($k.Username)' has neither PfxBytes nor PfxPath."
        }
        # Read the per-keystore password whether $k is a hashtable or a pscustomobject; fall back to
        # the -PfxPassword default. (Note: PSObject.Properties does not expose hashtable keys.)
        $pw = $PfxPassword
        $kPw = $k.PfxPassword
        if ($kPw) { $pw = $kPw }
        if (-not $pw) { throw "No PFX password supplied for keystore '$($k.Username)'." }
        $items += [ordered]@{
            username = $k.Username
            keystore = [Convert]::ToBase64String($bytes)
            password = $pw
        }
    }

    $payload = [ordered]@{
        certificate_profile_name = $CertificateProfile
        end_entity_profile_name  = $EndEntityProfile
        keystores                = $items
    }
    $body = $payload | ConvertTo-Json -Depth 8 -Compress

    $r = Invoke-EjbcaRest -BaseUri $BaseUri -ClientCertificate $ClientCertificate -Path $path `
        -Method POST -JsonBody $body -TimeoutSeconds $TimeoutSeconds `
        -AllowUntrustedCertificate:$AllowUntrustedCertificate

    # Success requires HTTP 200 AND no per-keystore failures: the endpoint returns 207 for a PARTIAL
    # import and may return 200 with a non-empty "key_import_failures" list. Callers must not treat
    # either as success.
    $failures = @()
    $message = $null
    try {
        $json = $r.Content | ConvertFrom-Json
        if ($json -and $json.PSObject.Properties['key_import_failures'] -and $json.key_import_failures) {
            $failures = @($json.key_import_failures)
        }
        if ($json -and $json.PSObject.Properties['message']) { $message = [string]$json.message }
    } catch { }

    $success = ($r.StatusCode -eq 200) -and ($failures.Count -eq 0)
    [pscustomobject]@{
        Success       = $success
        StatusCode    = $r.StatusCode
        KeystoreCount = $items.Count
        IssuerDn      = $IssuerDn
        Message       = $message
        Failures      = $failures
        Content       = $r.Content
    }
}
