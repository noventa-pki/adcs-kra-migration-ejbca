<#
.SYNOPSIS
    Creates a certificate whose private key is archived to the CA (genuine CMC archival).
.DESCRIPTION
    Builds the CMC INF (PrivateKeyArchive=TRUE) with a named CAPI key container, submits it,
    approves it if the template requires manager approval (native ICertAdmin::ResubmitRequest),
    reads the serial natively (X509Certificate2.SerialNumber) and exports a PKCS#12 by binding the
    key container to the issued certificate (native CryptoAPI). No certutil.

    Lab material only: the request's key lives in a key container by design (certreq made it), and that
    container stays in the operator's profile; the request entry itself is taken away again (the operator's
    request store must not grow with the keys made). A migrated key never goes this way - the keystore of a
    key recovered from the CA is built in managed code (Restore-AdcsArchivedKey).
    .Certificate is the public part of the issued certificate; the key is in the keystore (.PfxPath)
    and in the request's key container.
.PARAMETER CaConfig
    CA configuration string.
.PARAMETER Subject
    Subject DN for the request (must be permitted by the template).
.PARAMETER CertificateTemplate
    Archival-enabled certificate template name.
.PARAMETER OutputDirectory
    Directory for the .inf/.req/.cer/.pfx files.
.PARAMETER PfxPassword
    Password for the exported PKCS#12.
.PARAMETER AutoApprove
    If the template requires CA-manager approval, resubmit the pending request.
#>
function New-AdcsArchivedCertificate {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$CaConfig,
        [Parameter(Mandatory)][string]$Subject,
        [Parameter(Mandatory)][string]$CertificateTemplate,
        [Parameter(Mandatory)][string]$OutputDirectory,
        [Parameter(Mandatory)][string]$PfxPassword,
        [int]$KeyLength = 2048,
        [switch]$AutoApprove,
        [string]$CertReqPath = 'certreq',
        [int]$ProviderType = 24,   # PROV_RSA_AES
        [int]$TimeoutSeconds = 300
    )

    # certreq and .NET take a relative path from the process's directory: from the PowerShell location it is
    $OutputDirectory = ConvertTo-PkiFullPath $OutputDirectory
    if (-not (Test-Path -LiteralPath $OutputDirectory)) { New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null }
    $slug = ($Subject -replace '[^A-Za-z0-9]', '_')
    $inf = Join-Path $OutputDirectory "$slug.inf"
    $req = Join-Path $OutputDirectory "$slug.req"
    $cer = Join-Path $OutputDirectory "$slug.cer"
    $pfx = Join-Path $OutputDirectory "$slug.pfx"
    foreach ($f in @($inf, $req, $cer, $pfx)) { if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force } }

    $container = 'pkimig-' + [guid]::NewGuid().ToString('N')
    New-CmcArchiveRequestInf -Subject $Subject -CertificateTemplate $CertificateTemplate -KeyLength $KeyLength -KeyContainer $container -Exportable |
        Set-Content -LiteralPath $inf -Encoding ASCII
    $r1 = Invoke-NativeProcess -FilePath $CertReqPath -ArgumentList @('-new', '-q', '-config', $CaConfig, $inf, $req) -TimeoutSeconds $TimeoutSeconds
    if (-not (Test-Path -LiteralPath $req)) { throw "certreq -new failed: $($r1.StdOut) $($r1.StdErr)" }

    $r2 = Invoke-NativeProcess -FilePath $CertReqPath -ArgumentList @('-submit', '-q', '-config', $CaConfig, $req, $cer) -TimeoutSeconds $TimeoutSeconds
    $requestId = $null
    if ($r2.StdOut -match 'RequestId:\s*"?(\d+)"?') { $requestId = [int]$Matches[1] }

    if (-not (Test-Path -LiteralPath $cer) -and $requestId -and $AutoApprove) {
        # Approve the pending request natively (ICertAdmin::ResubmitRequest).
        $admin = New-Object -ComObject CertificateAuthority.Admin
        [void]$admin.ResubmitRequest($CaConfig, [int]$requestId)
        Start-Sleep -Seconds 3
        [void](Invoke-NativeProcess -FilePath $CertReqPath -ArgumentList @('-retrieve', '-f', '-config', $CaConfig, "$requestId", $cer) -TimeoutSeconds $TimeoutSeconds)
    }
    if (-not (Test-Path -LiteralPath $cer)) { throw "Archival request was not issued (RequestId=$requestId). $($r2.StdOut) $($r2.StdErr)" }

    $issued = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([System.IO.File]::ReadAllBytes($cer))
    $serial = $issued.SerialNumber

    $native = Get-PkiMigrationNative
    $pfxBytes = $native::BuildPfxFromContainer($issued.RawData, $container, $ProviderType, $false, $PfxPassword)
    [System.IO.File]::WriteAllBytes($pfx, $pfxBytes)
    # The certificate of that keystore, read in managed code (its public part: no key object in this process).
    $material = Get-PfxKeyMaterial -Path $pfx -Password $PfxPassword
    $material.PrivateKey.Clear()

    # The request entry certreq -new left in the operator's request store is of no use from here on (the key
    # came out of its container). It is taken away: that store grows with every key made, and every later
    # certreq -new walks through all of it - 88 s a key with 30,000 entries against 0.4 s with an empty one.
    # Tried a few times: another process may be removing from the same store at the same moment.
    $want = $Subject -replace '\s', ''
    for ($try = 1; $try -le 6; $try++) {
        $left = @(Get-ChildItem Cert:\CurrentUser\Request -ErrorAction SilentlyContinue | Where-Object { ($_.Subject -replace '\s', '') -eq $want })
        if (-not $left.Count) { break }
        $left | Remove-Item -Confirm:$false -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds (150 * $try)
    }

    [pscustomobject]@{
        Subject        = $Subject
        SerialNumber   = $serial
        RequestId      = $requestId
        Certificate    = $material.Certificate
        PfxPath        = (Resolve-Path -LiteralPath $pfx).Path
        InfPath        = $inf
    }
}
