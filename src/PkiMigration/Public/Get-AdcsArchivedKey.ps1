<#
.SYNOPSIS
    Retrieves the encrypted key-recovery blob for an archived certificate from a CA.
.DESCRIPTION
    Certificate-manager role. Uses the native certificate-services API
    ICertAdmin2::GetArchivedKey (CCertAdmin, ProgID CertificateAuthority.Admin) - the same blob
    `certutil -GetKey` returns: a signed PKCS #7 that wraps the archived key (encrypted to the
    KRA certificate) together with the user certificate and chain.

    The search token can be the request id, serial number, common name, distinguished name or
    requester name; it must identify exactly one request in the CA database.

    Flags = CR_OUT_BASE64HEADER (0) returns a "-----BEGIN CERTIFICATE-----" PEM string. By default
    this is written to the output file; with -PassThru it is returned in .RawOutput and nothing is
    written to disk (a bytes-only / no-staging pipeline).
.PARAMETER CaConfig
    CA configuration string.
.PARAMETER SearchToken
    Token identifying exactly one archived certificate.
.PARAMETER OutputDirectory
    Directory to write the recovery blob to (required unless -PassThru).
.PARAMETER PassThru
    Return the blob in .RawOutput instead of writing it to disk.
.EXAMPLE
    Get-AdcsArchivedKey -CaConfig 'PKIMIG-CA01\PKIMIG-Root-CA' -SearchToken 'u000012' -OutputDirectory .\Recovery
.EXAMPLE
    $blob = Get-AdcsArchivedKey -CaConfig 'CA\Root' -SearchToken 'u1' -PassThru
#>
function Get-AdcsArchivedKey {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$CaConfig,
        [Parameter(Mandatory)][string]$SearchToken,
        [string]$OutputDirectory,
        [switch]$PassThru,
        # Accepted for backward compatibility; unused (native certificate-services path).
        [string]$CertUtilPath = 'certutil',
        [int]$TimeoutSeconds = 300
    )

    if (-not $PassThru -and -not $OutputDirectory) {
        throw 'OutputDirectory is required unless -PassThru is specified.'
    }
    # The blob file is written with a .NET call: a relative directory is from the PowerShell location
    if ($OutputDirectory) { $OutputDirectory = ConvertTo-PkiFullPath $OutputDirectory }

    $row = Resolve-AdcsRequestRow -CaConfig $CaConfig -SearchToken $SearchToken

    $admin = New-Object -ComObject CertificateAuthority.Admin
    $flags = 0   # CR_OUT_BASE64HEADER
    try {
        $pem = $admin.GetArchivedKey($CaConfig, [int]$row.RequestID, $flags)
    } catch {
        throw "GetArchivedKey failed for '$SearchToken' (RequestID $($row.RequestID)): $($_.Exception.Message)"
    } finally {
        try { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($admin) } catch { }
    }
    if ([string]::IsNullOrWhiteSpace($pem)) {
        throw "GetArchivedKey returned no blob for '$SearchToken' (RequestID $($row.RequestID))."
    }

    if ($PassThru) {
        return [pscustomobject]@{
            SearchToken  = $SearchToken
            Path         = $null
            Length       = $pem.Length
            RequestId    = $row.RequestID
            SerialNumber = $row.SerialNumber
            RawOutput    = $pem
        }
    }

    if (-not (Test-Path -LiteralPath $OutputDirectory)) {
        New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
    }
    $proposed = Join-Path $OutputDirectory ('recovery-' + ($SearchToken -replace '[^A-Za-z0-9]', '_') + '.rec')
    [System.IO.File]::WriteAllText($proposed, $pem)

    [pscustomobject]@{
        SearchToken  = $SearchToken
        Path         = $proposed
        Length       = (Get-Item -LiteralPath $proposed).Length
        RequestId    = $row.RequestID
        SerialNumber = $row.SerialNumber
        RawOutput    = $pem
    }
}
