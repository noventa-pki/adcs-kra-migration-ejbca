<#
.SYNOPSIS
    The KRA certificates in a certificate store in memory, once per session - what the decryption of recovery blobs uses.
.DESCRIPTION
    Restore-AdcsArchivedKey decrypts every recovery blob with CryptDecryptMessage, which looks the KRA certificate up
    in a certificate store. Given the operator's "My" store, that store is opened for every blob: measured in the
    lab on 2026-11-27 with a thousand certificates in it, 118 ms for one blob against 4 ms with a store in memory
    that holds the KRA certificates only (for 15,000 keys: 28 minutes).

    So the KRA certificates go into a store in memory the first time a session decrypts, and every recovery after
    that decrypts against it. That store holds copies of the certificate contexts with their link to the private
    key (CERT_KEY_PROV_INFO_PROP_ID) - not the private keys: Windows acquires a KRA private key for each
    decryption exactly as it does against the operator's store.

    One per session (runspace), under the store location and the KRA certificates' thumbprints. It lives as long as
    the session: the handle is a SafeHandle, closed when the runspace that recovered keys with it goes away.
    -Fresh builds it anew (Restore-AdcsArchivedKey does so once when a decryption fails: the KRA certificate, or
    its private key, may have been added since).

    Returns $null when there is nothing to put in it (no KRA certificate known, or none of them in the store) or
    when it cannot be built: the recovery then decrypts against the operator's store itself, as a single key
    always did.
.PARAMETER Location
    CurrentUser or LocalMachine: where the KRA certificates are.
.PARAMETER Thumbprints
    Their thumbprints (SHA-1), in any spelling.
.PARAMETER Fresh
    Build the store anew and replace the one kept.
.EXAMPLE
    $store = Get-PkiKraDecryptStore -Location CurrentUser -Thumbprints @($kra | ForEach-Object { $_.Thumbprint })
#>
function Get-PkiKraDecryptStore {
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.StoreLocation]$Location,
        [AllowEmptyCollection()][string[]]$Thumbprints,
        [switch]$Fresh
    )

    $prints = @(@($Thumbprints | Where-Object { $_ } | ForEach-Object { ([string]$_).Trim().ToUpperInvariant() }) | Sort-Object -Unique)
    if ($prints.Count -eq 0) { return $null }
    $key = ([string]$Location) + '|' + ($prints -join ',')
    if (-not $script:KraDecryptStores) { $script:KraDecryptStores = @{} }
    if (-not $Fresh -and $script:KraDecryptStores.ContainsKey($key)) { return $script:KraDecryptStores[$key] }

    $store = $null
    try { $store = New-PkiKraDecryptStore -Location $Location -Thumbprints $prints } catch { $store = $null }
    if ($store) { $script:KraDecryptStores[$key] = $store } else { [void]$script:KraDecryptStores.Remove($key) }
    return $store
}

# The store in memory itself: the contexts of the KRA certificates, taken from the store "My" of the location
# (opened for this once), copied into a store in memory by the native helper, and wrapped so that the store is
# closed when the handle is let go of.
function New-PkiKraDecryptStore {
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.StoreLocation]$Location,
        [Parameter(Mandatory)][string[]]$Thumbprints
    )

    $native = Get-PkiMigrationNative
    $contexts = New-Object System.Collections.Generic.List[System.IntPtr]
    $source = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', $Location)
    try {
        # read-only, and expired certificates included: they still decrypt what was archived to them
        $source.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
        foreach ($t in $Thumbprints) {
            foreach ($c in $source.Certificates.Find([System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint, $t, $false)) { $contexts.Add($c.Handle) }
        }
        if ($contexts.Count -eq 0) { return $null }
        # (while this runs the certificate objects must be alive: the contexts are theirs)
        $handle = $native::OpenCertificateMemoryStore($contexts.ToArray())
    } finally { $source.Close() }
    return [PkiMigration.CertStoreHandle]::new([IntPtr]$handle)
}
