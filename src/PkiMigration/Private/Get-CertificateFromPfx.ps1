<#
.SYNOPSIS
    Loads an X509Certificate2 WITH a Windows private key from a PFX file or bytes.
.DESCRIPTION
    Only for a certificate whose key Windows itself has to hold: the TLS client certificate that
    authenticates the module against EJBCA (Resolve-ClientCertificate) - the Windows TLS stack cannot
    use an ephemeral key for that, so the key is loaded exportable and persistent.

    NOT for a migrated key. Every keystore that holds a migrated key is read with Get-PfxKeyMaterial
    (managed code: no CAPI or CNG key object, no key-container file in the profile) and built with
    New-PfxWithOriginalCertificate or the managed writer. Until 2026-11-25 this function was that
    way too: loading a keystore here gave Windows a key object per migrated key - and a key-container
    file wherever the key had to be exported again.
#>
function Get-CertificateFromPfx {
    [CmdletBinding()]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    param(
        [string]$Path,
        [byte[]]$Bytes,
        [string]$Password = '',
        [System.Security.SecureString]$SecurePassword,
        [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]$KeyStorageFlags
    )

    # Exportable: the TLS client certificate needs a persistent, exportable key (its callers pass the flags
    # they need). EphemeralKeySet is accepted for a caller that wants a key object in memory only.
    $E = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]
    $flags = $E::Exportable
    if ($PSBoundParameters.ContainsKey('KeyStorageFlags')) { $flags = $KeyStorageFlags }

    $t = [System.Security.Cryptography.X509Certificates.X509Certificate2]

    # The constructors read the file through .NET: a relative path is from the PowerShell location
    if ($Path) { $Path = ConvertTo-PkiFullPath $Path }

    if ($SecurePassword) {
        if ($Path) { return $t::new([string]$Path, [System.Security.SecureString]$SecurePassword, $flags) }
        if ($Bytes) { return $t::new([byte[]]$Bytes, [System.Security.SecureString]$SecurePassword, $flags) }
        throw 'Provide -Path or -Bytes.'
    }
    if ($Path) { return $t::new([string]$Path, [string]$Password, $flags) }
    if ($Bytes) { return $t::new([byte[]]$Bytes, [string]$Password, $flags) }
    throw 'Provide -Path or -Bytes.'
}
