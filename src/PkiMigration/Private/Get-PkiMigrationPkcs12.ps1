<#
.SYNOPSIS
    Compiles (once per process) and returns the managed PKCS#12 type of the module.
.DESCRIPTION
    ManagedPkcs12.cs, next to this file: a reader and a writer for PKCS#12 (RFC 7292), the converter of
    a CAPI PRIVATEKEYBLOB, and the arithmetic proof that an RSA private key belongs to a certificate -
    all in managed code. To it a private key is only ever a byte array (RsaPrivateKey): no CAPI or CNG
    key object comes into existence for a key that passes through the module, so no key container and
    no key-container file in the operator's profile. (Windows used to get a key object for every
    keystore it opened or built - and, wherever the key had to be exported again, a key-container file
    for as long as that object lived.)

    The C# is compiled with Add-Type the first time a process needs it (Windows PowerShell 5.1, C# 5),
    under a named mutex: the bulk script's runspaces each import the module, and the type is one per
    process. Only RSA keys are supported; what is not supported says so (NotSupportedException).
.OUTPUTS
    The type PkiMigration.ManagedPkcs12.Pkcs12 (static: Read, Build, RsaPrivateFromCapiBlob,
    VerifyKeyMatchesCertificate, KeysEqual, KeySha256, WrapKey, CertificateOfKey, BuildLegacy,
    Rc2SelfTest).
.EXAMPLE
    $p12 = Get-PkiMigrationPkcs12
    $content = $p12::Read($pfxBytes, $password)       # Certificates, Keys, Schemes, MacVerified
#>
function Get-PkiMigrationPkcs12 {
    [CmdletBinding()]
    [OutputType([type])]
    param()

    $typeName = 'PkiMigration.ManagedPkcs12.Pkcs12'
    if (-not ($typeName -as [type])) {
        $mutex = New-Object System.Threading.Mutex($false, 'Local\PkiMigPkcs12Compile')
        $locked = $false
        try { $locked = $mutex.WaitOne([TimeSpan]::FromMinutes(3)) } catch { }
        try {
            if (-not ($typeName -as [type])) {
                try {
                    Add-Type -ErrorAction Stop -Path (Join-Path $PSScriptRoot 'ManagedPkcs12.cs') -ReferencedAssemblies 'System.Numerics'
                } catch {
                    throw "Could not compile the module's managed PKCS#12 code (ManagedPkcs12.cs next to the module): $($_.Exception.Message)"
                }
            }
        } finally {
            if ($locked) { try { $mutex.ReleaseMutex() } catch { } }
            $mutex.Dispose()
        }
    }
    if (-not ($typeName -as [type])) { throw 'The module''s managed PKCS#12 type is not available after compiling it.' }
    $typeName -as [type]
}
