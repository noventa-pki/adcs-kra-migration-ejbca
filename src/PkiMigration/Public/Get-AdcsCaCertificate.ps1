<#
.SYNOPSIS
    Returns the certificate of an AD CS certification authority (native ICertRequest::GetCACertificate).
.DESCRIPTION
    Reads the CA certificate (or, with -ExchangeCertificate, the CA's key-exchange certificate) through
    the documented certificate-services COM API (ProgID CertificateAuthority.Request). Read-only.
    Used to learn a CA's subject DN - the issuer DN of everything it issued - when the CA was typed as
    a configuration string rather than discovered in Active Directory.
.PARAMETER CaConfig
    CA configuration string, e.g. 'CA01\Contoso-Root-CA'.
.PARAMETER ExchangeCertificate
    Return the key-exchange certificate instead of the CA certificate.
.EXAMPLE
    Get-AdcsCaCertificate -CaConfig 'PKIMIG-CA01\PKIMIG-Root-CA'
#>
function Get-AdcsCaCertificate {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$CaConfig,
        [switch]$ExchangeCertificate
    )

    # ICertRequest::GetCACertificate is the documented way to read a CA's certificate for a configuration
    # string (ICertAdmin2 has no such method).
    $request = New-Object -ComObject CertificateAuthority.Request
    try {
        # Flags = CR_OUT_BASE64HEADER (0): the certificate as a PEM string
        $pem = $request.GetCACertificate([int][bool]$ExchangeCertificate, $CaConfig, 0)
    } catch {
        throw "GetCACertificate failed for CA '$CaConfig': $($_.Exception.Message)"
    } finally {
        try { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($request) } catch { }
    }
    if ([string]::IsNullOrWhiteSpace($pem)) { throw "GetCACertificate returned no certificate for CA '$CaConfig'." }

    $base64 = ($pem -replace '-----[^-]+-----', '') -replace '\s', ''
    try {
        $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($base64))
    } catch {
        throw "The certificate returned for CA '$CaConfig' could not be parsed: $($_.Exception.Message)"
    }

    [pscustomobject]@{
        CaConfig    = $CaConfig
        SubjectDn   = ($cert.Subject -replace ',\s+', ',').Trim()
        IssuerDn    = ($cert.Issuer -replace ',\s+', ',').Trim()
        Thumbprint  = $cert.Thumbprint
        NotAfter    = $cert.NotAfter
        Certificate = $cert
    }
}
