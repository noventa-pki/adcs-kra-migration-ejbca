<#
.SYNOPSIS
    Puts an EJBCA end entity back to GENERATED (status 40) so that it cannot enroll or recover again.
.DESCRIPTION
    A key recovery needs the end entity re-armed first (editUser with status NEW and a password). When
    the recovery then fails - typical on a rerun, where EJBCA answers "No key recovery data exists for
    the user" and leaves the end entity in the key-recovery state - the end entity must not stay like
    that. This sends the same editUser call with status 40 (GENERATED), which is what EJBCA itself sets
    after a successful recovery. Nothing is revoked: the end entity's certificates are untouched.

    SOAP only (it needs -BaseUri, -ClientCertificate and the subject DN).
.PARAMETER Username
    End-entity username.
.PARAMETER Password
    The end entity's password as it was set (editUser carries the whole end-entity record).
.PARAMETER SubjectDn
    The end entity's subject DN.
.PARAMETER BaseUri
    EJBCA base URI.
.PARAMETER ClientCertificate
    Authorised client certificate for the EJBCA WS.
.EXAMPLE
    Lock-EjbcaEndEntity -Username mig-1 -Password $pw -SubjectDn 'CN=u1' -BaseUri https://ejbca:8443 -ClientCertificate $c
#>
function Lock-EjbcaEndEntity {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$Username,
        [Parameter(Mandatory)][string]$Password,
        [Parameter(Mandatory)][AllowEmptyString()][string]$SubjectDn,
        [AllowNull()][AllowEmptyString()][string]$SubjectAltName = '',
        [Parameter(Mandatory)][string]$BaseUri,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [string]$CaName = 'ManagementCA',
        [string]$CertProfile = 'ENDUSER',
        [string]$EeProfile = 'EMPTY',
        [switch]$AllowUntrustedCertificate,
        [int]$TimeoutSeconds = 300
    )

    Set-EjbcaEndEntityPassword -Username $Username -Password $Password -SubjectDn $SubjectDn -SubjectAltName $SubjectAltName -BaseUri $BaseUri `
        -ClientCertificate $ClientCertificate -CaName $CaName -CertProfile $CertProfile -EeProfile $EeProfile `
        -Status 40 -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
}
