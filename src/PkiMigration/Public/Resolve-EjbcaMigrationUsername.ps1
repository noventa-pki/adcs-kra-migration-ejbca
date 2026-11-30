<#
.SYNOPSIS
    The end-entity username a migrated key goes under: the requested one, unless EJBCA already has it for something else.
.DESCRIPTION
    EJBCA's key import attaches the certificate to whatever end entity carries the username, and the editUser
    call that follows rewrites that end entity's CA, subject DN, e-mail, subject alternative name and token
    type. A username that belongs to another end entity must therefore not be used.

    For the requested name, and then for each alternative, EJBCA is asked for the end entity of exactly that name:
      no such end entity                      the name is free: it is used
      it holds the certificate of this entry   the key was imported under it earlier (a re-run): it is used
      anything else                           EJBCA has the name for something else: the next name is tried
    The alternatives are the requested name with -2, -3, ... appended, in that order, so the same plan ends on the
    same name when it is run again. One SOAP call for a free name, two for a name EJBCA has. Read-only on EJBCA.

    (Verified on 2026-11-26: with a username EJBCA already had, both the REST and the command-line import attached
    the certificate to that end entity, the run said Completed, and the end entity had lost its CA, DN, e-mail and
    subject alternative name.)
.PARAMETER Username
    The name the plan asks for.
.PARAMETER SerialNumber
    Serial number of the certificate this entry migrates: it tells the end entity of an earlier run from another one.
    Without it every end entity EJBCA has counts as taken.
.PARAMETER IssuerDn
    Issuer DN of that certificate (checked as well when given).
.PARAMETER MaxAttempts
    How many names are tried at most.
.PARAMETER BaseUri / ClientCertificate / AllowUntrustedCertificate / TimeoutSeconds
    The EJBCA web service.
.OUTPUTS
    Requested, Used, Renamed, Attempts, State (Free, Renamed, AlreadyImported, RenamedToOurs) and TakenBy: the first
    end entity that has one of the names for something else (Username, SubjectDn, CaName, Status), or $null.
.EXAMPLE
    Resolve-EjbcaMigrationUsername -Username 'jdoe' -SerialNumber 1A2B -IssuerDn 'CN=CA1,DC=lab' -BaseUri https://ejbca:8443 -ClientCertificate $c
#>
function Resolve-EjbcaMigrationUsername {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$Username,
        [AllowEmptyString()][string]$SerialNumber,
        [string]$IssuerDn,
        [ValidateRange(2, 1000)][int]$MaxAttempts = 100,
        [Parameter(Mandatory)][string]$BaseUri,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [switch]$AllowUntrustedCertificate,
        [int]$TimeoutSeconds = 60
    )
    $soap = @{ BaseUri = $BaseUri; ClientCertificate = $ClientCertificate; AllowUntrustedCertificate = $AllowUntrustedCertificate; TimeoutSeconds = $TimeoutSeconds }
    $requested = $Username.Trim()
    if (-not $requested) { throw 'The username is empty.' }
    $takenBy = $null
    for ($n = 1; $n -le $MaxAttempts; $n++) {
        $name = if ($n -eq 1) { $requested } else { '{0}-{1}' -f $requested, $n }
        $ee = Get-EjbcaEndEntity -Username $name @soap
        if (-not $ee) {
            return [pscustomobject]@{ Requested = $requested; Used = $name; Renamed = ($n -gt 1); Attempts = $n
                                      State = $(if ($n -eq 1) { 'Free' } else { 'Renamed' }); TakenBy = $takenBy }
        }
        if (Test-EjbcaEndEntityHoldsCertificate -Username $name -SerialNumber $SerialNumber -IssuerDn $IssuerDn -Soap $soap) {
            return [pscustomobject]@{ Requested = $requested; Used = $name; Renamed = ($n -gt 1); Attempts = $n
                                      State = $(if ($n -eq 1) { 'AlreadyImported' } else { 'RenamedToOurs' }); TakenBy = $takenBy }
        }
        if (-not $takenBy) {
            $takenBy = [pscustomobject]@{ Username = $name; SubjectDn = [string]$ee.SubjectDn; CaName = [string]$ee.CaName; Status = $ee.Status }
        }
    }
    throw "EJBCA has '$requested' and its first $($MaxAttempts - 1) alternatives (-2 ... -$MaxAttempts) for other end entities; give this key another username."
}
