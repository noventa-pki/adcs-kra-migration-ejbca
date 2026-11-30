<#
.SYNOPSIS
    Creates the EJBCA CA that stands in for a source CA (a "placeholder CA"), or reports that it exists.
.DESCRIPTION
    The key import and the recovery are addressed by the certificate's ISSUER DN, so EJBCA needs an
    ACTIVE CA whose subject DN equals the source CA's DN. Importing the source CA certificate alone
    does not do (that CA is "not active"), so EJBCA creates a CA of its own under that DN with a new
    key pair: the placeholder. Its key is not the source CA's key - nothing it signs chains to the
    real CA - and the delivered keystore keeps the original certificate.

    Neither EJBCA's web service nor its REST API can create it on EJBCA Community Edition: the web
    service answers "This method can only be used in Enterprise edition." for createCA /
    createCryptoToken / generateCryptoTokenKeys, and REST has no such operation. Two ways remain.
    One is this function: it runs `ejbca.sh ca init` through the CLI transport (SSH and/or a
    container, see Invoke-EjbcaCli) with the parameters of the placeholder verified in the lab
    (docs/ca-private-key-options.md, option C): a software crypto token that activates without a
    password and whose keys are not exportable, a self-signed root, no certificate policies.
    Get-EjbcaPlaceholderCaCommand shows the same command. The other is an administrator who enters
    the CA in EJBCA's Admin Web; Get-EjbcaPlaceholderCaProperties lists what to enter there. A CA
    made either way is found and used the same way: it is looked up by its DN.

    Idempotent and verified:
      * a CA with that subject (or issuer) DN already exists  -> nothing is run, Outcome AlreadyExists
        (made by the command, by hand in the Admin Web, or by an earlier attempt)
      * a CA with that NAME but another DN already exists     -> refused: choose another -CaName
      * otherwise `ca init` runs, and the CA is looked up again: it must be there (Verified)

    Creating a CA is a privileged, security-relevant action: callers make it an explicit, confirmed
    step and record the result. EJBCA's own audit log attributes it to the account that ran the CLI.
    Nothing here touches a Windows certificate store, and the source CA's key is never involved.
.PARAMETER CaName
    Name of the CA in EJBCA (letters, digits, '.', '_' and '-').
.PARAMETER SubjectDn
    Subject DN of the CA: the source CA's DN, i.e. the issuer DN of the certificates to migrate.
.PARAMETER Transport
    How the EJBCA CLI is reached: a hashtable forwarded to Invoke-EjbcaCli (SshHost, SshUser,
    SshKeyFile, Sudo, DockerContainer, ContainerRuntime, EjbcaCliPath, AutoDetectDeployment). Without
    one the command to run by hand is part of the error. To run the CLI on the EJBCA host itself pass
    @{ EjbcaCliPath = '/opt/ejbca/bin/ejbca.sh' }.
.PARAMETER BaseUri
    EJBCA base URI. With -ClientCertificate the CA is looked up over SOAP before and after.
.PARAMETER ClientCertificate
    WS admin certificate (with private key) for that lookup. Without both, the lookup uses the CLI.
.PARAMETER AllowUntrustedCertificate
    Accept a server certificate this machine does not trust (lab EJBCA).
.PARAMETER KeySize
    RSA key size of the CA (2048, 3072 or 4096).
.PARAMETER ValidityDays
    Validity of the CA in days. Every recovery issues a certificate, so it must outlive every future
    recovery.
.PARAMETER SigningAlgorithm
    Signature algorithm of the CA (SHA256WithRSA, SHA384WithRSA or SHA512WithRSA).
.PARAMETER TimeoutSeconds
    Timeout of each call. Key generation and the first CRL of a new CA take a while.
.EXAMPLE
    $t = @{ SshHost = 'ejbca'; SshUser = 'lab'; SshKeyFile = 'C:\keys\id_ed25519'; Sudo = $true; AutoDetectDeployment = $true }
    New-EjbcaPlaceholderCa -CaName PKIMIG-Root-CA -SubjectDn 'CN=PKIMIG-Root-CA,DC=pki-mig,DC=test' -Transport $t `
        -BaseUri https://ejbca:8443 -ClientCertificate $c -AllowUntrustedCertificate
.EXAMPLE
    # when the operator has no command-line access to EJBCA
    Get-EjbcaPlaceholderCaCommand -CaName PKIMIG-Root-CA -SubjectDn 'CN=PKIMIG-Root-CA,DC=pki-mig,DC=test'
#>
function New-EjbcaPlaceholderCa {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$')]
        [string]$CaName,
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$SubjectDn,
        [hashtable]$Transport,
        [string]$BaseUri,
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [switch]$AllowUntrustedCertificate,
        [ValidateSet(2048, 3072, 4096)]
        [int]$KeySize = 2048,
        [ValidateRange(1, 36500)]
        [int]$ValidityDays = 3650,
        [ValidateSet('SHA256WithRSA', 'SHA384WithRSA', 'SHA512WithRSA')]
        [string]$SigningAlgorithm = 'SHA256WithRSA',
        [int]$TimeoutSeconds = 600,
        # How long to wait before asking EJBCA again for a CA it did not list right after the command.
        [Parameter(DontShow)]
        [ValidateRange(0, 60)]
        [int]$RetryDelaySeconds = 2
    )

    $core = @{ CaName = $CaName; SubjectDn = $SubjectDn; KeySize = $KeySize; ValidityDays = $ValidityDays; SigningAlgorithm = $SigningAlgorithm }
    $arguments = Get-EjbcaPlaceholderCaArguments @core
    $command = Get-EjbcaPlaceholderCaCommand @core -CliPath 'ejbca.sh'
    $result = [ordered]@{
        CaName = $CaName; SubjectDn = $SubjectDn; Outcome = $null; Success = $false; Method = 'EJBCA CLI'
        Command = $command; CommandLine = $null; ExitCode = $null; TimedOut = $false; Output = ''
        ExistingCaName = $null; ValidityDays = $ValidityDays; KeySize = $KeySize; SigningAlgorithm = $SigningAlgorithm
        Verified = $false
    }

    if (-not $Transport -or $Transport.Count -eq 0) {
        throw "No EJBCA command-line transport: creating a CA from here needs the EJBCA CLI (the web service cannot create a CA on EJBCA Community Edition and REST has no such operation). Run this on the EJBCA host: $command - or an administrator enters the CA in EJBCA's Admin Web (Get-EjbcaPlaceholderCaProperties lists what)."
    }

    # The CAs EJBCA has now, with their DNs. SOAP needs no JVM; the CLI works without a client certificate.
    $lookup = {
        if ($BaseUri -and $ClientCertificate) {
            @(Get-EjbcaCa -BaseUri $BaseUri -ClientCertificate $ClientCertificate -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds)
        } else {
            @(Get-EjbcaCa -Transport $Transport -TimeoutSeconds $TimeoutSeconds)
        }
    }
    $norm = ConvertTo-NormalizedDn -Dn $SubjectDn
    $withDn = {
        param($cas)
        @($cas | Where-Object {
            (($_.SubjectDn -and (ConvertTo-NormalizedDn -Dn ([string]$_.SubjectDn)) -eq $norm) -or
             ($_.IssuerDn -and (ConvertTo-NormalizedDn -Dn ([string]$_.IssuerDn)) -eq $norm))
        })
    }

    try { $before = @(& $lookup) }
    catch { throw "Could not list the EJBCA CAs before creating '$CaName', so nothing was created: $($_.Exception.Message)" }
    $hit = @(& $withDn $before)
    if ($hit.Count -gt 0) {
        # Already there (perhaps created by hand from the command, or by an earlier attempt): never twice.
        $result.Outcome = 'AlreadyExists'
        $result.ExistingCaName = [string]$hit[0].Name
        $result.Success = $true
        $result.Verified = $true
        return [pscustomobject]$result
    }
    $named = @($before | Where-Object { ([string]$_.Name) -ieq $CaName })
    if ($named.Count -gt 0) {
        throw "An EJBCA CA named '$CaName' already exists with another DN ('$($named[0].SubjectDn)'). Choose another -CaName for subject '$SubjectDn'."
    }

    $t = @{ Arguments = $arguments; TimeoutSeconds = $TimeoutSeconds }
    foreach ($k in $Transport.Keys) { $t[$k] = $Transport[$k] }
    $r = Invoke-EjbcaCli @t
    $result.CommandLine = [string]$r.CommandLine
    $result.ExitCode = $r.ExitCode
    $result.TimedOut = [bool]$r.TimedOut
    $result.Output = (([string]$r.StdOut + "`n" + [string]$r.StdErr) -replace '[ \t]+\r?\n', "`n").Trim()

    # The CA is what matters, not the exit code: the CLI also creates the CA's first CRL, and a CRL
    # that cannot be published fails the command although the CA exists. The server's CA cache may
    # need a moment, so the lookup is repeated (up to 5 times, -RetryDelaySeconds apart). Whatever the
    # lookup does, the result of the command that already ran must not be lost.
    $hit = @()
    $lookupError = $null
    foreach ($attempt in 1..5) {
        try { $hit = @(& $withDn @(& $lookup)); $lookupError = $null }
        catch { $lookupError = $_.Exception.Message }
        if ($hit.Count -gt 0 -or $r.TimedOut) { break }
        if ($attempt -lt 5 -and $RetryDelaySeconds -gt 0) { Start-Sleep -Seconds $RetryDelaySeconds }
    }
    if ($hit.Count -gt 0) {
        $result.ExistingCaName = [string]$hit[0].Name
        $result.Verified = $true
        $result.Success = $true
        $result.Outcome = if ($r.ExitCode -eq 0) { 'Created' } else { 'AlreadyExists' }
    } else {
        $result.Outcome = 'Failed'
        $result.Output = (@(
                "Command run on EJBCA: $($result.CommandLine)",
                $result.Output,
                $(if ($lookupError) { "The EJBCA CAs could not be listed afterwards: $lookupError" }
                  else { "EJBCA does not list a CA with subject DN '$SubjectDn' afterwards." })
            ) | Where-Object { $_ }) -join "`n"
    }
    [pscustomobject]$result
}
