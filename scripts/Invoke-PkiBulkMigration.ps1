<#
.SYNOPSIS
    Production bulk migration: AD CS archived keys -> EJBCA, most optimised path.
.DESCRIPTION
    Keys are imported over EJBCA's REST *Key Import* endpoint (bulk, in memory) and everything else goes over
    the web service:
        REST POST /v2/certificate/{issuer_dn}/keyimport  ->  editUser (set password)  ->  keyRecoverEnroll
        (mark + recover in one call)  ->  revokeCert (the certificate EJBCA just issued)  ->  findCerts (the
        original certificate)  ->  rebuild PKCS#12  ->  verify.
    No keystore is staged anywhere and no EJBCA command line is run. Keys are processed by a runspace pool
    (parallel), every result is journalled (JSON Lines), and a run can be resumed.

    The EJBCA command line is used only when that is asked for on purpose (-ImportMethod Cli): it leaves the
    keystores in /tmp of the EJBCA host and in the container, and the keystore password in the sudo log of the
    host. When EJBCA's REST certificate API is switched off, the script stops before anything is touched and
    says how to switch it on; it does not fall back to the command line by itself.

    Before anything is recovered or imported the script checks that an EJBCA CA exists whose subject DN
    is the source issuer DN (the import and the recovery are addressed by that DN) over SOAP, so a
    wrong issuer DN stops the run at once instead of after every key was recovered.

    The username of a plan entry is the name the key goes under on EJBCA - unless EJBCA has that name for
    another end entity already: EJBCA's import would attach the certificate to it and the run would rewrite
    its CA, DN, e-mail and subject alternative name. The run then takes the first free name instead (the
    requested one with -2, -3, ... appended) and journals that (Resolve-EjbcaMigrationUsername). A name under
    which the certificate was imported earlier (a re-run) is kept.

    A key that cannot be prepared for the import - its request is not in the CA database, has no archived
    key, or its blob cannot be decrypted or rebuilt into a keystore; or no EJBCA username can be settled
    for it - does not stop the run: it is recorded as failed with its reason (a Result record with Status
    Failed in the journal, a line in the output, and the summary at the end), the other keys are migrated,
    and the script exits with 1. A later run with -Resume tries such a key again. What still ends the run:
    AD CS or EJBCA not answering (every key would fail the same way), and an issuer DN that belongs to no
    EJBCA CA.

    The keys are verified by parallel workers. A worker that cannot load the module, or the administrator
    certificate, tries the import once more; when that fails too, every key of that worker is Failed with
    that error - in the summary and in the journal, like a key whose worker ended early. A Worker record in
    the journal says what went wrong with a worker (also when its module was loaded only on the second try).

    The keystore built from an archived key is zeroed and let go as soon as its batch is imported; the run
    prints the count at the end and the journal says it per key (Import records, KeystoreReleased). What that
    does not reach: the request sent to EJBCA - the keystores of a batch, still encrypted, with their
    passwords - is text inside .NET until its garbage collector frees it. docs/security-and-data-handling.md
    lists what is wiped where, and what is not.

    Every recovery makes EJBCA issue a certificate of its own around the key. It is a by-product nobody
    should use, so each one is REVOKED right after its recovery (Get-EjbcaRecoveredKey), and a recovery
    whose revocation EJBCA refuses counts as a failed key. The script therefore also checks, before
    anything is touched, that the administrator may revoke (WS isAuthorized). The journal's Result
    records name the certificate that was revoked (IssuedCertificateSerial, IssuedCertificateRevoked).
    A run that dies while keys are in flight can leave a certificate of EJBCA's valid and an end entity
    re-armed: -Sweep finds that for the plan and reports it, -Sweep -Repair repairs it (Invoke-PkiMigrationSweep).

    -KeepIssuedCertificate turns the revocation off, for a run whose administrator may not revoke or
    whose CRL should not grow by one entry per key. The certificates EJBCA issues then STAY VALID: one
    per key, with the subject and the public key of the original and the lifetime of the EJBCA
    certificate profile. AD CS does not know them - revoking the original there does not touch them -
    so the journal says per key which one was left valid (IssuedCertificateKept, with its serial
    number), and the summary lists them with the command that revokes them later.

.PARAMETER PlanPath
    CSV with columns: EjbcaUsername, SerialNumber, IssuerDn, SourcePfxPath [, SearchToken, Subject].
    With -AdcsCaConfig a SearchToken per entry is enough (the username is made from it).
.PARAMETER Plan
    Alternatively, an array of such objects.
.PARAMETER PfxPassword
    YOUR password, as a SecureString - never as plain text on the command line, where other users of
    this computer, the console history and process logs can read it (the run refuses a plain string):
        $secure = Read-Host 'Password' -AsSecureString
    or let the run ask: -AskForPassword.
    It protects two things and nothing else: the keystores written to -RecoveredPfxDirectory, and it
    opens the source PKCS#12 files of a plan. Everything else is a random one-time value that is never
    stored anywhere - every keystore built from an archived key, and every end-entity password - so a
    password of a person never leaves this computer when the keys come from AD CS. (The one exception: a
    plan of keystore files imported over REST. EJBCA has to open those files, so their password goes to
    EJBCA with them, inside TLS.)
    How a keystore built from an archived key is protected does not depend on it any more: it only
    travels through memory, so it is written as OpenSSL writes its own, with 2,048 iterations (as EJBCA
    writes its own, with 51,200 and 102,400, for the command-line import, where it becomes a file). The
    delivered keystores are protected like EJBCA's own.
.PARAMETER AskForPassword
    Asks for the password (Read-Host -AsSecureString) when the run needs one and -PfxPassword was not
    given: with -RecoveredPfxDirectory, or for a plan of keystore files. It needs a console to type into;
    where there is none (a scheduled task, a redirected input) the run refuses at once instead of waiting
    for ever. Give -PfxPassword a SecureString there, made in the calling script (ConvertTo-SecureString).
.PARAMETER EjbcaBaseUri
    EJBCA base URI, e.g. https://ejbca.example.com
.PARAMETER ClientCertificatePath / ClientCertificatePassword
    PKCS#12 of the WS administrator (client certificate, same as the Admin GUI).
.PARAMETER ClientCertificateThumbprint
    Alternative to the PFX: thumbprint of the WS administrator certificate in CurrentUser\My.
.PARAMETER SshHost / SshUser / SshKeyFile / DockerContainer / Sudo
    Transport to the EJBCA CLI host, needed for -ImportMethod Cli (and for the CA status check, and
    read by the wizard to create a placeholder CA). With only the host, user and key the deployment is
    found on the host itself - EJBCA in a Docker or Podman container (with sudo when the user needs it)
    or installed directly on Linux - and Sudo is set to what that needs. Name -DockerContainer,
    -EjbcaCliPath or -Sudo only to override. Omit everything when ejbca.sh is local.
.PARAMETER EjbcaCaName
    EJBCA CA name for editUser. Optional: resolved from the issuer DN (the EJBCA CA with that subject
    DN); a value that disagrees with the resolved CA is replaced by it, with a warning.
.PARAMETER WorkerCount
    How many keys are verified in parallel after the import (default 6; 1 to 64). More workers are faster
    until EJBCA's processors are full - it is EJBCA that sets the limit, not this computer (the host needs
    about a quarter of a second of processor time a key). Measured in the lab (EJBCA with 4 processors on
    MariaDB with EJBCA's own index script applied, migration host with 2): 3 workers 192 keys a minute,
    6 workers 293, 12 workers 319 - on the same EJBCA without any index 56, 90 and 128.
.PARAMETER JournalPath
    JSON Lines journal (created/appended).
.PARAMETER RecoveredPfxDirectory
    Directory for the delivered (rebuilt) PKCS#12 files. Requires your password, as a SecureString
    (-PfxPassword) or -AskForPassword: they are protected with it. Without this parameter no keystore is
    written to disk at all.
.PARAMETER Resume
    Skip end entities already recorded as Completed in the journal.
.PARAMETER SkipRecovery
    Import only (no password/mark/recover/verify).
.PARAMETER KeepIssuedCertificate
    Leave the certificates EJBCA issues for the recoveries VALID instead of revoking them (default:
    revoke). Such a run needs no right to revoke. The journal names every certificate left valid.
.PARAMETER ImportMethod
    Rest (default): keys are imported over EJBCA's REST certificate API. When that API is not usable the
    run stops before anything is touched and says how to switch it on.
    Cli: the import over the EJBCA command line, only when that is wanted on purpose (it needs the
    transport parameters above; it leaves keystores in /tmp of the EJBCA host and in the container, and the
    keystore password in the sudo log of the host).
    Auto is no longer a method: the run does not choose the command line by itself.
.PARAMETER Sweep
    Do not migrate: find what an interrupted run left on EJBCA for the certificates of the plan (a
    certificate EJBCA issued for a recovery and never revoked, an end entity left re-armed) and report
    it. Nothing is changed. Exit code 3 when there is something to repair.
    In AD CS mode a SearchToken that is a serial number is taken as the certificate's serial number.
.PARAMETER Repair
    With -Sweep: repair what was found (revoke those certificates, put those end entities back to
    generated). Without -Sweep it does nothing.
.PARAMETER SweepParallel
    With -Sweep: how many runspaces do the lookups on EJBCA (default 8).
.EXAMPLE
    # REST import (the default): nothing is staged, no command line is run; a plan of keystore files
    $secure = Read-Host 'Password of the keystore files' -AsSecureString
    .\Invoke-PkiBulkMigration.ps1 -PlanPath .\plan.csv -PfxPassword $secure -EjbcaBaseUri https://ejbca `
        -ClientCertificateThumbprint <thumbprint> -JournalPath .\migration.jsonl
.EXAMPLE
    # AD CS recovery in the same command, random passwords, nothing written to disk
    .\Invoke-PkiBulkMigration.ps1 -PlanPath .\serials.csv -AdcsCaConfig 'CA01\Root-CA' `
        -IssuerDn 'CN=Root-CA,DC=example,DC=com' -EjbcaBaseUri https://ejbca `
        -ClientCertificateThumbprint <thumbprint> -JournalPath .\migration.jsonl
.EXAMPLE
    # the same, and every migrated key delivered as a keystore protected with your password
    $secure = Read-Host 'Password of the delivered keystores' -AsSecureString
    .\Invoke-PkiBulkMigration.ps1 -PlanPath .\serials.csv -AdcsCaConfig 'CA01\Root-CA' -IssuerDn 'CN=Root-CA,DC=example,DC=com' `
        -EjbcaBaseUri https://ejbca -ClientCertificateThumbprint <thumbprint> -JournalPath .\migration.jsonl `
        -PfxPassword $secure -RecoveredPfxDirectory D:\Delivery
.EXAMPLE
    # what did the run that was interrupted leave on EJBCA - and repair it
    .\Invoke-PkiBulkMigration.ps1 -PlanPath .\serials.csv -AdcsCaConfig 'CA01\Root-CA' -IssuerDn 'CN=Root-CA,DC=example,DC=com' `
        -EjbcaBaseUri https://ejbca -ClientCertificateThumbprint <thumbprint> -Sweep
    .\Invoke-PkiBulkMigration.ps1 ... -Sweep -Repair
#>
[CmdletBinding()]
param(
    [string]$PlanPath,
    [object[]]$Plan,
    # a SecureString - checked below; [object] so that a plain string is refused with a message that does not echo it
    [object]$PfxPassword,
    [switch]$AskForPassword,
    [Parameter(Mandatory)][string]$EjbcaBaseUri,
    [string]$ClientCertificatePath,
    [string]$ClientCertificatePassword,
    [string]$ClientCertificateThumbprint,
    [string]$SshHost, [string]$SshUser = 'root', [string]$SshKeyFile, [string]$DockerContainer, [string]$ContainerRuntime, [switch]$Sudo,
    [string]$EjbcaCliPath,
    [switch]$NoAutoDetectDeployment,
    [string]$EjbcaCaName,
    [ValidateRange(1, 64)][int]$WorkerCount = 6,
    [Parameter(Mandatory)][string]$JournalPath,
    [string]$RecoveredPfxDirectory,
    [string]$ModulePath,
    [string]$StagingPath,
    [string]$CertProfile = 'ENDUSER',
    [string]$EeProfile = 'EMPTY',
    [ValidateSet('Rest','Cli','Auto')][string]$ImportMethod = 'Rest',
    [switch]$AllowUntrustedCertificate,
    [switch]$SkipStaging,
    [switch]$SkipRecovery,
    [switch]$KeepIssuedCertificate,
    [switch]$Resume,
    [switch]$Sweep,
    [switch]$Repair,
    [ValidateRange(1, 32)][int]$SweepParallel = 8,

    # --- optional AD CS recovery (makes this a single end-to-end command) ---
    # When -AdcsCaConfig is given, each plan entry only needs a SearchToken (AD CS certificate
    # CN/UPN/serial/thumbprint). The script recovers the key from AD CS using the native
    # certificate-services API (ICertAdmin2::GetArchivedKey + CryptDecryptMessage, using ALL KRA
    # certificates incl. expired) and then migrates it into EJBCA.
    [string]$AdcsCaConfig,
    [string]$AdcsRecoveryDirectory,
    [string]$IssuerDn,
    [System.Security.Cryptography.X509Certificates.StoreLocation]$KraStoreLocation = 'CurrentUser',
    # Accepted for backward compatibility; unused (recovery now uses the native Windows APIs).
    [string]$CertUtilPath = 'certutil'
)

$ErrorActionPreference = 'Stop'
$runClock = [Diagnostics.Stopwatch]::StartNew()      # the whole run, for the summary (where the time went)
$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $ModulePath) { $ModulePath = Join-Path (Split-Path -Parent $here) 'src\PkiMigration\PkiMigration.psd1' }
# Every plan entry whose keystore of this run is in memory (built from an archived key for the REST import).
# Filled by the recovery loop; read by Release-SourceKeystores - also for a key that is skipped afterwards,
# which drops out of $entries. Defined before anything that can throw: the trap calls the function.
$keystoreEntries = New-Object System.Collections.Generic.List[object]
function Release-KeystoreOf($e) {
    # Lets the keystore built from an archived key go: its bytes are zeroed and dropped, its random password
    # dropped (a string cannot be wiped; it is of no use once the keystore is gone). Says whether there was one.
    $had = $false
    if ($e.PSObject.Properties['SourcePfxBytes']) {
        if ($e.SourcePfxBytes) { [Array]::Clear($e.SourcePfxBytes, 0, $e.SourcePfxBytes.Length); $had = $true }
        $e.SourcePfxBytes = $null
    }
    if ($e.PSObject.Properties['SourcePfxPassword']) { $e.SourcePfxPassword = $null }
    return $had
}
function Release-SourceKeystores {
    # Lets go what is still held - the keystores of keys that were never imported (skipped after theirs was
    # built). Says how many that was; its result is for the caller, never for the screen.
    $n = 0
    foreach ($e in $keystoreEntries) { if (Release-KeystoreOf $e) { $n++ } }
    return $n
}
Import-Module $ModulePath -Force
# A relative path is from the PowerShell location. The workers (a runspace of the pool has a location of its
# own), ssh and scp, and every .NET file call would take it from the directory this PowerShell was started in
# instead - so every path of the run is made a full path here, once, before anything uses one.
if ($PlanPath) { $PlanPath = ConvertTo-PkiFullPath $PlanPath }
if ($JournalPath) { $JournalPath = ConvertTo-PkiFullPath $JournalPath }
if ($RecoveredPfxDirectory) { $RecoveredPfxDirectory = ConvertTo-PkiFullPath $RecoveredPfxDirectory }
if ($AdcsRecoveryDirectory) { $AdcsRecoveryDirectory = ConvertTo-PkiFullPath $AdcsRecoveryDirectory }
if ($ClientCertificatePath) { $ClientCertificatePath = ConvertTo-PkiFullPath $ClientCertificatePath }
if ($SshKeyFile) { $SshKeyFile = ConvertTo-PkiFullPath $SshKeyFile }

# --- housekeeping: stale artifacts of EARLIER runs (the age filter keeps this run's files) --------
try {
    $stale = (Clear-PkiMigrationTempArtifacts -OlderThanHours 24 -Exclude @($JournalPath, $PlanPath, $RecoveredPfxDirectory)).RemovedCount
    if ($stale -gt 0) { Write-Host "Removed $stale stale temp artifact(s) from earlier runs (older than 24 h)." }
} catch { }

# --- plan --------------------------------------------------------------------
$entries = @()
if ($PlanPath) { $entries = @(Import-Csv -LiteralPath $PlanPath) }
elseif ($Plan) { $entries = @($Plan) }
if ($entries.Count -eq 0) { throw 'No plan supplied (-PlanPath or -Plan).' }
# The name the plan asks for stays visible as RequestedUsername: the name a key goes under on EJBCA (EjbcaUsername,
# what the run works with) may have to be another one, because EJBCA may have that name already.
foreach ($e in $entries) {
    foreach ($f in 'EjbcaUsername', 'SerialNumber', 'IssuerDn') {
        if (-not $e.PSObject.Properties[$f]) { $e | Add-Member -NotePropertyName $f -NotePropertyValue ([string]$e.$f) -Force }
    }
}
if ($AdcsCaConfig) {
    # AD CS mode: only a SearchToken is required; a missing EJBCA username is made from it.
    foreach ($e in $entries) {
        if (-not $e.SearchToken) { throw "AD CS mode (-AdcsCaConfig) requires a 'SearchToken' per entry: $($e | Select-Object SearchToken, EjbcaUsername | ConvertTo-Json -Compress)" }
        if (-not $e.EjbcaUsername) {
            $e | Add-Member -NotePropertyName EjbcaUsername -Force `
                -NotePropertyValue ('mig-' + (([string]$e.SearchToken -replace '[^A-Za-z0-9]', '-').ToLowerInvariant()))
        }
    }
} else {
    foreach ($e in $entries) {
        foreach ($f in 'EjbcaUsername', 'SerialNumber', 'IssuerDn', 'SourcePfxPath') {
            if (-not $e.$f) { throw "Plan entry is missing '$f': $($e | ConvertTo-Json -Compress)" }
        }
    }
}
foreach ($e in $entries) { $e | Add-Member -NotePropertyName RequestedUsername -NotePropertyValue ([string]$e.EjbcaUsername) -Force }
# A keystore FILE of the plan may be named relative to the PowerShell location. It is made full here, where
# the location is the operator's: the workers read it too, and a runspace of the pool has a location of its
# own (the directory this PowerShell was started in) - the keys would be imported, and then every worker
# would fail to find its file.
foreach ($e in $entries) {
    if ($e.PSObject.Properties['SourcePfxPath'] -and $e.SourcePfxPath) { $e.SourcePfxPath = ConvertTo-PkiFullPath ([string]$e.SourcePfxPath) }
}
# One name once: a second key under the same name would go under the first one's end entity.
$dupes = @($entries | Group-Object EjbcaUsername | Where-Object { $_.Count -gt 1 })
if ($dupes.Count -gt 0) {
    throw ("The plan names these EJBCA usernames more than once, so two keys would go under one end entity: {0}. Give every key a name of its own. Nothing was touched." -f `
        ((@($dupes | ForEach-Object { "'$($_.Name)' x$($_.Count)" })) -join ', '))
}
if (-not $ClientCertificatePath -and -not $ClientCertificateThumbprint) {
    throw 'Provide the WS admin certificate via -ClientCertificatePath (PFX) or -ClientCertificateThumbprint (Windows user store).'
}

# --- passwords -----------------------------------------------------------------
# The operator's password, when given, protects two things: the keystores written to
# -RecoveredPfxDirectory, and it opens the source PKCS#12 files of a plan. Everything else is a random
# one-time value that is never written anywhere - every keystore built from an archived key, and every
# end-entity password. So a password of a person never leaves this computer when the keys come from AD CS.
# It is taken as a SecureString only: plain text on a command line can be read by other users of this
# computer, and stays in the console history and in process logs.
if ($PfxPassword -is [string]) {
    throw '-PfxPassword was given as plain text. Do not put a password on the command line: other users of this computer, the console history and process logs can read it. Give a SecureString instead ($secure = Read-Host ''Password'' -AsSecureString; ... -PfxPassword $secure), or use -AskForPassword. Nothing was touched.'
}
if ($PfxPassword -and $PfxPassword -isnot [System.Security.SecureString]) { throw '-PfxPassword must be a SecureString (Read-Host -AsSecureString), or use -AskForPassword. Nothing was touched.' }
if (-not $PfxPassword -and $AskForPassword -and -not $Sweep -and ($RecoveredPfxDirectory -or -not $AdcsCaConfig)) {
    # The password is typed unseen (Read-Host -AsSecureString), which needs a console to read from. Without
    # one - a scheduled task, a process whose input is redirected - that call waits for ever, so it is refused here.
    if (-not (Test-PkiConsoleInput)) {
        throw '-AskForPassword: this process has no console to type the password into (nobody is at a keyboard, or its input is redirected). Give the password as a SecureString (-PfxPassword), made in the script that calls this one (ConvertTo-SecureString). Nothing was touched.'
    }
    $PfxPassword = Read-Host 'Password (for the delivered keystores, and for the source keystore files of the plan)' -AsSecureString
}
if ($PfxPassword -and $PfxPassword.Length -lt 1) { throw 'The password is empty. Nothing was touched.' }
if (-not $PfxPassword -and -not $Sweep) {
    if (-not $AdcsCaConfig) { throw 'A password is required: it opens the source PKCS#12 files of the plan. Give it as a SecureString (-PfxPassword), or with -AskForPassword.' }
    if ($RecoveredPfxDirectory) { throw 'A password is required with -RecoveredPfxDirectory: the delivered keystores are protected with it. Give it as a SecureString (-PfxPassword), or with -AskForPassword.' }
    Write-Host 'Passwords: none supplied - every keystore and end entity gets its own random password.'
}
elseif ($PfxPassword -and -not $Sweep) {
    if ($RecoveredPfxDirectory -and $PfxPassword.Length -lt 8) { throw 'The password must have at least 8 characters: the delivered keystores are protected with it. Nothing was touched.' }
    Write-Host 'Passwords: yours protects the delivered keystores and opens source keystore files. Every keystore that goes to EJBCA and every end entity gets its own random one-time password - yours is not sent to EJBCA when the keys come from AD CS.'
}

# --- resume ------------------------------------------------------------------
# A key is done when the journal says so for its name (the name the run used) or for its serial number.
$serialKey = { param([string]$s) ([string]$s -replace '[^0-9A-Fa-f]', '').TrimStart('0').ToUpperInvariant() }
$done = @{}
$doneSerial = @{}
if ($Resume -and (Test-Path -LiteralPath $JournalPath)) {
    Get-PkiMigrationJournal -Path $JournalPath |
        Where-Object { $_.RecordType -eq 'Result' -and $_.Status -eq 'Completed' } |
        ForEach-Object {
            $done[$_.EjbcaUsername] = $true
            if ($_.SerialNumber) { $doneSerial[(& $serialKey ([string]$_.SerialNumber))] = $true }
            if ($_.PSObject.Properties['RequestedUsername']) { $done[$_.RequestedUsername] = $true }
        }
    $entries = @($entries | Where-Object { -not $done[$_.EjbcaUsername] -and -not $doneSerial[(& $serialKey $(if ($_.SerialNumber) { $_.SerialNumber } else { $_.SearchToken }))] })
    Write-Host ("Resume: {0} keys already completed, {1} to process." -f $done.Count, $entries.Count)
}
# Usernames already imported (REST or CLI) per the journal, so a resume/rerun does not re-import them.
$imported = @{}
if (Test-Path -LiteralPath $JournalPath) {
    Get-PkiMigrationJournal -Path $JournalPath |
        Where-Object { $_.RecordType -eq 'Import' -and $_.Success } |
        ForEach-Object { $imported[$_.EjbcaUsername] = $true }
}
if ($entries.Count -eq 0 -and -not $Sweep) { Write-Host 'Nothing to do.'; exit 0 }

# --- resolve the WS admin client cert and the import method ----------------------------------
$warmCert = Resolve-ClientCertificate -Path $ClientCertificatePath -Password $ClientCertificatePassword `
    -Thumbprint $ClientCertificateThumbprint -RequirePrivateKey
if ($ImportMethod -eq 'Auto') {
    throw "Import method 'Auto' no longer exists: a run did fall back to the EJBCA command line whenever EJBCA's REST API was off, and that way leaves the keystores in /tmp of the EJBCA host and in the container and the keystore password in the sudo log of the host. Keys are imported over REST; the command line is used only when that is asked for on purpose (-ImportMethod Cli). Nothing was touched."
}
$useRest = $true
$restProbe = $null
if ($Sweep) {
    # The sweep reads EJBCA's web service only: the REST API is not needed for it.
} elseif ($ImportMethod -eq 'Cli') {
    if (-not $SshHost -and -not $DockerContainer -and -not $EjbcaCliPath) {
        throw "-ImportMethod Cli needs the transport to the EJBCA command line (-SshHost, -SshUser, -SshKeyFile: the deployment is found on the host). Nothing was touched."
    }
    $useRest = $false
    Write-Warning 'The keys are imported over the EJBCA command line, as asked (-ImportMethod Cli). This way leaves every keystore in /tmp of the EJBCA host and in the container, and the keystore password in the sudo log of the host. REST is the import path to use wherever EJBCA has it.'
} else {
    # REST is the import path. When EJBCA's REST certificate API is off the run stops here and says how to switch
    # it on: it does not take to the command line by itself.
    $restProbe = Test-EjbcaRestAvailability -BaseUri $EjbcaBaseUri -ClientCertificate $warmCert `
        -AllowUntrustedCertificate:$AllowUntrustedCertificate -Detailed
    if (-not $restProbe.Available) {
        throw (Get-EjbcaRestOffMessage -BaseUri $EjbcaBaseUri -StatusCode $restProbe.StatusCode -ErrorDetail $restProbe.Error)
    }
}
if ($Sweep) {
    # --- on demand: what an interrupted run left on EJBCA for the certificates of this plan. Nothing else. ----
    # The sweep looks up every entry (several runspaces), so it needs the client certificate as the runspaces
    # get it: by thumbprint or from the PFX file.
    $sweepStop = [Diagnostics.Stopwatch]::StartNew()
    $sweepEntries = @($entries | ForEach-Object {
        $serial = [string]$_.SerialNumber
        if (-not $serial -and $AdcsCaConfig) {
            # AD CS mode: a token that is a serial number is the serial number (that is how AD CS is asked first);
            # any other token is resolved to its row in the CA database (read-only).
            $token = ([string]$_.SearchToken).Trim()
            if ($token -match '^[0-9a-fA-F]{8,}$') { $serial = $token }
            else { $serial = [string](Resolve-AdcsRequestRow -CaConfig $AdcsCaConfig -SearchToken $token).SerialNumber }
        }
        $iss = if ($_.IssuerDn) { [string]$_.IssuerDn } else { [string]$IssuerDn }
        [pscustomobject]@{ EjbcaUsername = [string]$_.EjbcaUsername; SerialNumber = $serial; IssuerDn = ($iss -replace ',\s+', ',').Trim() }
    })
    # A journal at the same path (the interrupted run's) says which certificates were left valid on purpose.
    $kept = @()
    if (Test-Path -LiteralPath $JournalPath) {
        $kept = @(Get-PkiMigrationJournal -Path $JournalPath |
            Where-Object { $_.RecordType -eq 'Result' -and $_.IssuedCertificateKept -and $_.IssuedCertificateSerial } |
            ForEach-Object { [string]$_.IssuedCertificateSerial })
    }
    $sweepParams = @{
        Entries = $sweepEntries; KeptSerials = $kept; Repair = [bool]$Repair; Parallel = $SweepParallel; BaseUri = $EjbcaBaseUri; ClientCertificate = $warmCert
        ClientCertificateThumbprint = $ClientCertificateThumbprint; ClientCertificatePath = $ClientCertificatePath; ClientCertificatePassword = $ClientCertificatePassword
        AllowUntrustedCertificate = [bool]$AllowUntrustedCertificate; TimeoutSeconds = 120
    }
    if ($Repair) { $sweepParams.JournalPath = $JournalPath }
    # (not $sweep: that is the script's own [switch]$Sweep, and variables ignore case)
    $sweepResult = Invoke-PkiMigrationSweep @sweepParams
    $toRepair = $sweepResult.LeftoverCertificates + $sweepResult.ReArmed
    Write-Host ("Sweep of {0} certificate(s) on EJBCA, {1:N0} s: {2} end entit{3} there, {4} not imported." -f $sweepResult.Entries, $sweepStop.Elapsed.TotalSeconds, $sweepResult.Present, $(if ($sweepResult.Present -eq 1) { 'y is' } else { 'ies are' }), $sweepResult.NotImported)
    Write-Host ("  end entities not ""generated"" (left re-armed by a recovery that did not end): {0}" -f $sweepResult.ReArmed)
    Write-Host ("  certificates EJBCA issued for a recovery, still valid: {0} - left valid on purpose: {1}; to revoke: {2}" -f ($sweepResult.LeftoverCertificates + $sweepResult.KeptCertificates), $sweepResult.KeptCertificates, $sweepResult.LeftoverCertificates)
    if ($sweepResult.UnknownCertificates -gt 0) { Write-Host ("  certificates that cannot be told from the originals (EJBCA's CA signed them all), not touched: {0}" -f $sweepResult.UnknownCertificates) }
    if ($sweepResult.Errors -gt 0) { Write-Host ("  entries that could not be checked: {0}" -f $sweepResult.Errors) }
    $shown = 0
    foreach ($f in @($sweepResult.Findings)) {
        if ($f.Error) { Write-Host ("  {0}: not checked - {1}" -f $f.Username, $f.Error); continue }
        if ($f.ReArmed -or @($f.Leftovers).Count -gt 0 -or @($f.Unknown).Count -gt 0) {
            if ($shown -lt 50) {
                $shown++
                $what = @()
                if ($f.ReArmed) { $what += "end entity in state $($f.Status)" }
                if (@($f.Leftovers).Count -gt 0) { $what += ("valid: " + ((@($f.Leftovers) | ForEach-Object { ([string]$_).Substring(0, [Math]::Min(16, ([string]$_).Length)) }) -join ', ')) }
                if (@($f.Unknown).Count -gt 0) { $what += ("to look at: " + (@($f.Unknown) -join ', ')) }
                Write-Host ("  {0}{1}: {2}" -f $f.Used, $(if ($f.Renamed) { " (planned as $($f.Username))" } else { '' }), ($what -join '; '))
            }
        }
    }
    if ($shown -eq 50) { Write-Host "  ... (the first 50 are listed)" }
    if ($Repair) {
        Write-Host ("  repaired: {0} certificate(s) revoked, {1} end entit{2} put back to generated; failed: {3}" -f $sweepResult.Revoked, $sweepResult.Locked, $(if ($sweepResult.Locked -eq 1) { 'y' } else { 'ies' }), @($sweepResult.Failed).Count)
        foreach ($line in @($sweepResult.Failed)) { Write-Warning ("  not repaired: " + $line) }
        if (@($sweepResult.Failed).Count -gt 0) { exit 1 }
    } elseif ($toRepair -gt 0) {
        Write-Host 'Nothing was changed. To repair: the same command with -Repair (it revokes those certificates and puts those end entities back to generated).'
        exit 3
    } else {
        Write-Host 'Nothing to repair. (Certificates listed as left valid on purpose are not touched by a repair.)'
    }
    exit 0
}
# REST import needs no filesystem staging, so key material stays in memory (bytes-only pipeline).
$inMemory = $useRest
Write-Host ("Import method: {0}{1}" -f `
    $(if ($useRest) { 'REST POST /v2/certificate/{issuer_dn}/keyimport (bulk, no CLI)' } else { 'CLI ra keyrecoveryimport' }), `
    $(if ($inMemory) { ' [in-memory, no PFX staging]' } else { '' }))
# How the keystore of an archived key is protected on its way into EJBCA. The iteration count matters only to
# whoever gets the keystore bytes and guesses its password: a keystore that never leaves memory and has a
# random one-time password is written as OpenSSL writes its own; one that becomes a file (the command-line
# import), like one that is delivered, as EJBCA writes its own.
$forRestImport = [bool]$inMemory
if ($AdcsCaConfig) {
    Write-Host $(if ($forRestImport) { 'Keystores for the import: written as OpenSSL writes its own (2,048 iterations) - they never leave memory and each has its own random one-time password.' }
                else { 'Keystores for the import: written as EJBCA writes its own (51,200 and 102,400 iterations) - they become files on their way to the EJBCA command line.' })
}
# The operator's password as text, for the places where text is unavoidable: EJBCA has to open keystore FILES
# of a plan, so it gets their password (inside TLS), and the EJBCA command line takes it as an argument. Made
# only when keystore files are to be imported; never for keys that come from AD CS.
$filePasswordPlain = $null
if ($PfxPassword -and @($entries | Where-Object { $_.SourcePfxPath }).Count -gt 0) {
    $filePasswordPlain = (New-Object System.Net.NetworkCredential('', ([System.Security.SecureString]$PfxPassword))).Password
    if ($useRest) { Write-Host 'The plan holds keystore files: EJBCA has to open them, so their password goes to EJBCA with them, inside TLS.' }
}

# WS pre-flight BEFORE any import (also warms the process-wide TLS callback for the workers).
try {
    $ver = Test-EjbcaConnection -BaseUri $EjbcaBaseUri -ClientCertificate $warmCert -AllowUntrustedCertificate:$AllowUntrustedCertificate
    Write-Host "EJBCA WS reachable (version $ver)."
} catch {
    throw "EJBCA WS pre-flight failed: $($_.Exception.Message)"
}

# Key recovery must be switched on in EJBCA System Configuration (and this certificate authorized to
# use it), BEFORE any key is recovered from AD CS or imported.
$krProbe = Test-EjbcaKeyRecovery -BaseUri $EjbcaBaseUri -ClientCertificate $warmCert `
    -AllowUntrustedCertificate:$AllowUntrustedCertificate
if (-not $krProbe.Ok) {
    throw "$($krProbe.Detail) Nothing was imported."
}
if ($krProbe.Enabled -eq $true) { Write-Host "Key recovery: $($krProbe.Detail)" }
else { Write-Warning "Key recovery: $($krProbe.Detail)" }

# The right to revoke, BEFORE a key is recovered from AD CS or imported. Every recovery makes EJBCA issue
# a certificate of its own around the key; it is a by-product nobody should use, so the run revokes it at
# once (Get-EjbcaRecoveredKey). An administrator without that right would fail every key at its
# revocation - after its import. A run that leaves those certificates valid (-KeepIssuedCertificate)
# never revokes, so it does not ask.
if (-not $SkipRecovery -and $KeepIssuedCertificate) {
    Write-Warning 'The certificates EJBCA issues for the recoveries of this run are LEFT VALID (-KeepIssuedCertificate): they stay valid until they are revoked (the summary says how).'
} elseif (-not $SkipRecovery) {
    $mayRevoke = Test-EjbcaAuthorization -Resource '/ra_functionality/revoke_end_entity' -BaseUri $EjbcaBaseUri -ClientCertificate $warmCert `
        -AllowUntrustedCertificate:$AllowUntrustedCertificate
    if ($mayRevoke -eq $false) {
        throw "The administrator certificate may not revoke end entities on EJBCA (/ra_functionality/revoke_end_entity). Every recovery makes EJBCA issue a certificate of its own, which this run revokes again: every key would fail right after its import. Give the administrator that right, or run with -KeepIssuedCertificate to leave those certificates valid. Nothing was imported."
    }
    if ($mayRevoke) { Write-Host 'Revoke right: the administrator may revoke - the certificate EJBCA issues for each recovery is revoked again.' }
    else { Write-Warning 'EJBCA did not answer whether the administrator may revoke (isAuthorized). A recovery whose revocation EJBCA refuses counts as a failed key.' }
}

# --- the EJBCA CA for each issuer, resolved BEFORE any key is recovered or imported -------------
# The import and the key recovery are addressed by the source ISSUER DN, so an EJBCA CA with that DN
# must exist, and it is the CA the end entities belong to. Resolving it over SOAP (no CLI needed)
# turns a wrong issuer DN into an immediate error instead of one that surfaces after every key was
# recovered from AD CS.
$script:ejbcaCas = $null
$caNameByIssuer = @{}
function Resolve-IssuerCa([string]$Issuer) {
    if (-not $Issuer) { return $null }
    if ($caNameByIssuer.ContainsKey($Issuer)) { return $caNameByIssuer[$Issuer] }
    if ($null -eq $script:ejbcaCas) {
        $script:ejbcaCas = @(Get-EjbcaCa -BaseUri $EjbcaBaseUri -ClientCertificate $warmCert -AllowUntrustedCertificate:$AllowUntrustedCertificate)
    }
    $t = Resolve-EjbcaTargetCa -IssuerDn $Issuer -Ca $script:ejbcaCas
    if ($t.Verdict -eq 'Missing') {
        if (@($script:ejbcaCas | Where-Object { $_.SubjectDn }).Count -eq 0) {
            # No CA exposes its subject DN (a WS permission problem): nothing can be told, so do not block.
            Write-Warning "Could not read the subject DN of any EJBCA CA, so issuer DN '$Issuer' could not be validated."
            return $null
        }
        throw "No EJBCA CA matches issuer DN '$Issuer'. $($t.Reason)"
    }
    if ($t.Verdict -in 'FoundInactive', 'FoundWrongType') { Write-Warning $t.Reason }
    $caNameByIssuer[$Issuer] = $t.TargetCaName
    return $t.TargetCaName
}
$issuers = @(@($IssuerDn) + @($entries | ForEach-Object { $_.IssuerDn }) |
             Where-Object { $_ } | ForEach-Object { ($_ -replace ',\s+', ',').Trim() } | Select-Object -Unique)
foreach ($iss in $issuers) {
    [void](Resolve-IssuerCa $iss)
}
# What a recovery does with the certificate depends on the end entity profile. With "Reuse old certificate" on
# EJBCA hands the original back and issues nothing - but it REFUSES every recovery when its CA is not the CA
# that signed the source certificates (a placeholder CA). That is found out here, before a key is recovered
# from AD CS or imported; so is a profile without clear-text passwords (the run gives every end entity one).
if (-not $SkipRecovery) {
    foreach ($iss in $issuers) {
        $rc = Test-EjbcaRecoveryCertificate -EeProfile $EeProfile -IssuerDn $iss -AdcsCaConfig $AdcsCaConfig `
            -BaseUri $EjbcaBaseUri -ClientCertificate $warmCert -AllowUntrustedCertificate:$AllowUntrustedCertificate
        Write-Host ("Recovery certificate ({0}): {1}" -f $(if ($iss) { $iss } else { 'no issuer DN' }), $rc.Summary)
        if (-not $rc.Ok) { throw "$($rc.Summary). Nothing was imported." }
    }
}
# The CA an end entity belongs to follows from its issuer DN; an explicit -EjbcaCaName that
# disagrees with it is a mistake, not a choice.
foreach ($e in @($entries | Where-Object { $_.IssuerDn })) {
    $resolved = Resolve-IssuerCa (([string]$e.IssuerDn -replace ',\s+', ',').Trim())
    if ($EjbcaCaName -and $resolved -and $EjbcaCaName -ne $resolved) {
        Write-Warning "-EjbcaCaName '$EjbcaCaName' is not the EJBCA CA that has the issuer DN; using '$resolved'."
    }
    $e | Add-Member -NotePropertyName CaName -NotePropertyValue $(if ($resolved) { $resolved } else { [string]$EjbcaCaName }) -Force
}

# --- calls that are not answered ---------------------------------------------------------------
# Whether an error means that AD CS, EJBCA or the disk did not answer: a dropped connection, a timeout, the service
# down. Such an error is not about one key, and asking again makes sense.
function Test-NotAnswered($Exception) {
    $ex = $Exception
    while ($ex.InnerException) { $ex = $ex.InnerException }
    ($ex -is [System.Net.WebException]) -or ($ex -is [System.Runtime.InteropServices.COMException]) -or ($ex -is [System.IO.IOException])
}
# A call that is not answered gets two more tries a few seconds apart: over the thousands of calls of a long run
# one such moment must not end it. Only that kind of error is retried.
function Invoke-UntilItAnswers([scriptblock]$Work, [string]$What) {
    for ($try = 1; ; $try++) {
        try { return (& $Work) }
        catch {
            if (-not (Test-NotAnswered $_.Exception) -or $try -ge 3) { throw }
            # (the normal output, not a warning: the wizard shows a run's output and errors, and drops its warnings)
            $ex = $_.Exception
            while ($ex.InnerException) { $ex = $ex.InnerException }
            Write-Host ("  {0} did not answer ({1}); trying again ({2} of 2)." -f $What, $ex.Message, $try)
            Start-Sleep -Seconds (2 * $try)
        }
    }
}

# --- a key that cannot be prepared for the import ---------------------------------------------
# (Marek, 2026-11-27: "Just skip that key and report it in the log.") A key whose archived key cannot be read or
# rebuilt, or for which no EJBCA username can be settled, is recorded as failed - in the journal, in the output here
# and in the summary at the end - and left out of the rest of the run; the other keys are migrated. Nothing is
# imported for it and nothing on EJBCA is touched for it. A run with such keys ends with exit code 1, like any run
# with failed keys, and a later run with -Resume tries them again.
# Two things are not a bad key and still end the run: AD CS or EJBCA not answering (then every key would fail the
# same way), and a journal that cannot be written to (its failed record is the first thing written for the key).
# Nor is an issuer DN that belongs to no EJBCA CA: see the recovery loop.
# What can make a key unusable (Step in the record): recover-adcs - its request is not in the CA database, is
# ambiguous, has no archived key, or the blob cannot be decrypted or rebuilt into a keystore; name - EJBCA has
# the planned username and all its alternatives for other end entities.
$notRecovered = New-Object System.Collections.Generic.List[object]
function Add-SkippedKey($e, [string]$Step, $ErrorRecord) {
    if ($e.PSObject.Properties['NotRecovered']) { return }          # recorded once, with the first reason
    $e | Add-Member -NotePropertyName NotRecovered -NotePropertyValue $true -Force
    $r = [pscustomobject]@{
        EjbcaUsername = [string]$e.EjbcaUsername; RequestedUsername = [string]$e.RequestedUsername; Status = 'Failed'; Imported = $false; Recovered = $false
        KeyVerified = $false; OriginalCertificateReused = $false; Error = "${Step}: $($ErrorRecord.Exception.Message)"; Step = $Step
        EndEntityLocked = $null; LockError = $null; NoCertificateIssued = $false
        IssuedCertificateSerial = $null; IssuedCertificateRevoked = $null; IssuedCertificateKept = $false
    }
    # (the same record as a key the workers failed on: the wizard's run grid and the reconciliation read it alike)
    Add-PkiMigrationJournalEntry -Path $JournalPath -Entry @{
        RecordType = 'Result'; EjbcaUsername = $r.EjbcaUsername; Status = 'Failed'; SerialNumber = ([string]$e.SerialNumber); RequestedUsername = $r.RequestedUsername
        Imported = $false; Recovered = $false; KeyVerified = $false
        OriginalCertificateReused = $false; Error = $r.Error
        NoCertificateIssued = $false
        IssuedCertificateSerial = $null; IssuedCertificateRevoked = $null; IssuedCertificateKept = $false
        Evidence = $null; EndEntityLocked = $null; LockError = $null
    }
    [void]$notRecovered.Add($r)
    Write-Host ("  skipped {0} ({1}): {2}" -f $r.EjbcaUsername, $e.SearchToken, $r.Error)
}

# --- the name each key goes under on EJBCA ---------------------------------------------------
# The plan's name is used unless EJBCA has it for another end entity: then the first free alternative is taken
# (the name with -2, -3, ... appended) and journalled. A name under which this certificate was imported earlier
# (a re-run) is kept. One SOAP call per key, two for a name EJBCA has.
# Returns $false when no username could be settled for the key: it is then recorded as failed (Add-SkippedKey).
$script:renamed = 0
$script:namesResolved = 0
function Set-EntryUsername($e, [string]$Serial, [string]$Issuer) {
    try {
        if (-not $Serial -or -not $Issuer) { throw "The certificate of '$($e.EjbcaUsername)' has no serial number or issuer: its EJBCA username cannot be checked." }
        $name = Invoke-UntilItAnswers {
            Resolve-EjbcaMigrationUsername -Username ([string]$e.EjbcaUsername) -SerialNumber $Serial -IssuerDn $Issuer `
                -BaseUri $EjbcaBaseUri -ClientCertificate $warmCert -AllowUntrustedCertificate:$AllowUntrustedCertificate
        } 'EJBCA (the name lookup)'
        $script:namesResolved++
        if ($name.Renamed) {
            $script:renamed++
            $taken = if ($name.TakenBy) { " ($($name.TakenBy.SubjectDn))" } else { '' }
            Add-PkiMigrationJournalEntry -Path $JournalPath -Entry @{
                RecordType = 'Renamed'; EjbcaUsername = $name.Used; RequestedUsername = $name.Requested; SerialNumber = $Serial
                Reason = "EJBCA has '$($name.Requested)' for another end entity" + $taken
            }
            Write-Host ("  {0}: EJBCA has the name '{1}' for another end entity{2} - this key goes under '{3}'" -f $e.SearchToken, $name.Requested, $taken, $name.Used)
        }
        $e | Add-Member -NotePropertyName EjbcaUsername -NotePropertyValue $name.Used -Force
        $e | Add-Member -NotePropertyName UsernameState -NotePropertyValue $name.State -Force
        return $true
    } catch {
        if (Test-NotAnswered $_.Exception) { throw }
        Add-SkippedKey $e 'name' $_
        return $false
    }
}
# (No key named "Keys" here: on a hashtable, $h.Keys would then be that entry, not the collection of keys.)
# The journal starts with this run's settings as its header. A journal that exists already has its header - a
# resumed run, or the wizard's, whose header the wizard wrote before the run - so the settings go in as a record.
$script:runJournalReady = $false
function Initialize-RunJournal {
    if ($script:runJournalReady) { return }
    if (Test-Path -LiteralPath $JournalPath) { Add-PkiMigrationJournalEntry -Path $JournalPath -Entry (@{ RecordType = 'Run' } + $journalMeta) }
    else { New-PkiMigrationJournal -Path $JournalPath -Metadata $journalMeta | Out-Null }
    $script:runJournalReady = $true
}
$journalMeta = @{ Run = 'bulk'; Workers = $WorkerCount; ImportMethod = $ImportMethod; KeepIssuedCertificate = [bool]$KeepIssuedCertificate; EntryCount = $entries.Count
    KeystoreIterations = $(if ($forRestImport) { 'OpenSSL: 2048 / 2048' } else { 'EJBCA: 51200 / 102400' }) }

# --- optional AD CS recovery (one-command end-to-end; bytes-only when in-memory) -------------
$script:autoRecoveryDir = $false          # true when this run created the directory (and may remove it)
function Remove-AutoRecoveryDir {
    if ($script:autoRecoveryDir -and $AdcsRecoveryDirectory) {
        Remove-Item -LiteralPath $AdcsRecoveryDirectory -Recurse -Force -ErrorAction SilentlyContinue
    }
}
# A run that dies anywhere after the recovery - the deployment is not found, the staging or the target-CA
# check fails - must not leave the recovered keystores in the temp directory. The try/finally blocks
# further down cover their own sections; this covers everything else, and for the whole script: so it
# does not call the function (a parameter check can throw before functions are defined). (`exit` does
# not run a trap: the exit paths call Remove-AutoRecoveryDir themselves.)
trap {
    # The cleanup here must never hide the error that brought us here (it did once, in the lab on 2026-11-28:
    # a function it called was not defined yet, and its "not recognized" replaced the real error). A cleanup
    # that fails is said, though: a recovery folder that stays behind holds keystores.
    try {
        if ($script:autoRecoveryDir -and $AdcsRecoveryDirectory) { Remove-Item -LiteralPath $AdcsRecoveryDirectory -Recurse -Force -ErrorAction Stop }
    } catch { Write-Warning ("The recovery folder with the keystores of this run could not be removed - remove it by hand, it holds private keys: {0} ({1})" -f $AdcsRecoveryDirectory, $_.Exception.Message) }
    try { $null = Release-SourceKeystores } catch { }
    break
}
if ($AdcsCaConfig) {
    if (-not $inMemory) {
        if (-not $AdcsRecoveryDirectory) {
            $AdcsRecoveryDirectory = Join-Path ([System.IO.Path]::GetTempPath()) ('pkimig-adcs-' + [guid]::NewGuid().ToString('N'))
            $script:autoRecoveryDir = $true
        }
        New-Item -ItemType Directory -Force -Path $AdcsRecoveryDirectory | Out-Null
    }
    # Create the journal BEFORE the (slow) recovery loop so a GUI can follow the run from the start.
    Initialize-RunJournal
    $recoveryClock = [Diagnostics.Stopwatch]::StartNew()
    Write-Host "Recovering $($entries.Count) key(s) from AD CS CA '$AdcsCaConfig' (KRA store: $KraStoreLocation)..."
    $kra = @(Get-AdcsKeyRecoveryAgentCertificate -StoreLocation $KraStoreLocation)
    Write-Host ("  KRA certificates available: {0} (expired included); with private key: {1}" -f `
        $kra.Count, (@($kra | Where-Object HasPrivateKey).Count))
    $recoveredSoFar = 0
    $stagedNames = @{}                     # file names given to staged keystores in this run
    try {
        foreach ($e in $entries) {
            if ($e.SourcePfxPath -and (Test-Path -LiteralPath $e.SourcePfxPath)) { continue }
            if ($e.SourcePfxBytes) { continue }
            $r = $null              # the previous key's recovery result (a keystore staged for the command line keeps its bytes until the next key)
            # The keystore built here goes to EJBCA, and it is a transport container: it always gets its own
            # random one-time password, whatever the operator gave. The operator's password is for the
            # keystores that are delivered (and for opening keystore files), never for this one.
            $srcPassword = New-PkiMigrationRunPassword
            # What was being done for the key when it failed (Add-SkippedKey records it with the reason).
            $step = 'recover-adcs'
            try {
                if ($inMemory) {
                    $blob = Invoke-UntilItAnswers { Get-AdcsArchivedKey -CaConfig $AdcsCaConfig -SearchToken $e.SearchToken -PassThru } 'AD CS (the archived key)'
                    $r = Restore-AdcsArchivedKey -RecoveryBlobText $blob.RawOutput -PfxPassword $srcPassword -StoreLocation $KraStoreLocation -KraCertificates $kra -ForRestImport:$forRestImport
                    $e | Add-Member -NotePropertyName SourcePfxBytes -NotePropertyValue $r.PfxBytes -Force
                    [void]$keystoreEntries.Add($e)
                } else {
                    $blob = Invoke-UntilItAnswers { Get-AdcsArchivedKey -CaConfig $AdcsCaConfig -SearchToken $e.SearchToken -OutputDirectory $AdcsRecoveryDirectory } 'AD CS (the archived key)'
                    $r = Restore-AdcsArchivedKey -RecoveryBlobPath $blob.Path -PfxPassword $srcPassword -StoreLocation $KraStoreLocation -KraCertificates $kra -ForRestImport:$forRestImport
                }
                $e | Add-Member -NotePropertyName SourcePfxPassword -NotePropertyValue $srcPassword -Force
                if (-not $r.KeySha256) { throw "The recovery gave no fingerprint of the key for '$($e.SearchToken)'." }
                # What the verification needs once the keystore is gone (the REST import lets it go): the
                # certificate (public) and the fingerprint of the key.
                $e | Add-Member -NotePropertyName SourceKeySha256 -NotePropertyValue ([string]$r.KeySha256) -Force
                $e | Add-Member -NotePropertyName SourceCertificateDer -NotePropertyValue ([byte[]]$r.Certificate.RawData) -Force
                # canonical (big-endian hex) serial number, native (matches certutil -dump)
                $serial = $r.Certificate.SerialNumber
                if (-not $serial) { throw "Could not read the serial number of the recovered certificate for '$($e.SearchToken)'." }
                if (-not $inMemory) {
                    # (a staged keystore file is named after the serial number of the certificate it holds - known only
                    # now - and never like another keystore of this run: the staging copies go by their file names)
                    $base = & $serialKey $serial
                    $leaf = $base + '.pfx'
                    for ($n = 2; $stagedNames.ContainsKey($leaf); $n++) { $leaf = $base + "-$n.pfx" }
                    $stagedNames[$leaf] = $true
                    $pfx = Join-Path $AdcsRecoveryDirectory $leaf
                    [System.IO.File]::WriteAllBytes($pfx, $r.PfxBytes)
                    [Array]::Clear($r.PfxBytes, 0, $r.PfxBytes.Length)       # the file is written: the copy in memory is not needed
                    $e | Add-Member -NotePropertyName SourcePfxPath -NotePropertyValue $pfx -Force
                }
                # Canonical form for the wire: EJBCA stores CA DNs without spaces after the separators and
                # matches the REST {issuer_dn} literally ("CN=X, DC=y" -> 400 "CA does not exist").
                $issuer = if ($IssuerDn) { $IssuerDn } else { $r.Certificate.Issuer }
                $issuer = ($issuer -replace ',\s+', ',').Trim()
                $e | Add-Member -NotePropertyName SerialNumber -NotePropertyValue $serial -Force
                $e | Add-Member -NotePropertyName IssuerDn     -NotePropertyValue $issuer -Force
                # The CA of this end entity follows from the issuer DN. This is where a wrong issuer DN stops
                # the run when it was read from the key's certificate: at the first key, before anything was
                # imported (the plan's -IssuerDn was checked above, for every entry).
                $step = 'target-ca'
                $caName = Invoke-UntilItAnswers { Resolve-IssuerCa $issuer } 'EJBCA (the CA of the issuer DN)'
                if ($EjbcaCaName -and $caName -and $EjbcaCaName -ne $caName) {
                    Write-Warning "-EjbcaCaName '$EjbcaCaName' is not the EJBCA CA that has the issuer DN; using '$caName'."
                }
                $e | Add-Member -NotePropertyName CaName -NotePropertyValue $(if ($caName) { $caName } else { [string]$EjbcaCaName }) -Force
                # and the name it goes under (checked on EJBCA; records the key as failed itself when none can be settled)
                $step = 'name'
                if (-not (Set-EntryUsername $e $serial $issuer)) { continue }
            } catch {
                # Not a bad key, so the run ends here as before: AD CS or EJBCA not answering (every following key
                # would fail the same way), or an issuer DN that belongs to no EJBCA CA (the same for every key of
                # that issuer, and nothing can be imported for any of them until the CA exists).
                if ($step -eq 'target-ca' -or (Test-NotAnswered $_.Exception)) { throw }
                Add-SkippedKey $e $step $_
                continue
            }
            # (outside the try on purpose: a journal that cannot be written to ends the run, it does not fail a key)
            $recoveredSoFar++
            Add-PkiMigrationJournalEntry -Path $JournalPath -Entry @{
                RecordType = 'Result'; Status = 'Recovered'; EjbcaUsername = $e.EjbcaUsername; SerialNumber = $serial; IssuerDn = $issuer
            }
            if ($entries.Count -le 20 -or ($recoveredSoFar % 50) -eq 0 -or $recoveredSoFar -eq $entries.Count) {
                Write-Host ("  recovered {0} / {1} key(s) from AD CS ({2:N1} s/key)" -f $recoveredSoFar, $entries.Count, ($recoveryClock.Elapsed.TotalSeconds / $recoveredSoFar))
            }
        }
    } catch {
        Remove-AutoRecoveryDir
        throw
    }
    $r = $null
    $adcsSeconds = $recoveryClock.Elapsed.TotalSeconds
    Write-Host ("AD CS: {0} key(s) recovered in {1:N0} s ({2:N2} s/key)." -f $recoveredSoFar, $adcsSeconds, $(if ($recoveredSoFar) { $adcsSeconds / $recoveredSoFar } else { 0 }))
    # Entries whose keystore the plan named: their serial number and issuer are in the plan; the name is checked here.
    # (A key that was skipped above is left alone: it has no serial number or issuer to check a name with.)
    foreach ($e in @($entries | Where-Object { -not $_.PSObject.Properties['UsernameState'] -and -not $_.PSObject.Properties['NotRecovered'] })) {
        $null = Set-EntryUsername $e ([string]$e.SerialNumber) (([string]$e.IssuerDn -replace ',\s+', ',').Trim())
    }
} else {
    # A plan of keystores: nothing is recovered, every entry has its certificate in the plan.
    Initialize-RunJournal
    Write-Host "Checking the EJBCA usernames of $($entries.Count) key(s)..."
    foreach ($e in $entries) { $null = Set-EntryUsername $e ([string]$e.SerialNumber) (([string]$e.IssuerDn -replace ',\s+', ',').Trim()) }
}
# The keys that could not be prepared take no part in the rest of the run (nothing is imported for them); they
# count as failed in the summary at the end, like the keys the workers fail on.
$entries = @($entries | Where-Object { -not $_.PSObject.Properties['NotRecovered'] })
if ($notRecovered.Count -gt 0) {
    Write-Host ("{0} key(s) could not be prepared for the import and were skipped - nothing was imported for them; {1} key(s) go on. Each is in the journal with its reason (Status Failed) and listed at the end{2}" -f `
        $notRecovered.Count, $entries.Count, $(if ($notRecovered.Count -gt 20) { ' (the first 20)' } else { '' }))
}
if ($script:renamed -gt 0) { Write-Host ("Usernames: {0} of {1} key(s) go under another name than the plan asked for, because EJBCA had that name already (journal: Renamed records)." -f $script:renamed, $script:namesResolved) }

# --- staging (one transfer for all keys) -------------------------------------
$transport = @{}
if ($SshHost) { $transport.SshHost = $SshHost }
if ($SshUser) { $transport.SshUser = $SshUser }
if ($SshKeyFile) { $transport.SshKeyFile = $SshKeyFile }
if ($DockerContainer) { $transport.DockerContainer = $DockerContainer }
if ($ContainerRuntime) { $transport.ContainerRuntime = $ContainerRuntime }
if ($EjbcaCliPath) { $transport.EjbcaCliPath = $EjbcaCliPath }
if ($Sudo) { $transport.Sudo = $true }

$skipCliCaCheck = $false               # a REST import needs no command line: when the deployment is not found, nothing is read over it
# --- auto-detect container vs plain-Linux EJBCA ---------------------------------------------
$container = $DockerContainer
$runtime = if ($ContainerRuntime) { $ContainerRuntime } else { 'docker' }
if ($SshHost -and -not $DockerContainer -and -not $EjbcaCliPath -and -not $NoAutoDetectDeployment) {
    Write-Host 'Detecting EJBCA deployment...'
    $dep = Get-EjbcaDeployment -SshHost $SshHost -SshUser $SshUser -SshKeyFile $SshKeyFile -QueryVersion
    Write-Host ("  mode={0} container={1} runtime={2} cli={3} sudo={4} version={5}" -f `
        $dep.Mode, $dep.DockerContainer, $dep.ContainerRuntime, $dep.EjbcaCliPath, $dep.Sudo, $dep.Version)
    if ($dep.Mode -eq 'Unknown') {
        if ($useRest) {
            # The command line is not needed for a REST import: its failure to say where EJBCA runs is no reason to stop.
            Write-Warning "Could not determine the EJBCA deployment on ${SshHost}: $($dep.Reason). The keys are imported over REST, so the run goes on without the command line; the target CA is not checked over it."
            $skipCliCaCheck = $true
        } else { throw "Could not determine the EJBCA deployment on ${SshHost}: $($dep.Reason). Pass -DockerContainer or -EjbcaCliPath explicitly." }
    }
    if ($dep.DockerContainer) { $transport.DockerContainer = $dep.DockerContainer; $container = $dep.DockerContainer }
    if ($dep.ContainerRuntime) { $transport.ContainerRuntime = $dep.ContainerRuntime; $runtime = $dep.ContainerRuntime }
    if ($dep.EjbcaCliPath) { $transport.EjbcaCliPath = $dep.EjbcaCliPath }
    if ($dep.Sudo) { $transport.Sudo = $true }
}

# (Import-method selection, WS pre-flight, target-CA resolution and AD CS recovery are handled above.)

if (-not $StagingPath) { $StagingPath = '/tmp/pkimig-' + (Get-Date -Format 'yyyyMMddHHmmss') }
$leaf = Split-Path -Leaf $StagingPath
$cliDir = "/tmp/$leaf"

if ($useRest) {
    # REST sends the PKCS#12 bytes in the request body from this host; no staging/SSH needed.
    foreach ($e in $entries) { $e | Add-Member -NotePropertyName CliPath -NotePropertyValue $e.SourcePfxPath -Force }
} elseif ($entries.Count -gt 0 -and -not $SkipStaging) {      # (nothing is staged when no key could be prepared)
    if (-not $SshHost) { throw 'Staging requires -SshHost (or pass -SkipStaging with SourcePfxPath already on the CLI host).' }
    $stageDir = Join-Path ([System.IO.Path]::GetTempPath()) ('pkimig-stage-' + [guid]::NewGuid().ToString('N'))
    try {
        New-Item -ItemType Directory -Force -Path $stageDir | Out-Null
        $names = @()
        foreach ($e in $entries) {
            $src = (Resolve-Path -LiteralPath $e.SourcePfxPath).Path
            $n = Split-Path -Leaf $src
            Copy-Item -LiteralPath $src -Destination (Join-Path $stageDir $n) -Force
            $e | Add-Member -NotePropertyName CliPath -NotePropertyValue ("$cliDir/$n") -Force
            $names += $n
        }
        $tar = Join-Path $stageDir 'payload.tar'
        & tar.exe -cf $tar -C $stageDir @names
        $scpArgs = @('-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no')
        if ($SshKeyFile) { $scpArgs += @('-i', $SshKeyFile) }
        $scpArgs += @($tar, "$SshUser@${SshHost}:/tmp/$leaf.tar")
        & scp @scpArgs
        if ($LASTEXITCODE -ne 0) { throw 'scp of staged payload failed.' }
        $remote = "rm -rf $cliDir; mkdir -p $cliDir; tar -xf /tmp/$leaf.tar -C $cliDir; "
        if ($container) {
            $sudoPrefix = if ($transport.Sudo) { 'sudo ' } else { '' }
            $remote += "${sudoPrefix}$runtime exec $container rm -rf $cliDir; ${sudoPrefix}$runtime cp $cliDir ${container}:/tmp/; "
        }
        $remote += "echo STAGED"
        $sshArgs = @('-n', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no')
        if ($SshKeyFile) { $sshArgs += @('-i', $SshKeyFile) }
        $sshArgs += @("$SshUser@$SshHost", $remote)
        $stageOut = & ssh @sshArgs
        if ($stageOut -notmatch 'STAGED') { throw "Staging on the CLI host failed: $stageOut" }
    } finally {
        # The staged copies are key material: they must not survive a failed transfer either.
        Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    Write-Host "Staged $($entries.Count) PKCS#12 files to $cliDir."
} else {
    foreach ($e in $entries) { if (-not $e.CliPath) { $e | Add-Member -NotePropertyName CliPath -NotePropertyValue $e.SourcePfxPath -Force } }
}

# --- validate the EJBCA target CA with the CLI (active / type), when a CLI transport is set ----
# The issuer DN itself was already validated over SOAP above. The CLI adds the CA status and type,
# which the SOAP discovery does not expose.
if (($SshHost -or $DockerContainer -or $EjbcaCliPath) -and -not $skipCliCaCheck) {
    $issuers = @($entries | ForEach-Object { $_.IssuerDn } | Where-Object { $_ } | Select-Object -Unique)
    foreach ($iss in $issuers) {
        try {
            $tca = Resolve-EjbcaTargetCa -IssuerDn $iss -Transport $transport -TimeoutSeconds 120
            Write-Host ("Target CA for issuer '{0}': {1}{2}" -f $iss, $tca.Verdict, $(if ($tca.TargetCaName) { " ($($tca.TargetCaName))" } else { '' }))
            if ($tca.Verdict -eq 'Missing') { throw "No EJBCA CA matches issuer DN '$iss'. $($tca.Reason)" }
            if ($tca.Verdict -in 'FoundInactive', 'FoundWrongType') { Write-Warning $tca.Reason }
        } catch {
            throw "Target CA validation failed for issuer '$iss': $($_.Exception.Message)"
        }
    }
}

# --- bulk REST key import (batched, one or more calls per issuer, no CLI) ----
Initialize-RunJournal
if ($useRest) {
    $batchSize = 200
    $duplicateUsers = @{}
    $importClock = [Diagnostics.Stopwatch]::StartNew()
    $batches = 0
    $released = 0                      # keystores built from archived keys in this run, let go after their import
    foreach ($grp in ($entries | Group-Object IssuerDn)) {
        $todo = @($grp.Group | Where-Object { -not $imported[$_.EjbcaUsername] })
        if ($todo.Count -eq 0) { Write-Host ("REST keyimport: issuer '{0}' - nothing to import (already imported)." -f $grp.Name); continue }
        for ($i = 0; $i -lt $todo.Count; $i += $batchSize) {
            $batch = @($todo[$i..([Math]::Min($i + $batchSize - 1, $todo.Count - 1))])
            $ks = @($batch | ForEach-Object {
                # a keystore built from an archived key: its own random one-time password; a keystore FILE: the operator's
                $pw = if ($_.SourcePfxPassword) { [string]$_.SourcePfxPassword } else { [string]$filePasswordPlain }
                if ($_.SourcePfxBytes) { @{ Username = $_.EjbcaUsername; PfxBytes = $_.SourcePfxBytes; PfxPassword = $pw } }
                else { @{ Username = $_.EjbcaUsername; PfxPath = $_.SourcePfxPath; PfxPassword = $pw } }
            })
            $batchClock = [Diagnostics.Stopwatch]::StartNew()
            $batches++
            Write-Host ("REST keyimport: {0} keystore(s) -> issuer '{1}'..." -f $ks.Count, $grp.Name)
            # (Tried again when EJBCA did not answer. Should the first try have imported the keystores after all,
            # the next one says "certificate already exists" for them - verified by serial below, as on a re-run.)
            $imp = Invoke-UntilItAnswers {
                Import-EjbcaKeyRecoveryDataRest -BaseUri $EjbcaBaseUri -ClientCertificate $warmCert -IssuerDn $grp.Name `
                    -CertificateProfile $CertProfile -EndEntityProfile $EeProfile -Keystores $ks `
                    -AllowUntrustedCertificate:$AllowUntrustedCertificate
            } 'EJBCA (the REST key import)'
            Write-Host ("  -> HTTP {0} in {1:N1} s {2}" -f $imp.StatusCode, $batchClock.Elapsed.TotalSeconds, (($imp.Content -replace '\s+', ' ').Trim()))
            # A failure is benign only when EJBCA says the certificate is already in the CA store AND a
            # serial lookup actually finds that certificate. Matching loose words like "duplicate" is not
            # enough, and neither is a lookup that fails: a verification that could not be performed
            # proves nothing, so it counts as a failure.
            $fatal = @()
            $benign = @()
            $fatalReasons = New-Object System.Collections.Generic.List[string]
            foreach ($f in @($imp.Failures)) {
                # The failure's own property values, never a formatted table: Out-String truncates a long
                # value at the host's width, and in a non-interactive host (scheduled task, CI) the real
                # EJBCA reason is cut off before the words that identify a duplicate.
                $text = if ($f -is [string]) { $f } else { (@($f.PSObject.Properties | ForEach-Object { [string]$_.Value }) -join ' ') }
                $uname = $f.username
                if (-not $uname) { $uname = $f.Username }
                $entry = if ($uname) { @($batch | Where-Object { $_.EjbcaUsername -eq $uname }) | Select-Object -First 1 } else { $null }
                if ($text -notmatch '(?i)certificate already exists in the database' -or -not $entry -or -not $entry.SerialNumber) {
                    $fatal += $f
                    [void]$fatalReasons.Add(("{0}: {1}" -f $(if ($uname) { $uname } else { '?' }), (($text -replace '\s+', ' ').Trim())))
                    continue
                }
                $present = $false
                try {
                    $present = [bool](Get-EjbcaCertificateBySerial -SerialNumber $entry.SerialNumber -IssuerDn $grp.Name `
                        -BaseUri $EjbcaBaseUri -ClientCertificate $warmCert -AllowUntrustedCertificate:$AllowUntrustedCertificate)
                    if (-not $present) {
                        [void]$fatalReasons.Add(("{0}: EJBCA reported the certificate as already present but the serial lookup found nothing" -f $uname))
                    }
                } catch {
                    Write-Host ("  -> could not verify the duplicate for {0}: {1} - treated as a failure" -f $uname, $_.Exception.Message)
                    [void]$fatalReasons.Add(("{0}: EJBCA reported the certificate as already present but the serial lookup failed: {1}" -f $uname, $_.Exception.Message))
                }
                if ($present) {
                    $benign += $f
                } else {
                    $fatal += $f
                    Write-Host ("  -> {0}: EJBCA reported the certificate as already present but the serial lookup found nothing" -f $uname)
                }
            }
            if ($fatal.Count -gt 0 -or $imp.StatusCode -notin 200, 207) {
                Remove-AutoRecoveryDir
                $why = if ($fatalReasons.Count -gt 0) { " | " + ($fatalReasons -join ' | ') } else { '' }
                throw "REST keyimport failed (HTTP $($imp.StatusCode)): $($imp.Content)$why"
            }
            $duplicates = $benign.Count
            if ($duplicates -gt 0) { Write-Host ("  -> {0} keystore(s) already present in EJBCA (serial-verified) - treated as imported." -f $duplicates) }
            # record which keys were already present, so a rerun's outcome is explainable
            foreach ($f in $benign) {
                $uname = $f.username
                if (-not $uname) { $uname = $f.Username }
                if (-not $uname) { continue }
                $duplicateUsers[$uname] = $true
                $entry = @($batch | Where-Object { $_.EjbcaUsername -eq $uname }) | Select-Object -First 1
                Add-PkiMigrationJournalEntry -Path $JournalPath -Entry @{
                    RecordType = 'Import'; EjbcaUsername = $uname; Success = $false; AlreadyPresent = $true
                    Reason = 'certificate already present in EJBCA (serial-verified; imported earlier - possibly under another end entity)'
                    KeystoreReleased = [bool]($entry -and $entry.PSObject.Properties['SourcePfxBytes'] -and $entry.SourcePfxBytes)
                }
            }
            foreach ($b in $batch) {
                if ($duplicateUsers.ContainsKey($b.EjbcaUsername)) { continue }
                $imported[$b.EjbcaUsername] = $true
                # KeystoreReleased: the key came from AD CS in this run, and its keystore is let go below
                Add-PkiMigrationJournalEntry -Path $JournalPath -Entry @{
                    RecordType = 'Import'; EjbcaUsername = $b.EjbcaUsername; Success = $true
                    KeystoreReleased = [bool]($b.PSObject.Properties['SourcePfxBytes'] -and $b.SourcePfxBytes)
                }
            }
            # The keystores of this batch are in EJBCA: let them go here, batch by batch. Nothing reads them
            # afterwards - the verification works with the certificate and the key's fingerprint on the entry.
            foreach ($b in $batch) { if (Release-KeystoreOf $b) { $released++ } }
            # What was sent, with the keystores and their passwords (of keystore files of a plan: the operator's,
            # as text): not needed from here on. (The request itself was text, which .NET cannot wipe.)
            $ks = $null; $pw = $null
        }
    }
    $importSeconds = $importClock.Elapsed.TotalSeconds
    Write-Host ("REST import: {0} call(s) for {1} key(s) in {2:N0} s." -f $batches, $entries.Count, $importSeconds)
    # The count is complete, as it is checked: built = let go after their import + let go without an import
    # (a key skipped after its keystore was built) + still held - which is 0 unless there is a defect.
    $unimported = Release-SourceKeystores
    $built = $keystoreEntries.Count
    $stillHeld = @($keystoreEntries | Where-Object { $_.PSObject.Properties['SourcePfxBytes'] -and $_.SourcePfxBytes }).Count
    if ($built -gt 0 -or $stillHeld -gt 0) {
        Write-Host ("Keystores built in this run for the import: {0}. Let go after their import: {1}; let go without an import: {2}; still held: {3} (journal: Import records with KeystoreReleased). Of each key only its certificate and its key's fingerprint are kept for the verification." -f $built, $released, $unimported, $stillHeld)
    }
    # (keystore files of a plan went with their password, as text; that text is not needed from here on)
    $filePasswordPlain = $null
}

if ($RecoveredPfxDirectory -and -not (Test-Path -LiteralPath $RecoveredPfxDirectory)) { New-Item -ItemType Directory -Force -Path $RecoveredPfxDirectory | Out-Null }
# (journal already ensured before the REST import)

# --- parallel workers --------------------------------------------------------
$journalMutex = 'Global\pkimig-' + [Math]::Abs(($JournalPath.ToString().ToLowerInvariant()).GetHashCode())
$worker = {
    param($Context)
    $ErrorActionPreference = 'Continue'
    # The module has to be there before anything else. A worker whose import failed used to run on without it
    # and to fail every key of its share with "not recognized" - and the cause was lost, because the error of
    # the import went to the worker's error stream, which nobody read (seen once in the lab, 2026-11-29: one
    # worker of three, 30 keys after their import). So the import's error is caught, a second try is made half
    # a second later, and what is still missing at the end is the error of every key of this worker.
    $workerError = $null
    $firstError = $null                  # the import failed once and was tried again: said in the journal
    foreach ($attempt in 1..2) {
        $workerError = $null
        try {
            Import-Module $Context.ModulePath -Force -ErrorAction Stop
            if (-not (Get-Command New-PkiMigrationRunPassword -ErrorAction SilentlyContinue)) { throw 'the module was loaded, but its functions are not there' }
            break
        } catch {
            $workerError = $_.Exception.Message
            if ($attempt -eq 1) { $firstError = $workerError; Start-Sleep -Milliseconds 500 }
        }
    }
    if ($workerError) { $workerError = "The module could not be loaded in this worker ($($Context.ModulePath)): $workerError" }
    elseif ($firstError -and $Context.JournalPath) {
        # whoever reads the journal later learns that the import can fail, and with what
        try { Add-PkiMigrationJournalEntry -Path $Context.JournalPath -Entry @{ RecordType = 'Worker'; Worker = $Context.WorkerNumber; Note = "The module was loaded on the second try: the first import failed with: $firstError" } } catch { }
    }
    # Keystores are read in the module's managed code (Get-PfxKeyMaterial): no CAPI or CNG key object
    # for a migrated key, so nothing is written to the operator's profile - no key container, no
    # key-container file. The keys travel as the module's key objects and are cleared per key below.
    # Client certificate for WS auth: from the user store (thumbprint) or a PFX file. This is an auth
    # certificate, so using the Windows store is permitted.
    $client = $null
    if (-not $workerError) {
        try { $client = Resolve-ClientCertificate -Path $Context.ClientCertPath -Password $Context.ClientCertPassword `
            -Thumbprint $Context.ClientCertThumbprint -RequirePrivateKey }
        catch { $workerError = "The administrator certificate could not be loaded in this worker: $($_.Exception.Message)" }
        if (-not $workerError -and -not $client) { $workerError = 'The administrator certificate could not be loaded in this worker: nothing came back' }
    }
    $transport = @{}
    foreach ($k in $Context.Transport.Keys) { $transport[$k] = $Context.Transport[$k] }
    $out = New-Object System.Collections.Generic.List[object]

    foreach ($e in $Context.Entries) {
        $r = [ordered]@{ EjbcaUsername = $e.EjbcaUsername; RequestedUsername = [string]$e.RequestedUsername; Status = 'Failed'; Imported = $false; Recovered = $false
                         KeyVerified = $false; OriginalCertificateReused = $false; Error = $null; Evidence = $null; Step = 'init'
                         EndEntityLocked = $null; LockError = $null
                         # the certificate EJBCA issued for the recovery (a by-product), whether it was revoked again,
                         # whether EJBCA issued none (the end entity profile reuses the original certificate), and
                         # whether it was left valid on request (-KeepIssuedCertificate)
                         NoCertificateIssued = $false
                         IssuedCertificateSerial = $null; IssuedCertificateRevoked = $null; IssuedCertificateKept = $false }
        $ref = $null
        $eePassword = $null
        $refKeySha = $null                                                 # the fingerprint of the source key
        $refKey = $null; $recKey = $null; $deliveredKey = $null      # the module's key objects of this entry (cleared below)
        $caName = if ($e.CaName) { [string]$e.CaName } else { [string]$Context.CaName }
        try {
            # This worker cannot work (no module, no administrator certificate): every key of its share fails with that
            if ($workerError) { $r.Step = 'worker'; throw $workerError }
            # What the recovered key is verified against: the source certificate (public) and the fingerprint
            # of the source key. A key recovered from AD CS carries both from the recovery phase - its keystore
            # was let go after the import, nothing of it is in memory. A keystore FILE is read here, in managed
            # code, and its key cleared as soon as its fingerprint is taken.
            if ($e.SourceKeySha256) {
                $ref = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$e.SourceCertificateDer)
                $refKeySha = [string]$e.SourceKeySha256
            } else {
                if ($e.SourcePfxPassword) { $src = Get-PfxKeyMaterial -Path ([string]$e.SourcePfxPath) -Password ([string]$e.SourcePfxPassword) }
                elseif ($Context.PfxPassword) { $src = Get-PfxKeyMaterial -Path ([string]$e.SourcePfxPath) -SecurePassword $Context.PfxPassword }
                else { throw "No password to open the source keystore '$($e.SourcePfxPath)'." }
                try {
                    $ref = $src.Certificate
                    $refKeySha = [string]$src.KeySha256
                } finally { $src.PrivateKey.Clear() }
            }

            if ($Context.SkipImport -or ($Context.ImportedUsernames -contains $e.EjbcaUsername)) {
                # Already imported (bulk REST, or a prior run per the journal).
                $r.Imported = $true
            } else {
                $r.Step = 'import'
                $srcPassword = if ($e.SourcePfxPassword) { [string]$e.SourcePfxPassword } else { [string]$Context.PfxPasswordPlain }
                $imp = Import-EjbcaKeyRecoveryData -Username $e.EjbcaUsername -PfxPathOnCliHost $e.CliPath `
                    -PfxPassword $srcPassword -CertProfile $Context.CertProfile -EeProfile $Context.EeProfile `
                    -Transport $transport -TimeoutSeconds 300
                if (-not $imp.Success) { throw "keyrecoveryimport failed: $($imp.Output)" }
                $r.Imported = $true
                # the keystore is in EJBCA: its password is not needed from here on
                if ($e.PSObject.Properties['SourcePfxPassword']) { $e.SourcePfxPassword = $null }
            }

            if (-not $Context.SkipRecovery) {
                $r.Step = 'setpassword'
                # A recovery needs the end entity re-armed with a password. Every end entity gets its own
                # random one-time password, never stored - so it cannot be used for anything afterwards. It is
                # never the operator's password: that one is not sent to EJBCA.
                $eePassword = New-PkiMigrationRunPassword
                $eeSubjectDn = [string]$ref.Subject
                $eeSubjectAltName = ''
                if ([string]::IsNullOrWhiteSpace($eeSubjectDn)) {
                    # Empty-subject (SAN-only) certificate: preserve the SAN EJBCA stored on import.
                    try {
                        $eeInfo = Get-EjbcaEndEntity -Username $e.EjbcaUsername -BaseUri $Context.BaseUri -ClientCertificate $client `
                            -AllowUntrustedCertificate:$Context.AllowUntrusted
                        if ($eeInfo) {
                            if ($eeInfo.SubjectAltName) { $eeSubjectAltName = [string]$eeInfo.SubjectAltName }
                            if ($eeInfo.SubjectDn) { $eeSubjectDn = [string]$eeInfo.SubjectDn }
                        }
                    } catch { }
                }
                $sp = Set-EjbcaEndEntityPassword -Username $e.EjbcaUsername -Password $eePassword -SubjectDn $eeSubjectDn `
                    -SubjectAltName $eeSubjectAltName `
                    -BaseUri $Context.BaseUri -ClientCertificate $client `
                    -CaName $caName -CertProfile $Context.CertProfile -EeProfile $Context.EeProfile `
                    -AllowUntrustedCertificate:$Context.AllowUntrusted -Transport $transport
                if (-not $sp.Success) { throw "set password failed: $($sp.Output)" }

                $r.Step = 'recover'
                $outPfx = if ($Context.RecoveredDir) { Join-Path $Context.RecoveredDir ($e.EjbcaUsername + '.pfx') } else { $null }
                # With a folder for delivered keystores, the keystore handed out is rebuilt with the operator's
                # password (-KeystorePassword, a SecureString: its text never becomes a string); otherwise no
                # keystore is rebuilt (-KeyOnly).
                $rec = Get-EjbcaRecoveredKey -Username $e.EjbcaUsername -Password $eePassword -KeystorePassword $Context.PfxPassword `
                    -BaseUri $Context.BaseUri -ClientCertificate $client -AllowUntrustedCertificate:$Context.AllowUntrusted `
                    -SingleCallEnroll -SerialNumber $e.SerialNumber -IssuerDn $e.IssuerDn `
                    -ReuseOriginalCertificate -ReferenceCertificate $ref -OutputPfxPath $outPfx -KeyOnly:(-not $outPfx) `
                    -KeepIssuedCertificate:([bool]$Context.KeepIssuedCertificate)
                $r.Recovered = $true
                if ($rec.PSObject.Properties['PrivateKey']) { $recKey = $rec.PrivateKey }
                $r.OriginalCertificateReused = [bool]$rec.OriginalCertificateReused
                $r.NoCertificateIssued = [bool]$rec.NoCertificateIssued
                # A key counts as recovered only when nothing of EJBCA's own stays usable after this run: the
                # certificate it issued is revoked, or (the end entity profile reuses the original) it issued none.
                # The exception is a run that asked to leave it valid (-KeepIssuedCertificate): then that is
                # what the record says (IssuedCertificateKept), so nobody has to guess which ones are still valid.
                if (-not $r.NoCertificateIssued) {
                    $r.IssuedCertificateSerial = [string]$rec.IssuedCertificateSerial
                    $r.IssuedCertificateRevoked = [bool]$rec.IssuedCertificateRevoked
                    $r.IssuedCertificateKept = [bool]$rec.IssuedCertificateKept
                }
                $r.Step = 'revoke'
                if (-not $r.NoCertificateIssued -and -not $r.IssuedCertificateRevoked -and -not $r.IssuedCertificateKept) { throw "the certificate EJBCA issued for the recovery ($($r.IssuedCertificateSerial)) was not revoked" }

                $r.Step = 'verify'
                # the key EJBCA handed back, by its fingerprint
                $recSha = [string]$rec.KeySha256
                $delivered = $rec.Certificate
                $deliveredSha = $recSha
                if ($outPfx) {
                    # the keystore as it lies on disk, read back with the module's own reader (the operator's
                    # password, as the SecureString it is)
                    $deliveredMaterial = Get-PfxKeyMaterial -Path ([string]$outPfx) -SecurePassword $Context.PfxPassword
                    try {
                        $delivered = $deliveredMaterial.Certificate
                        $deliveredSha = [string]$deliveredMaterial.KeySha256
                    } finally { $deliveredMaterial.PrivateKey.Clear() }
                }
                # The recovered key must be the source key and the certificate handed out the source certificate.
                # The keys are compared by their fingerprints: SHA-256 over the key's numbers, the same for the
                # same key whoever encoded the keystore. Two keys with one fingerprint do not exist for SHA-256,
                # so this says as much as comparing the numbers one by one - and it needs no copy of the source
                # key in memory. The public keys of the two certificates are compared as well.
                $m = Test-KeyMaterialMatch -ReferenceCertificate $ref -CandidateCertificate $delivered
                $r.KeyVerified = [bool]($m.PublicKeyMatch -and ($recSha -ceq $refKeySha) -and ($deliveredSha -ceq $refKeySha))
                $r.CertificateMatch = [bool]$m.CertificateMatch
                if (-not $r.KeyVerified) {
                    $why = if (-not $m.PublicKeyMatch) { 'the certificate handed out has another public key' }
                           elseif ($recSha -cne $refKeySha) { 'the key EJBCA handed back is not the source key (another fingerprint)' }
                           else { 'the keystore written to disk holds another key than the source key' }
                    throw "recovered key does not match the source key: $why."
                }
            }
            $r.Status = 'Completed'
        } catch {
            $r.Error = "$($r.Step): $($_.Exception.Message)"
            # The certificate EJBCA issued before the step failed (a recovery whose revocation was
            # refused) is named by the recovery's error: the journal must say which one is still valid.
            $ex = $_.Exception
            while ($ex -and -not ($ex.Data -and $ex.Data.Contains('IssuedSerial'))) { $ex = $ex.InnerException }
            if ($ex) {
                $r.IssuedCertificateSerial = [string]$ex.Data['IssuedSerial']
                $r.IssuedCertificateRevoked = [bool]$ex.Data['IssuedRevoked']
                # In a run that leaves the certificates valid, one that is still valid after a failed key was
                # left valid on request, not by a refused revocation.
                if ($Context.KeepIssuedCertificate -and $r.IssuedCertificateSerial -and -not $r.IssuedCertificateRevoked) { $r.IssuedCertificateKept = $true }
            }
            if ($r.Step -in 'recover', 'revoke', 'verify') {
                # The end entity was just re-armed for a recovery. When the recovery does not complete,
                # EJBCA leaves it in the key-recovery state, ready for another attempt with the password
                # that was set: put it back to GENERATED, which is what a completed recovery leaves.
                try {
                    $lock = Lock-EjbcaEndEntity -Username $e.EjbcaUsername -Password $eePassword -SubjectDn ([string]$eeSubjectDn) `
                        -SubjectAltName ([string]$eeSubjectAltName) `
                        -BaseUri $Context.BaseUri -ClientCertificate $client -CaName $caName `
                        -CertProfile $Context.CertProfile -EeProfile $Context.EeProfile `
                        -AllowUntrustedCertificate:$Context.AllowUntrusted
                    $r.EndEntityLocked = [bool]$lock.Success
                    if (-not $lock.Success) { $r.LockError = [string]$lock.Output }
                } catch {
                    $r.EndEntityLocked = $false
                    $r.LockError = $_.Exception.Message
                }
            }
            # Benign on a rerun: the end entity's escrowed key was already recovered/delivered
            # earlier (the entry is consumed), so there is nothing left to deliver. Presence in EJBCA
            # does NOT prove the key was delivered to the owner we expected, so record the evidence
            # instead of a bare success (the reconciliation reports where the certificate actually is).
            if ($r.Step -eq 'recover' -and $r.Error -match 'No key recovery data exists') {
                $r.Status = 'AlreadyDelivered'
                $r.Evidence = if ($Context.DuplicateUsernames -contains $e.EjbcaUsername) {
                    'import reported the certificate as already present in EJBCA (imported earlier - possibly under another end entity); this end entity has no escrow data left'
                } else {
                    'this end entity has no escrow data left - the key was delivered earlier; verify it belongs to the expected owner'
                }
                $r.Error = $r.Evidence
            }
        }
        # the key objects of this entry are not needed any more: zeroed (their bytes and their numbers)
        foreach ($k in @($refKey, $recKey, $deliveredKey)) { if ($k) { try { $k.Clear() } catch { } } }
        $one = [pscustomobject]$r
        $out.Add($one)
        # Emit progress immediately so a GUI (or `Get-PkiMigrationJournal`) can follow a live run. The record
        # travels with the result when the worker could not write it (it has no module, or the journal stayed
        # locked): the main scope writes it when the worker has ended - no key's outcome is lost that way.
        if ($Context.JournalPath) {
            $entry = @{
                RecordType = 'Result'; EjbcaUsername = $r.EjbcaUsername; Status = $r.Status; SerialNumber = $e.SerialNumber; RequestedUsername = $r.RequestedUsername
                Imported = $r.Imported; Recovered = $r.Recovered; KeyVerified = $r.KeyVerified
                OriginalCertificateReused = $r.OriginalCertificateReused; Error = $r.Error
                # the fingerprint of the source key (it does not reveal the key): what KeyVerified was decided on
                KeySha256 = $refKeySha
                NoCertificateIssued = $r.NoCertificateIssued
                IssuedCertificateSerial = $r.IssuedCertificateSerial; IssuedCertificateRevoked = $r.IssuedCertificateRevoked
                IssuedCertificateKept = $r.IssuedCertificateKept
                Evidence = $r.Evidence; EndEntityLocked = $r.EndEntityLocked; LockError = $r.LockError
            }
            try {
                $mtx = New-Object System.Threading.Mutex($false, $Context.JournalMutex)
                $held = $false
                try {
                    # a mutex a dead worker left behind is owned after all: it is written, and released here
                    try { [void]$mtx.WaitOne(); $held = $true } catch [System.Threading.AbandonedMutexException] { $held = $true }
                    Add-PkiMigrationJournalEntry -Path $Context.JournalPath -Entry $entry
                } finally { if ($held) { $mtx.ReleaseMutex() }; $mtx.Dispose() }
            } catch { $one | Add-Member -NotePropertyName JournalEntry -NotePropertyValue $entry }
        }
    }
    , $out
}

$t0 = Get-Date
$results = New-Object System.Collections.Generic.List[object]
# (the keys that could not be prepared count as failed in the summary, like the keys the workers fail on)
foreach ($x in $notRecovered) { $results.Add($x) }
# round-robin better balances uneven per-key cost. (No key left - every one failed before the import - means
# no workers: the summary below reports them.)
if ($entries.Count -gt 0) {
    $buckets = @()
    for ($w = 0; $w -lt [Math]::Min($WorkerCount, $entries.Count); $w++) { $buckets += , (New-Object System.Collections.Generic.List[object]) }
    $idx = 0
    foreach ($e in $entries) { $buckets[$idx % $buckets.Count].Add($e); $idx++ }

    $pool = [runspacefactory]::CreateRunspacePool(1, [Math]::Min($WorkerCount, $entries.Count))
    $pool.Open()
    $handles = @()

    # (The WS pre-flight / TLS warm-up was moved above the import so nothing is imported if WS is down.)

    $workerNumber = 0
    foreach ($b in $buckets) {
        if ($b.Count -eq 0) { continue }
        $workerNumber++
        $ctx = [pscustomobject]@{
            WorkerNumber = $workerNumber
            ModulePath = $ModulePath; Transport = $transport; ClientCertPath = $ClientCertificatePath
            ClientCertPassword = $ClientCertificatePassword; ClientCertThumbprint = $ClientCertificateThumbprint
            BaseUri = $EjbcaBaseUri; CaName = $EjbcaCaName
            PfxPassword = $PfxPassword
            # the operator's password as text is needed by a worker only for an import over the command line
            PfxPasswordPlain = $(if ($useRest) { $null } else { $filePasswordPlain }); CertProfile = $CertProfile; EeProfile = $EeProfile
            AllowUntrusted = [bool]$AllowUntrustedCertificate; SkipRecovery = [bool]$SkipRecovery
            KeepIssuedCertificate = [bool]$KeepIssuedCertificate
            SkipImport = [bool]$useRest
            ImportedUsernames = @($imported.Keys)
            DuplicateUsernames = @($duplicateUsers.Keys)
            JournalPath = $JournalPath
            JournalMutex = $journalMutex
            RecoveredDir = $RecoveredPfxDirectory; Entries = $b.ToArray()
        }
        $ps = [powershell]::Create()
        $ps.RunspacePool = $pool
        [void]$ps.AddScript($worker).AddArgument($ctx)
        $handles += [pscustomobject]@{ PS = $ps; Handle = $ps.BeginInvoke(); Worker = $workerNumber; Keys = $b.Count }
    }
    # What the main scope writes into the journal when a worker could not (same mutex as the workers)
    function Write-RunJournal([hashtable]$Entry) {
        $mtx = New-Object System.Threading.Mutex($false, $journalMutex)
        $held = $false
        try {
            try { [void]$mtx.WaitOne(); $held = $true } catch [System.Threading.AbandonedMutexException] { $held = $true }
            Add-PkiMigrationJournalEntry -Path $JournalPath -Entry $Entry
        } finally { if ($held) { $mtx.ReleaseMutex() }; $mtx.Dispose() }
    }
    # A worker's error stream was never read: a worker that could not import the module went on without it,
    # and what the import had said was lost (lab, 2026-11-29). It is read here, when the worker has ended.
    # Said as a warning after the run, and in the journal; a record a worker could not write itself is
    # written here - no key's outcome is lost.
    $workerNotes = New-Object System.Collections.Generic.List[string]
    $notJournaled = 0
    $reported = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    try {
        foreach ($h in $handles) {
            $res = @()
            $ended = $null
            try { $res = @($h.PS.EndInvoke($h.Handle)) } catch { $ended = $_.Exception.Message }
            $streamErrors = @($h.PS.Streams.Error | ForEach-Object { [string]$_.Exception.Message } | Select-Object -Unique)
            $h.PS.Dispose()
            $good = 0
            foreach ($x in $res) {
                if (-not $x) { continue }
                foreach ($one in $x) {
                    if ($one.Status -in 'Completed', 'AlreadyDelivered') { $good++ }
                    if ($one.PSObject.Properties['JournalEntry'] -and $one.JournalEntry) {
                        try { Write-RunJournal $one.JournalEntry } catch { $notJournaled++ }
                        $one.JournalEntry = $null
                    }
                    [void]$reported.Add([string]$one.EjbcaUsername)
                    $results.Add($one)
                }
            }
            if ($ended) { $workerNotes.Add("Worker $($h.Worker) ended with an error before all its keys were done: $ended") }
            elseif ($res.Count -eq 0) { $workerNotes.Add("Worker $($h.Worker) returned nothing for its $($h.Keys) key(s)") }
            elseif ($good -eq 0 -and $streamErrors.Count -gt 0) {
                $workerNotes.Add("Every key of worker $($h.Worker) failed. What it reported outside its keys: " + ((@($streamErrors | Select-Object -First 3)) -join ' ; '))
            }
        }
    } finally {
        $pool.Close(); $pool.Dispose()
        Remove-AutoRecoveryDir
    }
    # A key no worker reported (its worker ended early) must not vanish from the summary and the journal
    $noResult = 'no result: the worker that had this key ended before it was tried. Run again with -Resume; -Sweep shows what it left on EJBCA.'
    foreach ($e in $entries) {
        if ($reported.Contains([string]$e.EjbcaUsername)) { continue }
        $entry = @{ RecordType = 'Result'; EjbcaUsername = [string]$e.EjbcaUsername; Status = 'Failed'; SerialNumber = $e.SerialNumber; RequestedUsername = [string]$e.RequestedUsername
                    Imported = [bool]$imported[[string]$e.EjbcaUsername]; Recovered = $false; KeyVerified = $false; OriginalCertificateReused = $false
                    Error = $noResult; KeySha256 = [string]$e.SourceKeySha256; NoCertificateIssued = $false; IssuedCertificateSerial = $null; IssuedCertificateRevoked = $null
                    IssuedCertificateKept = $false; Evidence = $null; EndEntityLocked = $null; LockError = $null }
        try { Write-RunJournal $entry } catch { $notJournaled++ }
        $results.Add([pscustomobject]@{
            EjbcaUsername = $entry.EjbcaUsername; RequestedUsername = $entry.RequestedUsername; Status = 'Failed'; Imported = $entry.Imported; Recovered = $false
            KeyVerified = $false; OriginalCertificateReused = $false; Error = $noResult; Evidence = $null; Step = 'worker'
            EndEntityLocked = $null; LockError = $null; NoCertificateIssued = $false
            IssuedCertificateSerial = $null; IssuedCertificateRevoked = $null; IssuedCertificateKept = $false })
    }
    foreach ($n in $workerNotes) {
        Write-Warning $n
        try { Write-RunJournal @{ RecordType = 'Worker'; Note = $n } } catch { }
    }
    if ($notJournaled -gt 0) {
        Write-Warning ("{0} result(s) could not be written to the journal, neither by the worker nor at the end of the run: they are in the summary that follows only." -f $notJournaled)
    }
}
$elapsed = ((Get-Date) - $t0).TotalSeconds

# --- summary -----------------------------------------------------------------
# (Per-key Result records are in the journal: the workers append them live, or the main scope wrote them
# for a worker that could not.)
$ok = @($results | Where-Object { $_.Status -eq 'Completed' }).Count
$already = @($results | Where-Object { $_.Status -eq 'AlreadyDelivered' }).Count
$failed = @($results | Where-Object { $_.Status -notin 'Completed', 'AlreadyDelivered' }).Count
$kv = @($results | Where-Object { $_.KeyVerified }).Count
$revoked = @($results | Where-Object { $_.IssuedCertificateRevoked }).Count
$noneIssued = @($results | Where-Object { $_.NoCertificateIssued }).Count
$kept = @($results | Where-Object { $_.IssuedCertificateKept })
$renamedKeys = @($results | Where-Object { $_.RequestedUsername -and $_.RequestedUsername -ne $_.EjbcaUsername })
# A list of thousands of certificates does not go into one warning: the first 20 are named, all of them go to a
# file next to the journal (one revoke command per line).
function Format-Revokes($items) { @($items | ForEach-Object { "Revoke-EjbcaIssuedCertificate -Username '$($_.EjbcaUsername)' -SerialNumber $($_.IssuedCertificateSerial)" }) }
function Save-LongList($items, [string]$tag) {
    if ($items.Count -le 20) { return $null }
    $file = [System.IO.Path]::GetFullPath($JournalPath) + '.' + $tag + '.txt'
    try { Format-Revokes $items | Set-Content -LiteralPath $file -Encoding UTF8 } catch { return $null }
    $file
}
function Format-InLine($items, [string]$file) {
    $text = ((@($items | Select-Object -First 20 | ForEach-Object { "$($_.EjbcaUsername) ($($_.IssuedCertificateSerial))" })) -join '; ')
    if ($file) { $text += " ... all $($items.Count) in $file" }
    $text
}
$summary = [pscustomobject]@{
    Total = $results.Count; Completed = $ok; AlreadyDelivered = $already; Failed = $failed
    KeyVerified = $kv; IssuedCertificatesRevoked = $revoked; NoCertificateIssued = $noneIssued; Workers = $WorkerCount; ElapsedSeconds = [Math]::Round($elapsed, 1)
    IssuedCertificatesKept = $kept.Count; UsernamesRenamed = $renamedKeys.Count
    # where the time went (a run of thousands of keys takes hours)
    AdcsRecoverySeconds = $(if ($AdcsCaConfig) { [Math]::Round($adcsSeconds, 1) } else { 0 })
    ImportSeconds = $(if ($useRest) { [Math]::Round($importSeconds, 1) } else { [Math]::Round($elapsed, 1) })
    TotalSeconds = [Math]::Round($runClock.Elapsed.TotalSeconds, 1)
    PerKeySeconds = if ($results.Count) { [Math]::Round($elapsed / $results.Count, 2) } else { 0 }
    Journal = (Resolve-Path -LiteralPath $JournalPath).Path
}
$summary | Format-List
if ($revoked -gt 0 -and $kept.Count -eq 0) { Write-Host ("Certificates EJBCA issued for the recoveries: {0}, all revoked again - nothing of EJBCA's own stays valid from this run." -f $revoked) }
elseif ($revoked -gt 0) { Write-Host ("Certificates EJBCA issued for the recoveries: {0} revoked again, {1} left valid (see below)." -f $revoked, $kept.Count) }
if ($noneIssued -gt 0) { Write-Host ("EJBCA issued no certificate for {0} key(s): their end entity profile reuses the original certificate, which came back with the key." -f $noneIssued) }
if ($renamedKeys.Count -gt 0) {
    Write-Host ("Usernames: {0} key(s) went under another name than the plan asked for, because EJBCA had that name for another end entity (journal: Renamed records): {1}" -f `
        $renamedKeys.Count, ((@($renamedKeys | Select-Object -First 20 | ForEach-Object { "$($_.RequestedUsername) -> $($_.EjbcaUsername)" })) -join ', '))
}
# Left valid ON PURPOSE (-KeepIssuedCertificate): these are not a failed revocation, but they are the one thing
# of this run that stays usable, so every one is named, with the way to end that.
if ($kept.Count -gt 0) {
    $keptFile = Save-LongList $kept 'left-valid'
    Write-Warning ("{0} certificate(s) EJBCA issued for recoveries of this run were LEFT VALID, as asked (-KeepIssuedCertificate). They stay valid until they are revoked - the journal names each one (IssuedCertificateKept): {1}" -f `
        $kept.Count, (Format-InLine $kept $keptFile))
    Write-Host 'Revoke them later, one line per certificate: Revoke-EjbcaIssuedCertificate -Username <end entity> -SerialNumber <serial number> -BaseUri <EJBCA URL> -ClientCertificate <administrator certificate>'
}
# A key that failed at its revocation left EJBCA's certificate valid: it is named in the journal and here.
$leftValid = @($results | Where-Object { $_.IssuedCertificateSerial -and -not $_.IssuedCertificateRevoked -and -not $_.IssuedCertificateKept })
if ($leftValid.Count -gt 0) {
    $leftFile = Save-LongList $leftValid 'still-valid'
    Write-Warning ("{0} certificate(s) EJBCA issued for a recovery of this run are STILL VALID (their revocation failed) - revoke them, e.g. with Revoke-EjbcaIssuedCertificate: {1}" -f `
        $leftValid.Count, (Format-InLine $leftValid $leftFile))
}
if ($already -gt 0) { Write-Host ("{0} key(s) were already delivered earlier (no recovery data left in EJBCA) - not a failure. Presence does not prove the key belongs to the expected owner: verify with the reconciliation (the journal records the evidence per key)." -f $already) }
if ($notRecovered.Count -gt 0) {
    Write-Host ("Skipped before the import: {0} key(s) that could not be prepared for it (Step recover-adcs, target-ca or name below) - nothing was imported for them and nothing on EJBCA was touched for them. The others were migrated; a run with -Resume tries the skipped ones again." -f $notRecovered.Count)
}
$unlocked = @($results | Where-Object { $null -ne $_.EndEntityLocked -and -not $_.EndEntityLocked })
if ($unlocked.Count -gt 0) {
    Write-Warning ("{0} end entit(ies) could not be put back to GENERATED after a failed recovery - they remain re-armed on EJBCA (LockError is in the journal)." -f $unlocked.Count)
}
$results | Where-Object { $_.Status -notin 'Completed', 'AlreadyDelivered' } | Format-Table EjbcaUsername, Step, Error -AutoSize
if ($failed -gt 0) { Remove-AutoRecoveryDir; exit 1 }
# The exit code is part of what the manual promises (0, 1, 3). A script that simply ends leaves $LASTEXITCODE
# at whatever ran before in the session - a run that ended well then looked like the failure before it.
exit 0
