<#
.SYNOPSIS
    Finds what an interrupted migration run left on EJBCA, and repairs it when asked.
.DESCRIPTION
    A run that dies while keys are in flight (logoff, reboot, crash, a killed process, in either wizard) leaves, for
    the keys it was working on:
      * a certificate EJBCA issued for a recovery, still valid and named in no journal - the revocation never ran;
      * an end entity in state NEW (10) or in the key-recovery state, with a password instead of "generated".
    Neither a re-run nor the reconciliation looks for these. This does, for the entries it is given (the plan of the
    interrupted run, or a selection), and it changes nothing unless -Repair is given.

    Per entry, the end entity is found the way a run finds it (Resolve-EjbcaMigrationUsername: the requested name,
    or the renamed one a run of this entry used). A certificate on it counts as left over when EJBCA's CA signed it,
    it is still valid, and it holds the key of the entry's certificate - which is what every recovery issues.
    Certificates are left alone when
      * a serial number in -KeptSerials names them (a journal of the run says they were left valid on purpose), or
      * -KeepIssuedCertificates says that the interrupted run was one with the revocation unticked;
    they are listed as Kept then. When EJBCA's CA is the CA that signed the originals (a certificate cannot be told
    from an original by its signature) nothing is revoked: the candidates are listed as Unknown.

    With -Repair: every certificate left over is revoked (Revoke-EjbcaCertificate, which checks that EJBCA reports
    it revoked) and every end entity that is not "generated" is put back to GENERATED with a new random password
    (Lock-EjbcaEndEntity, with the end entity's own CA, profiles and DN). Nothing else is touched: the imported
    original never. What was done goes to the journal with -JournalPath (records of type Sweep).

    Read-only part: with -Parallel greater than 1 the lookups run on that many runspaces (they need the client
    certificate as -ClientCertificateThumbprint, or -ClientCertificatePath and -ClientCertificatePassword); the
    repairs are made from here, one by one.
.PARAMETER Entries
    Objects with EjbcaUsername (the requested name), SerialNumber and IssuerDn of the certificate of the entry.
.PARAMETER KeptSerials
    Serial numbers a journal names as left valid on purpose: never repaired.
.PARAMETER KeepIssuedCertificates
    The interrupted run left EJBCA's certificates valid on purpose: they are listed, not repaired.
.PARAMETER Repair
    Repair what was found. Without it the result is a report.
.PARAMETER JournalPath
    Journal file (JSON lines): what was repaired is written there.
.PARAMETER Parallel
    How many runspaces do the lookups (1: in this session).
.PARAMETER BaseUri / ClientCertificate / AllowUntrustedCertificate / TimeoutSeconds
    The EJBCA web service. With -Parallel greater than 1: -ClientCertificateThumbprint, or -ClientCertificatePath and
    -ClientCertificatePassword, instead of (or as well as) -ClientCertificate.
.OUTPUTS
    Entries, Present, NotImported, ReArmed (end entities not "generated"), LeftoverCertificates (valid, to revoke),
    KeptCertificates, UnknownCertificates, NotToldApart, Errors, Repaired, Revoked, Locked, Findings (the entries with
    something to repair or to look at: Username, Used, Renamed, Status, ValidIssued, Kept, Leftovers, Unknown, Revoked,
    Locked, Error), Results (every entry), Failed (what a repair could not do).
.EXAMPLE
    Invoke-PkiMigrationSweep -Entries $plan -BaseUri https://ejbca:8443 -ClientCertificate $c -AllowUntrustedCertificate
.EXAMPLE
    Invoke-PkiMigrationSweep -Entries $plan -Repair -Parallel 8 -BaseUri https://ejbca:8443 -ClientCertificateThumbprint $t
#>
function Invoke-PkiMigrationSweep {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Entries,
        [AllowEmptyCollection()][string[]]$KeptSerials = @(),
        [switch]$KeepIssuedCertificates,
        [switch]$Repair,
        [string]$JournalPath,
        [Parameter(Mandatory)][string]$BaseUri,
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [string]$ClientCertificateThumbprint,
        [string]$ClientCertificatePath,
        [string]$ClientCertificatePassword,
        [ValidateRange(1, 32)][int]$Parallel = 1,
        [switch]$AllowUntrustedCertificate,
        [int]$TimeoutSeconds = 60
    )

    $items = New-Object System.Collections.Generic.List[object]
    $skipped = New-Object System.Collections.Generic.List[object]
    foreach ($e in $Entries) {
        $u = ([string]$e.EjbcaUsername).Trim()
        $item = [pscustomobject]@{ EjbcaUsername = $u; SerialNumber = [string]$e.SerialNumber; IssuerDn = [string]$e.IssuerDn }
        if ($u -and (ConvertTo-PkiSerialKey ([string]$e.SerialNumber))) { $items.Add($item) } else { $skipped.Add($item) }
    }
    $sum = [ordered]@{
        Entries = $items.Count; Present = 0; NotImported = 0; ReArmed = 0; LeftoverCertificates = 0; KeptCertificates = 0
        UnknownCertificates = 0; NotToldApart = 0; Errors = $skipped.Count; Repaired = [bool]$Repair; Revoked = 0; Locked = 0
    }
    $findings = New-Object System.Collections.Generic.List[object]
    $failed = New-Object System.Collections.Generic.List[string]
    foreach ($s in $skipped) {
        $x = [pscustomobject]@{ Username = $s.EjbcaUsername; Used = $null; Renamed = $false; SerialNumber = $s.SerialNumber; IssuerDn = $s.IssuerDn; Present = $null; ReArmed = $false
                                ValidIssued = @(); Unknown = @(); NotToldApart = $false; Error = 'no serial number given: the end entity of this entry cannot be told from another one' }
        $findings.Add($x)
        if ($Repair) { $failed.Add("$($s.EjbcaUsername): $($x.Error)") }
    }

    # The lookup of one entry (runs in this session or in a runspace: text, and only exported functions).
    $lookup = @'
param($item, $soap)
function Key([string]$s) { ([string]$s -replace '[^0-9A-Fa-f]', '').TrimStart('0').ToUpperInvariant() }
$own = Resolve-EjbcaMigrationUsername -Username ([string]$item.EjbcaUsername) -SerialNumber ([string]$item.SerialNumber) -IssuerDn ([string]$item.IssuerDn) @soap
$base = [ordered]@{
    Username = [string]$item.EjbcaUsername; Used = [string]$own.Used; Renamed = [bool]$own.Renamed; SerialNumber = [string]$item.SerialNumber; IssuerDn = [string]$item.IssuerDn
    Present = $false; Status = $null; SubjectDn = $null; SubjectAltName = $null; CaName = $null; CertificateProfile = $null; EndEntityProfile = $null
    ReArmed = $false; ValidIssued = @(); Unknown = @(); NotToldApart = $false; Error = $null
}
if ($own.State -eq 'Free' -or $own.State -eq 'Renamed') { return [pscustomobject]$base }
$ee = Get-EjbcaEndEntity -Username $own.Used @soap
$rows = @(Get-EjbcaArchivedCertificate -Username $own.Used @soap)
$base.Present = $true
$base.Status = $ee.Status
$base.SubjectDn = [string]$ee.SubjectDn; $base.SubjectAltName = [string]$ee.SubjectAltName; $base.CaName = [string]$ee.CaName
$base.CertificateProfile = [string]$ee.CertificateProfile; $base.EndEntityProfile = [string]$ee.EndEntityProfile
$base.ReArmed = ([int]$ee.Status -ne 40)
$wanted = Key ([string]$item.SerialNumber)
$orig = @($rows | Where-Object { (Key ([string]$_.SerialNumber)) -eq $wanted }) | Select-Object -First 1
$told = ($rows.Count -eq 0) -or [bool]$rows[0].ToldApart
$base.NotToldApart = -not $told
foreach ($row in $rows) {
    $same = ($orig -and (Key ([string]$row.SerialNumber)) -eq (Key ([string]$orig.SerialNumber)))
    if ($same -or $row.Revoked -eq $true) { continue }
    if ($null -eq $row.Revoked) { $base.Unknown += ([string]$row.SerialNumber); continue }
    $sameKey = ($orig -and (Test-KeyMaterialMatch -ReferenceCertificate $orig.Certificate -CandidateCertificate $row.Certificate).PublicKeyMatch)
    if ($told) {
        if ($row.Source -eq 'EjbcaIssued' -and $sameKey) { $base.ValidIssued += ([string]$row.SerialNumber) }
    } elseif ($sameKey) {
        $base.Unknown += ([string]$row.SerialNumber)
    }
}
[pscustomobject]$base
'@
    $client = $ClientCertificate
    $certSource = $null
    if ($ClientCertificateThumbprint) { $certSource = @{ Thumbprint = $ClientCertificateThumbprint; RequirePrivateKey = $true } }
    elseif ($ClientCertificatePath) { $certSource = @{ Path = $ClientCertificatePath; Password = $ClientCertificatePassword; RequirePrivateKey = $true } }
    if (-not $client -and -not $certSource) { throw 'Give the EJBCA client certificate: -ClientCertificate, -ClientCertificateThumbprint, or -ClientCertificatePath with -ClientCertificatePassword.' }
    $connection = @{ BaseUri = $BaseUri; AllowUntrustedCertificate = [bool]$AllowUntrustedCertificate; TimeoutSeconds = $TimeoutSeconds }
    $soap = $null
    if ($client) { $soap = @{ BaseUri = $BaseUri; ClientCertificate = $client; AllowUntrustedCertificate = $AllowUntrustedCertificate; TimeoutSeconds = $TimeoutSeconds } }
    if ($Parallel -gt 1 -and -not $certSource) { $Parallel = 1 }
    $ran = Invoke-PkiEjbcaParallel -Items $items.ToArray() -WorkerScript $lookup -Connection $connection -Certificate $certSource -Soap $soap -Throttle $Parallel
    $results = New-Object System.Collections.Generic.List[object]
    foreach ($x in $ran.Results) { $results.Add($x) }
    foreach ($er in $ran.Errors) {
        $sum.Errors++
        $findings.Add([pscustomobject]@{ Username = $null; Used = $null; Renamed = $false; SerialNumber = $null; IssuerDn = $null; Present = $null; ReArmed = $false
                                         ValidIssued = @(); Unknown = @(); NotToldApart = $false; Error = $er })
        if ($Repair) { $failed.Add("the lookups on several runspaces: " + $er) }
    }
    if (-not $soap) {
        # the repairs are made from here: the certificate again, from what the runspaces were given
        $client = Resolve-ClientCertificate @certSource
        $soap = @{ BaseUri = $BaseUri; ClientCertificate = $client; AllowUntrustedCertificate = $AllowUntrustedCertificate; TimeoutSeconds = $TimeoutSeconds }
    }
    $keptSet = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($s in $KeptSerials) { $k = ConvertTo-PkiSerialKey $s; if ($k) { [void]$keptSet.Add($k) } }

    foreach ($x in $results) {
        if ($x.PSObject.Properties['Error'] -and $x.Error) { $sum.Errors++; $findings.Add($x); if ($Repair) { $failed.Add(("{0}: not checked - {1}" -f $(if ($x.Used) { $x.Used } else { $x.Username }), $x.Error)) }; continue }
        if (-not $x.Present) { $sum.NotImported++; continue }
        $sum.Present++
        $valid = @($x.ValidIssued)
        $kept = @($valid | Where-Object { $KeepIssuedCertificates -or $keptSet.Contains((ConvertTo-PkiSerialKey $_)) })
        $left = @($valid | Where-Object { $kept -notcontains $_ })
        $unknown = @($x.Unknown)
        $x | Add-Member -NotePropertyName Kept -NotePropertyValue $kept
        $x | Add-Member -NotePropertyName Leftovers -NotePropertyValue $left
        $x | Add-Member -NotePropertyName Revoked -NotePropertyValue @()
        $x | Add-Member -NotePropertyName Locked -NotePropertyValue $null
        if ($x.ReArmed) { $sum.ReArmed++ }
        $sum.KeptCertificates += $kept.Count
        $sum.LeftoverCertificates += $left.Count
        $sum.UnknownCertificates += $unknown.Count
        if ($x.NotToldApart) { $sum.NotToldApart++ }
        if ($left.Count -gt 0 -or $x.ReArmed -or $unknown.Count -gt 0) { $findings.Add($x) }
    }

    if ($Repair) {
        $revoked = New-Object System.Collections.Generic.List[string]
        foreach ($x in @($findings.ToArray())) {
            if (-not $x.Present) { continue }
            if ($x.ReArmed) {
                try {
                    $l = Lock-EjbcaEndEntity -Username $x.Used -Password (New-PkiMigrationRunPassword) -SubjectDn ([string]$x.SubjectDn) -SubjectAltName ([string]$x.SubjectAltName) -CaName $x.CaName `
                        -CertProfile $x.CertificateProfile -EeProfile $x.EndEntityProfile @soap
                    $x.Locked = [bool]$l.Success
                    if ($l.Success) {
                        $sum.Locked++
                        if ($JournalPath) { Add-PkiMigrationJournalEntry -Path $JournalPath -Entry @{ RecordType = 'Sweep'; Action = 'Locked'; Username = $x.Used; StatusBefore = $x.Status } }
                    } else { $failed.Add("$($x.Used): not put back to generated: $($l.Output)") }
                } catch { $failed.Add("$($x.Used): not put back to generated: $($_.Exception.Message)") }
            }
            $done = @()
            foreach ($s in @($x.Leftovers)) {
                try {
                    $null = Revoke-EjbcaCertificate -SerialNumber $s -IssuerDn $x.IssuerDn @soap
                    $done += $s
                    $revoked.Add($x.Used)
                    if ($JournalPath) { Add-PkiMigrationJournalEntry -Path $JournalPath -Entry @{ RecordType = 'Sweep'; Action = 'Revoked'; Username = $x.Used; IssuedCertificateSerial = $s } }
                } catch { $failed.Add("$s of '$($x.Used)': not revoked: $($_.Exception.Message)") }
            }
            $x.Revoked = $done
        }
        $sum.Revoked = $revoked.Count
        if ($JournalPath) {
            Add-PkiMigrationJournalEntry -Path $JournalPath -Entry @{ RecordType = 'SweepSummary'; Entries = $sum.Entries; Present = $sum.Present; ReArmed = $sum.ReArmed
                LeftoverCertificates = $sum.LeftoverCertificates; KeptCertificates = $sum.KeptCertificates; Revoked = $sum.Revoked; Locked = $sum.Locked; Failed = $failed.Count }
        }
    }
    $sum.Failed = $failed.Count
    $out = [ordered]@{}
    foreach ($k in $sum.Keys) { $out[$k] = $sum[$k] }
    $out.Findings = $findings.ToArray()
    $out.Results = $results.ToArray()
    $out.Failed = $failed.ToArray()
    [pscustomobject]$out
}
