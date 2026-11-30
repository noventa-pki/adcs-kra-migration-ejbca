<#
.SYNOPSIS
    Resolves the EJBCA target CA for a source issuer DN (and reports suitability).
.DESCRIPTION
    Key recovery / REST Key Import are addressed by the certificate's ISSUER DN, so the target CA is
    the EJBCA CA whose subject (or issuer) DN equals the source issuer DN. This function finds that CA
    (DN compared after normalisation) and reports a verdict:
      Found           - a CA with the matching DN exists (active X.509)
      FoundInactive   - matched, but the CA status is not active (offline)
      FoundWrongType  - matched, but the CA is not an X.509 CA
      Missing         - no EJBCA CA has that DN (create a placeholder CA before migrating)

    The same rule is reported for every CA of the list (Cas): whether that CA can take the
    certificates of this issuer DN - it has the DN, it is active and it is an X.509 CA - and, when it
    cannot, why. A list an operator picks a target CA from shows them all and lets only these be picked.

    Where the list comes from decides what is known. Without -Ca the list comes from the EJBCA command
    line, which gives the status and the type of every CA. With -Ca AND a -Transport, the list is taken
    as it is and, for the CAs that have this DN only, status and type are read over the command line
    (the web service, where such a list usually comes from, does not say whether a CA is active): what
    could not be read is not held against the CA, and StatusError says why.
.PARAMETER IssuerDn
    Source certificate issuer DN (the AD CS CA DN).
.PARAMETER Ca
    Optional array of CA objects (from Get-EjbcaCa). When omitted, Get-EjbcaCa is called.
.PARAMETER Transport
    Hashtable forwarded to Invoke-EjbcaCli (used when -Ca is not supplied; with -Ca only to read the
    status and the type of the CAs that have the issuer DN).
.PARAMETER TimeoutSeconds
    CLI timeout.
.OUTPUTS
    IssuerDn, NormalizedIssuerDn, Verdict, TargetCa, TargetCaName, Reason, Candidates, AllCas,
    Cas (per CA: Name, SubjectDn, IssuerDn, HasIssuerDn, Eligible, Reason), StatusError.
.EXAMPLE
    Resolve-EjbcaTargetCa -IssuerDn 'CN=PKIMIG-Root-CA,DC=pki-mig,DC=test' -Transport @{ SshHost='ejbca'; Sudo=$true }
.EXAMPLE
    # what a list of CAs to pick from needs: every CA, and which of them can be the target
    (Resolve-EjbcaTargetCa -IssuerDn 'CN=Root,DC=lab' -Ca $cas).Cas
#>
function Resolve-EjbcaTargetCa {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$IssuerDn,
        [object[]]$Ca,
        [hashtable]$Transport = @{},
        [int]$TimeoutSeconds = 120
    )

    $norm = ConvertTo-NormalizedDn -Dn $IssuerDn
    $statusError = $null
    if ($Ca) {
        $list = @($Ca)
        if ($Transport.Count -gt 0) {
            $read = Update-EjbcaCaStatus -List $list -Norm $norm -Transport $Transport -TimeoutSeconds $TimeoutSeconds
            $list = @($read.List)
            $statusError = $read.Error
        }
    } else {
        $list = @(Get-EjbcaCa -Transport $Transport -IncludeDetails -TimeoutSeconds $TimeoutSeconds)
    }

    $candidates = @($list | Where-Object { Test-EjbcaCaHasIssuerDn -Ca $_ -Norm $norm })

    $target = $null; $verdict = 'Missing'; $reason = $null
    if ($candidates.Count -eq 0) {
        $reason = "no EJBCA CA has subject/issuer DN '$IssuerDn'. Create the placeholder CA first (wizard step 3, or New-EjbcaPlaceholderCa)"
        if ($IssuerDn.Trim()) {
            # the exact line, with this DN: NAME is the operator's choice
            $reason += ", or on the EJBCA host: " + (Get-EjbcaPlaceholderCaCommand -CaName 'NAME' -SubjectDn $IssuerDn)
        }
    } else {
        $target = $candidates[0]
        $unsuitable = Get-EjbcaCaSuitability -Ca $target
        $verdict = if (-not $unsuitable) { 'Found' } elseif ($unsuitable.Code -eq 'Inactive') { 'FoundInactive' } else { 'FoundWrongType' }
        $reason = if ($unsuitable) { $unsuitable.Reason } else { "CA '$($target.Name)' matches the source issuer DN" }
    }

    $perCa = New-Object System.Collections.Generic.List[object]
    foreach ($c in $list) {
        $hasDn = Test-EjbcaCaHasIssuerDn -Ca $c -Norm $norm
        $unsuitable = if ($hasDn) { Get-EjbcaCaSuitability -Ca $c } else { $null }
        $perCa.Add([pscustomobject]@{
            Name       = [string]$c.Name
            SubjectDn  = [string]$c.SubjectDn
            IssuerDn   = [string]$c.IssuerDn
            HasIssuerDn = [bool]$hasDn
            Eligible   = [bool]($hasDn -and -not $unsuitable)
            Reason     = if (-not $hasDn) { 'another DN than the source issuer DN' } elseif ($unsuitable) { $unsuitable.Reason } else { $null }
        })
    }

    [pscustomobject]@{
        IssuerDn           = $IssuerDn
        NormalizedIssuerDn = $norm
        Verdict            = $verdict
        TargetCa           = $target
        TargetCaName       = if ($target) { $target.Name } else { $null }
        Reason             = $reason
        Candidates         = $candidates
        AllCas             = $list
        Cas                = $perCa.ToArray()
        StatusError        = $statusError
    }
}
