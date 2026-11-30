<#
.SYNOPSIS
    The `ejbca.sh ca init` arguments that create a placeholder CA.
.DESCRIPTION
    One definition for the command text shown to an operator (Get-EjbcaPlaceholderCaCommand) and for
    the call that is really made (New-EjbcaPlaceholderCa), so the two can never drift apart.
    They are the parameters of the placeholder verified in the lab (docs/ca-private-key-options.md,
    option C): a software crypto token that activates without a password and whose keys are not
    exportable, a self-signed root, no certificate policies.
#>
function Get-EjbcaPlaceholderCaArguments {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)][string]$CaName,
        [Parameter(Mandatory)][string]$SubjectDn,
        [Parameter(Mandatory)][int]$KeySize,
        [Parameter(Mandatory)][int]$ValidityDays,
        [Parameter(Mandatory)][string]$SigningAlgorithm
    )

    if ($KeySize -lt 2048) { throw "KeySize must be 2048 or more (got $KeySize)." }
    if ($ValidityDays -lt 1) { throw "ValidityDays must be a positive number (got $ValidityDays)." }
    # EJBCA stores CA DNs without spaces after the separators and matches the issuer DN on that form.
    $dn = ($SubjectDn -replace ',\s+', ',').Trim()
    if (-not $dn) { throw 'SubjectDn is empty.' }

    @('ca', 'init', '--caname', $CaName, '--dn', $dn, '--tokenType', 'soft', '--tokenPass', 'null',
        '-v', "$ValidityDays", '--policy', 'null', '-s', $SigningAlgorithm, '--keyspec', "$KeySize", '--keytype', 'RSA')
}
