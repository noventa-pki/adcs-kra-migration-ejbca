<#
.SYNOPSIS
    What has to be entered in EJBCA to create a placeholder CA by hand: every property, with its value.
.DESCRIPTION
    The placeholder New-EjbcaPlaceholderCa creates with the EJBCA command line (Get-EjbcaPlaceholderCaCommand
    gives the command), as the properties an administrator enters in EJBCA's Admin Web. EJBCA 9 creates a
    CA from a crypto token that exists already and has a key pair, so the list has three parts: the token, its
    key pair, then the CA. Everything the list does not name is left as the form has it.

    The names of the pages and fields are those of EJBCA Community Edition 9.6.3's Admin Web. What that
    Admin Web insists on (seen there on 2026-11-25):
      * the New Crypto Token form refuses an empty Authentication Code. With Auto-activation ticked the
        token is active right after it is saved, and the code is not asked for again.
      * the token's page offers "Generate new key pair" only in its Edit view (the row's Edit button), not
        in View.
      * the Create CA form lists a crypto token only once it has a key pair, and then offers one key
        binding per use (defaultKey, certSignKey, crlSignKey, keyEncryptKey, testKey). With one key pair
        they all point at it by default: leave them as offered.
    Such a CA - one key pair, every binding as offered - went through the whole migration (import, mark,
    recover, verify, EJBCA's by-product revoked) in the lab that day (PlaceholderCa.Integration.Tests.ps1).

    Two values are not the operator's choice: the subject DN must be the source CA's DN exactly (the
    import and the recovery are addressed by the issuer DN), and the key must be RSA (key recovery encrypts
    the archived keys with it).

    Key recovery itself is a property of the EJBCA installation, not of the CA: it has to be enabled in the
    system configuration, whichever way the CA is created.
.PARAMETER CaName
    Name of the CA in EJBCA (letters, digits, '.', '_' and '-'). Also used for the crypto token.
.PARAMETER SubjectDn
    Subject DN of the CA: the source CA's DN, i.e. the issuer DN of the certificates to migrate.
.PARAMETER KeySize
    RSA key size of the CA (2048, 3072 or 4096).
.PARAMETER ValidityDays
    Validity of the CA in days. Every recovery issues a certificate, so it must outlive every future
    recovery.
.PARAMETER SigningAlgorithm
    Signature algorithm of the CA (SHA256WithRSA, SHA384WithRSA or SHA512WithRSA).
.PARAMETER AsText
    Return the list as lines, aligned, ready to show or to copy - instead of one object per property.
.OUTPUTS
    Without -AsText one object per property: Where (the Admin Web page), Field (the form's field), Value
    (what to enter), Note (what it must agree with). With -AsText: the same as strings.
.EXAMPLE
    Get-EjbcaPlaceholderCaProperties -CaName Issuing-CA-1 -SubjectDn 'CN=Issuing-CA-1,DC=pki-mig,DC=test' -KeySize 3072
.EXAMPLE
    Get-EjbcaPlaceholderCaProperties -CaName Issuing-CA-1 -SubjectDn 'CN=Issuing-CA-1,DC=pki-mig,DC=test' -AsText
#>
function Get-EjbcaPlaceholderCaProperties {
    [CmdletBinding()]
    [OutputType([pscustomobject[]], [string[]])]
    param(
        [Parameter(Mandatory)]
        [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$')]
        [string]$CaName,
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$SubjectDn,
        [ValidateSet(2048, 3072, 4096)]
        [int]$KeySize = 2048,
        [ValidateRange(1, 36500)]
        [int]$ValidityDays = 3650,
        [ValidateSet('SHA256WithRSA', 'SHA384WithRSA', 'SHA512WithRSA')]
        [string]$SigningAlgorithm = 'SHA256WithRSA',
        [switch]$AsText
    )

    # The same checks and the same DN spelling as the command: the CA made by hand is the CA the command makes.
    $core = @{ CaName = $CaName; SubjectDn = $SubjectDn; KeySize = $KeySize; ValidityDays = $ValidityDays; SigningAlgorithm = $SigningAlgorithm }
    $null = Get-EjbcaPlaceholderCaArguments @core
    $dn = ($SubjectDn -replace ',\s+', ',').Trim()

    $system = 'System Configuration (once per EJBCA)'
    $token = 'Crypto Tokens > Add'
    $key = 'Crypto Tokens > the token''s row > Edit'
    $ca = 'Certificate Authorities > Add (Create CA)'
    # The notes are short on purpose: the wizard shows the first three blocks in a box 64 characters wide.
    $rows = @(
        @{ Where = $system; Field = 'Enable Key Recovery'; Value = 'ticked'; Note = 'once per EJBCA' }
        @{ Where = $token; Field = 'Name'; Value = $CaName; Note = 'any free name' }
        @{ Where = $token; Field = 'Type'; Value = 'SOFT'; Note = 'software token' }
        @{ Where = $token; Field = 'Auto-activation'; Value = 'ticked'; Note = 'activates by itself' }
        @{ Where = $token; Field = 'Allow export of private keys'; Value = 'not ticked'; Note = '' }
        @{ Where = $token; Field = 'Authentication Code'; Value = 'your own'; Note = 'required, twice' }
        @{ Where = $token; Field = 'then'; Value = 'Save'; Note = '' }
        @{ Where = $key; Field = 'Key Alias'; Value = 'signKey'; Note = 'the default' }
        @{ Where = $key; Field = 'Key Specification'; Value = "RSA $KeySize"; Note = 'exactly one pair' }
        @{ Where = $key; Field = 'then'; Value = 'Generate'; Note = '' }
        @{ Where = $ca; Field = 'CA Name'; Value = $CaName; Note = '' }
        @{ Where = $ca; Field = 'CA Type'; Value = 'X.509 CA'; Note = '' }
        @{ Where = $ca; Field = 'Crypto Token'; Value = $CaName; Note = 'the token made before' }
        @{ Where = $ca; Field = 'Signing Algorithm'; Value = $SigningAlgorithm; Note = '' }
        @{ Where = $ca; Field = 'Key bindings'; Value = 'as offered'; Note = 'all on the one key pair' }
        @{ Where = $ca; Field = 'Subject DN'; Value = $dn; Note = 'exactly the issuer DN' }
        @{ Where = $ca; Field = 'Signed By'; Value = 'Self Signed'; Note = 'a root of its own, not the source CA''s key' }
        @{ Where = $ca; Field = 'Certificate Profile'; Value = 'ROOTCA'; Note = '' }
        @{ Where = $ca; Field = 'Validity'; Value = "${ValidityDays}d"; Note = ([Math]::Round($ValidityDays / 365.0, 1).ToString([System.Globalization.CultureInfo]::InvariantCulture) + ' year(s)') }
        @{ Where = $ca; Field = 'Subject Alternative Name'; Value = '(empty)'; Note = '' }
        @{ Where = $ca; Field = 'Certificate Policy OID'; Value = '(empty)'; Note = '' }
        @{ Where = $ca; Field = 'Serial Number Octet Size'; Value = '20'; Note = 'the default' }
        @{ Where = $ca; Field = 'everything else'; Value = 'leave as it is'; Note = 'then Save' }
    )

    if (-not $AsText) {
        foreach ($r in $rows) { [pscustomobject]@{ Where = $r.Where; Field = $r.Field; Value = $r.Value; Note = $r.Note } }
        return
    }

    $width = ($rows | ForEach-Object { $_.Field.Length } | Measure-Object -Maximum).Maximum
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("Placeholder CA '$CaName' - what to enter in EJBCA's Admin Web (EJBCA 9)")
    $where = $null
    foreach ($r in $rows) {
        if ($r.Where -ne $where) { $where = $r.Where; $lines.Add(''); $lines.Add('WHERE  ' + $where) }
        $line = '  ' + $r.Field.PadRight($width) + '  ' + $r.Value
        if ($r.Note) { $line += '   - ' + $r.Note }
        $lines.Add($line)
    }
    $lines.ToArray()
}
