<#
.SYNOPSIS
    The EJBCA command that creates a placeholder CA, ready to hand to an EJBCA administrator.
.DESCRIPTION
    The same command New-EjbcaPlaceholderCa runs, as one line an EJBCA administrator can paste on the
    EJBCA host (or in its container). Use it where the operator has no command-line access to EJBCA:
    creating a CA needs the EJBCA CLI - the web service answers "This method can only be used in
    Enterprise edition." on Community Edition and REST has no such operation.
    Arguments are single-quoted the way a POSIX shell needs.
.PARAMETER CaName
    Name of the CA in EJBCA (letters, digits, '.', '_' and '-').
.PARAMETER SubjectDn
    Subject DN of the CA: the source CA's DN, i.e. the issuer DN of the certificates to migrate.
.PARAMETER KeySize
    RSA key size of the CA (2048, 3072 or 4096).
.PARAMETER ValidityDays
    Validity of the CA in days. Every recovery issues a certificate, so it must outlive every future
    recovery.
.PARAMETER SigningAlgorithm
    Signature algorithm of the CA (SHA256WithRSA, SHA384WithRSA or SHA512WithRSA).
.PARAMETER CliPath
    How the command line is reached (default 'ejbca.sh').
.EXAMPLE
    Get-EjbcaPlaceholderCaCommand -CaName PKIMIG-Root-CA -SubjectDn 'CN=PKIMIG-Root-CA, DC=pki-mig, DC=test'
    ejbca.sh ca init --caname 'PKIMIG-Root-CA' --dn 'CN=PKIMIG-Root-CA,DC=pki-mig,DC=test' --tokenType 'soft' ...
#>
function Get-EjbcaPlaceholderCaCommand {
    [CmdletBinding()]
    [OutputType([string])]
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
        [string]$CliPath = 'ejbca.sh'
    )

    $core = @{ CaName = $CaName; SubjectDn = $SubjectDn; KeySize = $KeySize; ValidityDays = $ValidityDays; SigningAlgorithm = $SigningAlgorithm }
    $arguments = Get-EjbcaPlaceholderCaArguments @core
    $CliPath + ' ' + (($arguments | ForEach-Object { "'" + ($_ -replace "'", "'\''") + "'" }) -join ' ')
}
