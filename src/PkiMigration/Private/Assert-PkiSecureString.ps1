<#
.SYNOPSIS
    Refuses a password that was meant to be a SecureString but is not - without repeating it.
.DESCRIPTION
    A parameter typed [SecureString] answers text with a conversion error that PRINTS the text ("Cannot
    convert the "..." value of type "System.String" ..."): the password lands in the error stream, in
    transcripts, on a wizard's failure page. The functions therefore take such a parameter as [object] and
    ask this. A $null (the parameter was named with nothing) is refused like text: it is not a password.
.PARAMETER Parameter
    The parameter's name, for the message.
.PARAMETER Value
    What was bound to it.
.EXAMPLE
    if ($PSBoundParameters.ContainsKey('SecurePassword')) { Assert-PkiSecureString -Parameter SecurePassword -Value $SecurePassword }
#>
function Assert-PkiSecureString {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Parameter,
        [Parameter(Mandatory)][AllowNull()][object]$Value
    )

    if ($Value -isnot [System.Security.SecureString]) {
        throw "The password for -$Parameter must be a SecureString (Read-Host 'Keystore password' -AsSecureString). What was given is not repeated here. Nothing was touched."
    }
}
