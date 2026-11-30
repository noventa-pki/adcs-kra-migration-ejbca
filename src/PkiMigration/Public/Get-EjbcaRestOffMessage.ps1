<#
.SYNOPSIS
    What to tell an operator when EJBCA's REST certificate API is not usable: the one text for the wizard, the pre-flight and the bulk script.
.DESCRIPTION
    Keys are imported over REST. A run does not fall back to the EJBCA command line on its own: that way leaves the
    keystores in /tmp of the EJBCA host and in the container, and the keystore password in the sudo log of the host
    (verified 2026-11-26). The operator is asked to have the API switched on instead.
.PARAMETER BaseUri
    The EJBCA base URI, for the text.
.PARAMETER StatusCode
    What EJBCA answered (403 "This service has been disabled." when the REST protocols are off), or $null.
.PARAMETER ErrorDetail
    What the probe says: the body EJBCA answered, or the error of an unreachable host.
#>
function Get-EjbcaRestOffMessage {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$BaseUri,
        [AllowNull()][object]$StatusCode,
        [AllowNull()][AllowEmptyString()][string]$ErrorDetail
    )
    $what = if ($StatusCode) { "HTTP $StatusCode" } else { 'no answer' }
    $detail = ([string]$ErrorDetail -replace '\s+', ' ').Trim()
    if ($detail.Length -gt 160) { $detail = $detail.Substring(0, 160) + '...' }
    if ($detail) { $what += " - $detail" }
    "EJBCA's REST certificate API is switched off or not usable at $BaseUri ($what).`n" +
    "Keys are imported over REST; this run does not fall back to the EJBCA command line on its own (that way leaves keystores and passwords on the EJBCA host).`n" +
    "Ask an EJBCA administrator to switch the API on, then try again: on the EJBCA host run ejbca.sh config protocols enable --name 'REST Certificate Management V2' (inside the container when EJBCA runs in one), " +
    "or in EJBCA's Admin Web under System Configuration, Protocol Configuration, REST.`n" +
    "The command line is used only when that is asked for on purpose: -ImportMethod Cli."
}
