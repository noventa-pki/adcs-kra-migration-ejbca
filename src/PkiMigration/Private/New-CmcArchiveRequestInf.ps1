<#
.SYNOPSIS
    Builds a certreq INF for a CMC private-key-archival request.
.DESCRIPTION
    Returns the INF text for a CMC request that archives the private key to the CA's KRA.
    PrivateKeyArchive is only valid with RequestType = CMC. A named CAPI key container is used so
    the request's private key can be re-associated with the issued certificate natively
    (no certutil -repairstore). Pure function (unit-testable).
#>
function New-CmcArchiveRequestInf {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$Subject,
        [Parameter(Mandatory)][string]$CertificateTemplate,
        [int]$KeyLength = 2048,
        [ValidateSet('SHA256', 'SHA384', 'SHA512')][string]$HashAlgorithm = 'SHA256',
        [string]$ProviderName = 'Microsoft Enhanced RSA and AES Cryptographic Provider',
        [string]$KeyContainer,
        [switch]$Exportable,
        [switch]$MachineKeySet
    )

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('[NewRequest]')
    [void]$sb.AppendLine("Subject = `"$Subject`"")
    [void]$sb.AppendLine('KeySpec = 1')
    [void]$sb.AppendLine("KeyLength = $KeyLength")
    [void]$sb.AppendLine("Exportable = $(if ($Exportable) { 'TRUE' } else { 'FALSE' })")
    [void]$sb.AppendLine("MachineKeySet = $(if ($MachineKeySet) { 'TRUE' } else { 'FALSE' })")
    [void]$sb.AppendLine("ProviderName = `"$ProviderName`"")
    if ($KeyContainer) { [void]$sb.AppendLine("KeyContainer = `"$KeyContainer`"") }
    [void]$sb.AppendLine("HashAlgorithm = $HashAlgorithm")
    [void]$sb.AppendLine('RequestType = CMC')
    [void]$sb.AppendLine('PrivateKeyArchive = TRUE')
    [void]$sb.AppendLine('[RequestAttributes]')
    [void]$sb.AppendLine("CertificateTemplate = $CertificateTemplate")
    $sb.ToString()
}
