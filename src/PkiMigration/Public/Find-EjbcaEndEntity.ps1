<#
.SYNOPSIS
    Finds EJBCA end entities whose subject DN, part of it, or username matches a text (SOAP).
.DESCRIPTION
    The WS operation findUser, which takes a match: the field to look at, how it must match and the
    text. One SOAP call; needs nothing but the base URI and the WS client certificate.

      Field                        -SearchText is looked for in
      SubjectDn                    the whole subject DN ("CN=u2t-H-0001,OU=Sales,O=Contoso"): "contains"
                                   therefore matches a common name, an OU, any part of the DN
      CommonName                   the DN's CN= part ("contains H-0002" needs the DN to hold "CN=H-0002")
      OrganizationalUnit           the DN's OU= part, likewise
      Organization                 the DN's O= part, likewise
      Username                     the end entity's username

      Match                        Contains (a part of the field), BeginsWith, Equals. Not case-sensitive.

    EJBCA answers at most 100 end entities per call and says nothing when there are more: a result of
    100 means "narrow the search". EJBCA refuses the characters < > \ ; % " ? | ! $ ~ ` in the text
    (IllegalQueryException); they are refused here with a plain message. The text is trimmed and
    otherwise used as it stands, and "_" and "*" in it match any character (EJBCA's LIKE).
.PARAMETER SearchText
    The text to look for.
.PARAMETER Field
    Which field of the end entity is searched (default SubjectDn).
.PARAMETER Match
    How the text must match (default Contains).
.PARAMETER BaseUri
    EJBCA base URI.
.PARAMETER ClientCertificate
    Client certificate (with private key) authorised for the EJBCA WS.
.PARAMETER AllowUntrustedCertificate
    Accept an EJBCA TLS certificate this machine does not trust (lab).
.PARAMETER TimeoutSeconds
    Timeout of the SOAP call.
.OUTPUTS
    One object per end entity found, sorted by username: Username, SubjectDn, Status, StatusName,
    CaName, CertificateProfile, EndEntityProfile, Token, KeyRecoverable, SubjectAltName.
.EXAMPLE
    Find-EjbcaEndEntity -SearchText 'ou=sales' -BaseUri https://ejbca:8443 -ClientCertificate $c -AllowUntrustedCertificate
.EXAMPLE
    Find-EjbcaEndEntity -SearchText 'u2t-H-0001' -Field Username -Match Equals -BaseUri https://ejbca:8443 -ClientCertificate $c
#>
function Find-EjbcaEndEntity {
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$SearchText,
        [ValidateSet('SubjectDn', 'CommonName', 'OrganizationalUnit', 'Organization', 'Username')]
        [string]$Field = 'SubjectDn',
        [ValidateSet('Contains', 'BeginsWith', 'Equals')]
        [string]$Match = 'Contains',
        [Parameter(Mandatory)][string]$BaseUri,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [switch]$AllowUntrustedCertificate,
        [int]$TimeoutSeconds = 60
    )

    # EJBCA's UserMatch constants (org.ejbca.util.query.UserMatch and BasicMatch)
    $matchWith = @{ Username = 0; SubjectDn = 7; CommonName = 101; OrganizationalUnit = 107; Organization = 108 }
    $matchType = @{ Equals = 0; BeginsWith = 1; Contains = 2 }
    $refusedChars = [char[]]@('<', '>', '\', ';', '%', '"', '?', '|', '!', '$', '~', '`')

    $text = $SearchText.Trim()
    if (-not $text) { throw 'The search text is empty.' }
    if ($text.Length -gt 200) { throw 'The search text is longer than 200 characters.' }
    $refused = @($refusedChars | Where-Object { $text.IndexOf($_) -ge 0 })
    if ($refused.Count -gt 0) {
        throw ("EJBCA does not accept these characters in a search text: {0}" -f ((@($refused | ForEach-Object { [string]$_ }) | Select-Object -Unique) -join ' '))
    }

    $body = ("<ws:findUser><arg0><matchwith>{0}</matchwith><matchtype>{1}</matchtype><matchvalue>{2}</matchvalue></arg0></ws:findUser>" -f `
        $matchWith[$Field], $matchType[$Match], (ConvertTo-SoapXmlText $text))
    $r = Invoke-EjbcaSoap -Body $body -BaseUri $BaseUri -ClientCertificate $ClientCertificate `
        -AllowUntrustedCertificate:$AllowUntrustedCertificate -TimeoutSeconds $TimeoutSeconds
    $fault = Get-EjbcaSoapFault -Content $r.Content
    if ($fault) { throw "EJBCA findUser fault: $fault" }

    $list = New-Object System.Collections.Generic.List[object]
    foreach ($row in (ConvertFrom-EjbcaSoapReturn -Content $r.Content)) {
        if (-not $row.Contains('username')) { continue }
        $status = 0
        [void][int]::TryParse([string]$row['status'], [ref]$status)
        $list.Add([pscustomobject]@{
            Username           = [string]$row['username']
            SubjectDn          = [string]$row['subjectDN']
            Status             = $status
            StatusName         = Get-EjbcaEndEntityStatusName $status
            CaName             = [string]$row['caName']
            CertificateProfile = [string]$row['certificateProfileName']
            EndEntityProfile   = [string]$row['endEntityProfileName']
            Token              = [string]$row['tokenType']
            KeyRecoverable     = ([string]$row['keyRecoverable'] -eq 'true')
            SubjectAltName     = [string]$row['subjectAltName']
        })
    }
    $list.ToArray() | Sort-Object Username
}
