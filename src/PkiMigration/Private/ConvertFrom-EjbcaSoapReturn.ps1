<#
.SYNOPSIS
    The <return> elements of an EJBCA WS answer, each as a table of its child elements.
.DESCRIPTION
    The answer is parsed as XML, so an entity in a value (the &amp; of a DN) comes back decoded. A
    child element that repeats inside one return value keeps its last occurrence; the answers this
    module reads do not repeat them. Pure function.
.EXAMPLE
    ConvertFrom-EjbcaSoapReturn -Content $r.Content
#>
function ConvertFrom-EjbcaSoapReturn {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary[]])]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Content
    )
    $out = New-Object System.Collections.Generic.List[object]
    if (-not $Content) { return , $out.ToArray() }
    $doc = New-Object System.Xml.XmlDocument
    $doc.XmlResolver = $null
    $doc.LoadXml($Content)
    foreach ($node in $doc.GetElementsByTagName('return')) {
        $o = [ordered]@{}
        foreach ($child in $node.ChildNodes) {
            if ($child.NodeType -eq [System.Xml.XmlNodeType]::Element) { $o[$child.LocalName] = $child.InnerText }
        }
        $out.Add($o)
    }
    , $out.ToArray()
}
