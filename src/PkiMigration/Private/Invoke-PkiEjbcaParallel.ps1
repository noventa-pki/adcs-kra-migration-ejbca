<#
.SYNOPSIS
    Runs one read-only lookup per item, on several runspaces when asked.
.DESCRIPTION
    For the lookups a migration makes for every key of a plan (thousands): a runspace pool of $Throttle
    runspaces, each taking its share of the items. Nothing here changes EJBCA: the worker script is a lookup.
    The worker script is TEXT (param($item, $soap)) and is created anew in every runspace - a scriptblock made in
    the caller's session cannot run on another thread while the caller waits. It may only call exported functions
    of the module (the runspaces import the module again). Whatever it outputs is the item's result; an error is
    caught per item and returned as an object with Username and Error.
    With $Throttle 1 (or a single item) everything runs in this session with the $Soap given.
.PARAMETER Connection
    BaseUri, AllowUntrustedCertificate, TimeoutSeconds - for the runspaces.
.PARAMETER Certificate
    What Resolve-ClientCertificate takes in a runspace: Thumbprint, or Path and Password (and RequirePrivateKey).
.PARAMETER Soap
    BaseUri, ClientCertificate, AllowUntrustedCertificate, TimeoutSeconds - for this session.
.OUTPUTS
    Results (one per item), Errors (what a runspace itself failed with).
#>
function Invoke-PkiEjbcaParallel {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Items,
        [Parameter(Mandatory)][string]$WorkerScript,
        [Parameter(Mandatory)][hashtable]$Connection,
        [hashtable]$Certificate,
        [hashtable]$Soap,
        [int]$Throttle = 8
    )
    $results = New-Object System.Collections.Generic.List[object]
    $errors = New-Object System.Collections.Generic.List[string]
    $report = { [pscustomobject]@{ Results = $results.ToArray(); Errors = $errors.ToArray() } }
    if ($Items.Count -eq 0) { return (& $report) }

    $runner = @'
param($ctx)
$ErrorActionPreference = 'Stop'
if ($ctx.ModulePath) { Import-Module $ctx.ModulePath -Force }
if ($ctx.Soap) { $soap = $ctx.Soap }
else {
    # (a real splat of the hashtable: "@($ctx.Certificate)" would be an array holding it, passed as one positional argument)
    $certParams = $ctx.Certificate
    $client = Resolve-ClientCertificate @certParams
    $soap = @{ BaseUri = $ctx.BaseUri; ClientCertificate = $client; AllowUntrustedCertificate = $ctx.AllowUntrustedCertificate; TimeoutSeconds = $ctx.TimeoutSeconds }
}
$lookup = [scriptblock]::Create($ctx.WorkerScript)
foreach ($item in $ctx.Items) {
    try { & $lookup $item $soap }
    catch { [pscustomobject]@{ Username = [string]$item.EjbcaUsername; Error = $_.Exception.Message } }
}
'@
    $throttle = [Math]::Max(1, [Math]::Min($Throttle, $Items.Count))
    if ($throttle -le 1) {
        $ctx = @{ WorkerScript = $WorkerScript; Soap = $Soap; Items = $Items; ModulePath = $null
                  BaseUri = $Connection.BaseUri; AllowUntrustedCertificate = [bool]$Connection.AllowUntrustedCertificate; TimeoutSeconds = [int]$Connection.TimeoutSeconds
                  Certificate = $Certificate }
        foreach ($x in @(& ([scriptblock]::Create($runner)) $ctx)) { if ($x) { $results.Add($x) } }
        return (& $report)
    }
    if (-not $Certificate) { throw 'Lookups on several runspaces need the client certificate as a thumbprint or a PFX file (how each runspace gets it).' }
    $ctx = [pscustomobject]@{
        ModulePath = (Join-Path (Get-Module PkiMigration).ModuleBase 'PkiMigration.psd1'); WorkerScript = $WorkerScript
        BaseUri = $Connection.BaseUri; AllowUntrustedCertificate = [bool]$Connection.AllowUntrustedCertificate; TimeoutSeconds = [int]$Connection.TimeoutSeconds
        Certificate = $Certificate; Soap = $null; Items = $null
    }
    $pool = [runspacefactory]::CreateRunspacePool(1, $throttle)
    $pool.Open()
    $handles = @()
    try {
        for ($w = 0; $w -lt $throttle; $w++) {
            $chunk = New-Object System.Collections.Generic.List[object]
            for ($i = $w; $i -lt $Items.Count; $i += $throttle) { $chunk.Add($Items[$i]) }
            $ctx.Items = $chunk.ToArray()
            $ps = [powershell]::Create()
            $ps.RunspacePool = $pool
            [void]$ps.AddScript($runner).AddArgument($ctx)
            $handles += [pscustomobject]@{ PS = $ps; Handle = $ps.BeginInvoke() }
            $ctx = $ctx.PSObject.Copy()
        }
        foreach ($h in $handles) {
            try { foreach ($x in @($h.PS.EndInvoke($h.Handle))) { if ($x) { $results.Add($x) } } } catch { $errors.Add($_.Exception.Message) }
            foreach ($e in @($h.PS.Streams.Error)) { $errors.Add($e.ToString()) }
            $h.PS.Dispose()
        }
    } finally { $pool.Close(); $pool.Dispose() }
    & $report
}
