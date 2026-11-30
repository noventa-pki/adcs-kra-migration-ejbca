<#
.SYNOPSIS
    Generates a random password for a migration run (CSPRNG, shell/XML/JSON-neutral characters).
.DESCRIPTION
    Used for end-entity passwords and for keystores the migration itself creates, when the caller does
    not supply one. Nobody needs to know such a password: it is never written to the journal, the log
    or the command line, and it is different for every key, so an end entity left behind on EJBCA
    cannot be used with it. Do NOT use it for keystores that are delivered to an operator.
.PARAMETER Length
    Number of characters (default 32).
.EXAMPLE
    $pw = New-PkiMigrationRunPassword
#>
function New-PkiMigrationRunPassword {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [ValidateRange(8, 256)][int]$Length = 32
    )

    # No 0/O/1/l/I (read-aloud confusion) and nothing that needs escaping in XML, JSON or a shell.
    $alphabet = [char[]]'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
    $limit = [Math]::Floor(256 / $alphabet.Length) * $alphabet.Length     # rejection sampling: no modulo bias
    $sb = New-Object System.Text.StringBuilder
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $bytes = New-Object byte[] ($Length * 2)
        while ($sb.Length -lt $Length) {
            $rng.GetBytes($bytes)
            foreach ($b in $bytes) {
                if ($b -lt $limit) {
                    [void]$sb.Append($alphabet[$b % $alphabet.Length])
                    if ($sb.Length -ge $Length) { break }
                }
            }
        }
    } finally {
        $rng.Dispose()
    }
    $sb.ToString()
}
